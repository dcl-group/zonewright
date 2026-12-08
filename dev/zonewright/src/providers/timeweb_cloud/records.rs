//! Record-level operations: the `PerRecord` shape of the record layer (`crate::rrsets`) over the
//! record API, the listing of a zone, and the mapping between the API's record fields and
//! `RecordData`.
//!
//! The native unit is the individual record with an identifier, hence the per-record shape,
//! `Preconditions::ReadThenWrite` and no `atomic_rrset_write`: replacing an rrset is several
//! requests, creates first and deletes last (the record layer decides the order). The record
//! layer does the checks, takes the per-name lock, reads, evaluates the expectation and computes
//! the requests; this file turns them into the API's calls, all addressed to the owner name
//! itself (the zone, or the full name below it; for SRV the name the service belongs to, see
//! "SRV" below), as the TXT value operations are (`txt.rs`):
//!
//! - read: the listings of the zone and of every subdomain the domain's answer states, and the
//!   listing of the requested name when it is neither, every page (`api::Api::zone_listings`),
//!   each record placed at its owner name (`names.rs`), then the records of exactly the
//!   requested type at exactly the requested name. A record of the requested type that may be at
//!   the name, or may be at another one, is `Error::Protocol`: nothing is read, written or
//!   deleted on a guess;
//! - create: `POST /v2/domains/{name}/dns-records`, sent once, with the type's fields and the
//!   TTL the layer chose. A `404` is told apart by a lookup of the zone: `Error::ZoneNotFound`,
//!   or the name is not a subdomain yet; it is then added, the TXT record the provider puts at
//!   a new subdomain is deleted, and the create is sent once more (`subdomains.rs`);
//! - update: `PATCH /v2/domains/{name}/dns-records/{id}`, sent once. Its body is the create's
//!   whole per-type object, so it carries the record's value (the new one for a CNAME replaced in
//!   place, otherwise the value exactly as the listing stated it), the MX priority or the SRV
//!   fields, and the TTL (the requested one, otherwise the record's own as listed). A `404`
//!   means the record went away after the read: nothing was written, `Error::Conflict`, and the
//!   caller's repeat reads again;
//! - delete: `DELETE /v2/domains/{name}/dns-records/{id}`, repeated by the transport
//!   (idempotent). A `404` counts as done once a new read no longer shows the value: the domain
//!   may have been deleted and created again with the value under a new identifier, which is
//!   `Error::Conflict`.
//!
//! # Fields per type
//!
//! Source of every row: the public API description, <https://timeweb.cloud/api-docs> (the
//! OpenAPI document `https://timeweb.cloud/api-docs-data/bundle.json`, version `1.0.0`, read on
//! 2026-11-14, and on 2026-12-06 for SRV): the write side is the per-type request objects of the
//! schema `create-dns-v2`, the body of the `v2` create and update; the read side is the
//! listing's record schema `dns-record`, whose `data` has `value`, `priority` and `subdomain`
//! only, and for SRV the fields the live API was observed to list.
//!
//! | Type  | Written as                                   | Canonical text from the listing |
//! | ----- | -------------------------------------------- | ------------------------------- |
//! | A     | `value`, "IPv4 address"                      | `value`                         |
//! | AAAA  | `value`, "IPv6 address" (example `2001:db8::1`) | `value`                      |
//! | CNAME | `value`, "canonical name (the target domain)" (1) | `value` (2)                |
//! | MX    | `value`, "mail server name" (1), and `priority` | `<priority> <value>` (2)     |
//! | SRV   | `service`, `protocol`, `priority`, `port`, `host` (1) (4) | `<priority> 0 <port> <host>` (2) (4) |
//! | TXT   | `value`, "the record's text value" (3)       | `value` (3)                     |
//!
//! (1) Written without a trailing dot, as every example of the description spells a host name
//! (`somedomain.ru`); never the root (a null MX: no source shows how the API takes it) and never
//! a name whose canonical text needs a backslash escape. (2) A host name without a trailing dot
//! is absolute, which is how `RecordData::parse` reads it. Observed against the live API of
//! Timeweb Cloud on 2026-12-06 (plain `POST`s and `GET`s, and queries of the zone's name
//! servers): an MX record created with the value `mx.example.net` and a CNAME record created
//! with `target.example.net` were listed with exactly these values, and the name servers served
//! the CNAME target as `target.example.net.` and the SRV target `sip.example.net` as
//! `sip.example.net.`; a name relative to the domain was not seen. Observed on 2026-12-07 (a
//! probe of plain requests): CNAME, MX and SRV targets inside the zone and equal to the zone
//! were stored, listed and served as absolute names; a target with a trailing dot or of one
//! label was refused with `400` `validation_error`, so a target of one label is refused after
//! the read and before any write; a target in upper case was stored in lower case, the form the client sends. (3) TXT dialect `Raw` on
//! write, `Auto` on read (design section 11.2). Written is a value the API was observed to
//! store as it is sent: printable ASCII without `"` and `\`, with no space at either end and
//! no two spaces in a row, of any length (`txt.rs` has the rule and the observations). A value
//! of more than 255 octets is one `value` in the API and several strings in the DNS; it reads
//! back as the one value it is. (4) See "SRV".
//!
//! Text the parser refuses (an MX without a whole-number `priority`, an address that does not
//! parse) is kept as non-canonical data (design section 4.9): listed, compared by text, written
//! back only as it is.
//!
//! A type the description does not name is carried by a listing with its `value` through the
//! strict parser, which normally keeps it as non-canonical data; it is not a record-level type.
//!
//! # SRV
//!
//! Observed against the live API of Timeweb Cloud on 2026-12-06 (plain requests, `api.rs`): an
//! SRV record is created through the path of the name its service belongs to, with the service
//! and the protocol as fields: `POST /v2/domains/label.<zone>/dns-records` with `{"type":
//! "SRV", "service": "_sip", "protocol": "_tcp", "priority": 10, "port": 5060, "host":
//! "sip.example.net"}` made the record the name servers served as `_sip._tcp.label.<zone>. SRV
//! 10 0 5060 sip.example.net.`. A body with `weight` was refused (`400`, "property weight should
//! not exist"), and the served weight was 0. The record was listed with `data.host`,
//! `data.port`, `data.priority`, `data.service` (`_sip`) and `data.protocol` (`_TCP`, in upper
//! case), without `data.value`, and deleted through the path of `label.<zone>`.
//!
//! So, for an rrset of type SRV at the owner name `<service>.<protocol>.<name>`:
//!
//! - the two leftmost labels of the owner name are the `service` and the `protocol`, sent as the
//!   name spells them (in lower case), and the rest is the name of every path. Both labels must
//!   begin with an underscore, which the description requires of both fields ("must begin with
//!   an underscore"); an SRV rrset at another name is `Error::InvalidInput` before any request;
//! - the API has no field for the weight and serves 0, so only a value with the weight 0 can be
//!   written; another weight is `Error::InvalidInput` before any request. A record reads as
//!   `<priority> 0 <port> <host>.`;
//! - the name of the path may need a subdomain like any other name (`subdomains.rs`); the
//!   provider's TXT record is then looked for at that name, not at the owner name;
//! - an update (a TTL change) sends the SRV object with the record's fields as listed, and a
//!   delete names the record's identifier, both through the path of the name the service
//!   belongs to: `live_timeweb_cloud_assumptions` did both against the live API on 2026-12-06
//!   (`200` and `204`). Where that name begins with an underscore the path is the record's
//!   owner name instead (`path_of`).
//!
//! # Records the provider accepts and does not publish
//!
//! A name whose leftmost label begins with an underscore takes records without being a
//! subdomain, and cannot be made one (`subdomains.rs`). What the provider's name servers do
//! with a record at such a name depends on its type. All of it observed against the live API of
//! Timeweb Cloud on 2026-12-06, with plain requests of several probes, the listings, and queries
//! of the zone's four name servers once all four answered with one SOA serial:
//!
//! - CNAME (`_acme-challenge.label`, `_c-label`), TXT (`_t-label`) and MX (`_mx-label`): served;
//! - A (`_u-label`) and AAAA (`_u6-label`): the create is `201`, the record is in the listing of
//!   its name, and every name server answers `NXDOMAIN` for the name, at every look. The zone
//!   goes on being published (a TXT record created next to the AAAA record was served after
//!   about 300 s);
//! - SRV whose service belongs to such a name (created through the path of `_p-label.<zone>`
//!   with the service `_sip` and the protocol `_tcp`, so of the owner
//!   `_sip._tcp._p-label.<zone>`): the create is `201` and the record is listed, and **the name
//!   servers then take no change of the zone at all while the record exists**. In two separate
//!   runs the SOA serial stayed where it was and a TXT record created right after it was not
//!   served within 15 minutes; the first time this happened the serial stood still for 36
//!   minutes, while records were created and deleted, and moved on within five minutes of that
//!   record being deleted; the second time the waiting TXT record was served 360 s after the
//!   SRV record was deleted. A CNAME and an AAAA record at underscore names, tried alone the same
//!   way, did not do this;
//! - SRV created with a service label without an underscore: observed on 2026-12-07 and
//!   2026-12-08 (plain requests of a probe, then queries of the four name servers). `{"service":
//!   "sip", "protocol": "_tcp", ...}` through the path of a subdomain was `201` and listed with
//!   `data.service` `sip`. The zone's SOA serial stood still at all four name servers from then
//!   on, for about 16 hours, while records were created and deleted; it moved within 25 minutes
//!   of that record being deleted. A delete of it through the path of the name it was created
//!   through was `404` (`dns_record_not_found` while that name was a subdomain,
//!   `domain_not_found` after the subdomain was deleted, which left the record in place); the
//!   delete through the path of its owner name `sip._tcp.<name>` was `204`. `_SIP` and the
//!   protocol `_xyz` were refused (`400` `validation_error`), and so was a service of more than
//!   24 characters (`400` `bad_request`).
//!
//! So `set_rrset` refuses, with `Error::InvalidInput` and before any request:
//!
//! - an A or AAAA rrset at a name whose leftmost label begins with an underscore: the write
//!   would report success for a record that never appears;
//! - an SRV rrset whose service belongs to such a name (`_sip._tcp._p-label.<zone>`): the write
//!   would stop the publication of the whole zone. An SRV rrset whose service belongs to the zone
//!   or to an ordinary name is written;
//! - an SRV rrset whose name does not begin with two labels that each begin with an underscore
//!   (`sip._tcp.label.<zone>`, `_sip.tcp.label.<zone>`): it has no service and protocol the API
//!   takes, and the form without the underscore would stop the publication of the whole zone.
//!
//! The refusals go by the name, since that is what was observed. A record of these kinds that
//! another writer made is still read by `get_rrset` of its name and removed by `delete_rrset`,
//! which for the SRV record is what lets the zone be published again: the delete goes through
//! the path of the record's owner name (see `path_of`). `list_rrsets` shows the A and AAAA
//! records only by `get_rrset` (their names are no subdomains) and reports such an SRV record
//! in `skipped`, so an SRV entry in `skipped` at this provider is worth looking at when the
//! zone has stopped changing.
//!
//! # Wildcards
//!
//! Observed against the live API of Timeweb Cloud on 2026-12-06 (plain requests and queries of
//! the name servers): a create at `*.w.label.<zone>` was `404` while `w.label` was a subdomain
//! and `*.w.label` was not; `POST /v1/domains/{zone}/subdomains/*.w.label` was `201`; the create
//! was then `201`, the record was in the listing of `*.w.label.<zone>`, the domain's answer
//! stated `*.w.label.<zone>` among its subdomains, and all four name servers answered a query
//! for `x.w.label.<zone>` with the record. So a wildcard is a name like any other here: it
//! needs its own subdomain, which the client adds when the create asks for it (and whose TXT
//! record from the provider it deletes, `subdomains.rs`). The probe sent `*` in the path as it
//! is; the client's URL builder sends it as `%2A`, which the live API took the same way
//! (`live_timeweb_cloud_assumptions` of that day: the subdomain, the create, the listing and
//! the delete of a wildcard A record, which the name servers served).
//!
//! # Attributes the model does not carry
//!
//! The listing documents none besides the per-record TTL: no disabled records, no comments. The
//! A create has an optional `app_id` (an App Platform application to bind the name to) that the
//! listing does not return; this client never sends it, and a TTL update sends the A record's
//! value and TTL only, since nothing else is known about it. Per-record TTLs are kept by the
//! layer: a write without a TTL leaves every record's own, a write with one sets it on every
//! record (design section 3.6).
//!
//! # TTL
//!
//! Observed against the live API of Timeweb Cloud on 2026-12-06 (plain `POST`s, `PATCH`es and
//! `GET`s of one A record, `api.rs`): a record created without `ttl` was answered and listed
//! with TTL 600; a `PATCH` without `ttl` set the TTL to 600, from 3600 and again from 120. Two
//! things follow:
//!
//! - every update states the TTL the record is to have: the requested one, otherwise the
//!   record's own as the listing stated it (the number itself, also one the model cannot hold).
//!   An update never leaves the TTL out to keep it;
//! - "the provider's default" is not a state a record can be in: the provider fills in the
//!   number 600 when a record is written without `ttl`, and no listing was seen to state a
//!   record without a TTL. Every record has an explicit TTL, which is
//!   `ProviderDefaultTtl::Absent` (decided by the maintainer on 2026-12-06; design section 13.4,
//!   item 25): a request for `RrsetTtl::ProviderDefault` is refused before any request, the
//!   `ttl` setting is a number whose default is that 600, and every create states its TTL. A
//!   record the listing states without `ttl` (the schema allows it; not observed) reads with no
//!   TTL stated, and a record joining it is created with the `ttl` setting.
//!
//! # The listing of a zone
//!
//! Observed against the live API of Timeweb Cloud on 2026-12-06 (`api.rs`): the zone's listing
//! holds the TXT records of every name of the zone (and SRV records without their names, see
//! below), and the listing of a name holds the records of the other types at exactly that name. The domain's answer (`GET /v1/domains/{zone}`,
//! `domain.subdomains`, required) states every subdomain with its full name. `list_rrsets`
//! therefore reads the zone's listing and the listing of every stated subdomain, takes each
//! record once (by its identifier) and places it at its owner name (`names.rs`); a read of one
//! name reads and places the same way, so `get_rrset` of a name returns exactly the rrset the
//! listing shows there. A record whose name is ambiguous is in `skipped`
//! (`SkipReason::UnsupportedName`, under the zone's name), and so is every rrset such a record
//! may belong to (`SkipReason::NotPlainRecords`, under its name): `get_rrset` answers
//! `Error::Protocol` for those.
//!
//! What `list_rrsets` cannot enumerate: a record of a type other than TXT at a name that is not
//! the zone and not among the subdomains the domain's answer states. The API offers no list of
//! such names, and they exist: a name whose leftmost label begins with an underscore takes
//! records without being a subdomain (an A record at `_u-label`, a CNAME at
//! `_acme-challenge.www`), and so may a name whose subdomain was deleted. The listing of the
//! zone is silent about these records; it reports nothing in `skipped` for them, because it
//! does not learn that they exist. An SRV record is found when the name its service belongs to
//! is the zone or a stated subdomain; one whose service belongs to another name is known to
//! exist, because the zone's listing states every SRV record without its name, and is reported
//! in `skipped` (`SkipReason::UnsupportedName`, under the zone's name), since no listing the
//! zone's read makes says where it is (`names.rs`, "SRV records in the zone's listing"). `get_rrset`, and the read every write begins with, do find
//! all of them: they ask the listing of the requested name itself, where `404` means that the
//! name holds nothing but, possibly, TXT records. So for such a name `get_rrset` can return an
//! rrset that `list_rrsets` does not show. TXT records are complete in both.
//!
//! The provider's "default DNS records" (`GET /v1/domains/{fqdn}/default-dns-records`) are a
//! separate listing whose relation to the published zone is not described; they are not part of
//! what this client reads or writes.
//!
//! Every read costs the domain's answer plus one listing per subdomain (and per page), and for
//! a read of a name that is not a subdomain one listing more; a listing of the zone asks one
//! listing more for each distinct service and protocol of the SRV records that no subdomain's
//! listing placed.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::{DomainName, TargetName};
use crate::provider::{SkipReason, ZoneListing};
use crate::record::{Mx, RecordData, RecordType, RrSet, RrsetTtl, Srv, Ttl, Txt, TxtDialect};
use crate::redact::Detail;
use crate::rrsets::{
    self, Listing, Neighbors, PerRecord, RecordUpdate, RecordsRead, RrsetBase, SetTtl, Step, Stored,
};

use super::api::{Deleted, NewRecord, Record, Updated};
use super::client::TimewebCloud;
use super::names::{self, Owner};

/// How TXT data is read: quoted text as presentation format, anything else as the value
/// (design section 11.2).
const TXT_READ: TxtDialect = TxtDialect::Auto;

/// How TXT data is written: the value itself (lego timewebcloud.go line 115 at commit
/// `012a2c1e01`).
const TXT_WRITE: TxtDialect = TxtDialect::Raw;

// ---- Reading -------------------------------------------------------------------------------------

/// A value as the listing states it: canonical where the type's fields parse, non-canonical
/// otherwise (see the module documentation).
pub(super) fn read_record(rtype: RecordType, record: &Record) -> RecordData {
    let value = record.value().unwrap_or_default();
    match rtype {
        RecordType::A => read_a(value),
        RecordType::AAAA => read_aaaa(value),
        RecordType::CNAME => read_cname(value),
        RecordType::MX => read_mx(record, value),
        RecordType::SRV => read_srv(record, value),
        RecordType::TXT => read_txt(value),
        other => read_other(other, value),
    }
}

/// A: the IPv4 address in `value`.
// Source: `dns-record` `data.value` ("the DNS record's value", example `98.76.54.32`).
fn read_a(value: &str) -> RecordData {
    RecordData::from_provider(RecordType::A, value, None, TXT_READ)
}

/// AAAA: the IPv6 address in `value`.
// Source: `dns-record` `data.value`; `dns-record-v2` example `2001:db8::1` for AAAA.
fn read_aaaa(value: &str) -> RecordData {
    RecordData::from_provider(RecordType::AAAA, value, None, TXT_READ)
}

/// CNAME: the target in `value`, absolute with or without its trailing dot.
// Source: `dns-record` `data.value`; `dns-record-v2` example `somedomain.ru` for CNAME.
fn read_cname(value: &str) -> RecordData {
    RecordData::from_provider(RecordType::CNAME, value, None, TXT_READ)
}

/// MX: `priority` and the exchange in `value`.
// Source: `dns-record` `data.priority` ("the DNS record's priority") and `data.value`;
// `dns-record-v2` example for MX (`value` `somedomain.ru`, `priority` 10).
fn read_mx(record: &Record, value: &str) -> RecordData {
    match (record.priority(), record.priority_text()) {
        (Some(priority), _) => RecordData::from_provider(
            RecordType::MX,
            &format!("{priority} {value}"),
            None,
            TXT_READ,
        ),
        (None, Some(stated)) => RecordData::non_canonical(&format!("{stated} {value}")),
        (None, None) => RecordData::non_canonical(value),
    }
}

/// TXT: the value in `value`, read with the `Auto` rule.
// Source: `dns-record` `data.value`; design section 11.2 (`Auto` on read).
fn read_txt(value: &str) -> RecordData {
    RecordData::from_provider(RecordType::TXT, value, None, TXT_READ)
}

/// SRV: `priority`, `port` and the target in `host`, with the weight 0. A record that lacks one
/// of the three is non-canonical data: its `host`, or its `value` when it states that instead.
// Observed against the live API of Timeweb Cloud on 2026-12-06 (module documentation, "SRV"):
// the listing states `data.host`, `data.port` and `data.priority` and no weight, and the name
// servers served the weight 0.
fn read_srv(record: &Record, value: &str) -> RecordData {
    match (record.priority(), record.port(), record.host()) {
        (Some(priority), Some(port), Some(host)) => RecordData::from_provider(
            RecordType::SRV,
            &format!("{priority} 0 {port} {host}"),
            None,
            TXT_READ,
        ),
        (_, _, host) => RecordData::non_canonical(host.unwrap_or(value)),
    }
}

/// Every type the description does not name: `value` through the strict parser.
// Source: none for the text form (the listing documents only `value` and `priority`); text the
// parser refuses is carried as non-canonical data, which is harmless for a type that is only
// listed.
fn read_other(rtype: RecordType, value: &str) -> RecordData {
    RecordData::from_provider(rtype, value, None, TXT_READ)
}

// ---- Writing -------------------------------------------------------------------------------------

/// A value as the API takes it: the fields of its type's object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Encoded {
    /// A, AAAA, CNAME and TXT: `value`.
    Value(String),
    /// MX: `priority` and `value`.
    Mx {
        /// The preference.
        priority: u64,
        /// The exchange.
        value: String,
    },
    /// SRV: `priority`, `port` and `host`; the service and the protocol come from the owner
    /// name.
    Srv {
        /// The priority.
        priority: u64,
        /// The port.
        port: u64,
        /// The target.
        host: String,
    },
}

/// The API's fields for a canonical value of `rtype`, or `None` when the client cannot send it
/// (see the module documentation).
pub(super) fn encode(rtype: RecordType, data: &RecordData) -> Option<Encoded> {
    if !data.is_canonical() {
        return None;
    }
    match rtype {
        RecordType::A => write_a(data),
        RecordType::AAAA => write_aaaa(data),
        RecordType::CNAME => write_cname(data),
        RecordType::MX => write_mx(data),
        RecordType::SRV => write_srv(data),
        RecordType::TXT => write_txt(data),
        _ => None,
    }
}

/// A: the canonical address (four decimal octets) as `value`.
// Source: `create-dns-v2` "A запись": `type`, `value` ("IPv4 address", example `192.168.1.0`)
// required, `ttl` optional.
fn write_a(data: &RecordData) -> Option<Encoded> {
    Some(Encoded::Value(data.as_str().to_owned()))
}

/// AAAA: the canonical address (RFC 5952) as `value`.
// Source: `create-dns-v2` "AAAA запись": `type`, `value` ("IPv6 address", example
// `2001:db8::1`) required, `ttl` optional.
fn write_aaaa(data: &RecordData) -> Option<Encoded> {
    Some(Encoded::Value(data.as_str().to_owned()))
}

/// CNAME: the target, without its trailing dot, as `value`.
// Source: `create-dns-v2` "CNAME запись": `type`, `value` ("canonical name (the target
// domain)", example `somedomain.ru`) required, `ttl` optional.
fn write_cname(data: &RecordData) -> Option<Encoded> {
    TargetName::parse(data.as_str())
        .ok()
        .and_then(|target| host(&target))
        .map(Encoded::Value)
}

/// MX: the preference as `priority`, the exchange, without its trailing dot, as `value`.
// Source: `create-dns-v2` "MX запись": `type`, `value` ("mail server name", example
// `somedomain.ru`) and `priority` ("the mail server's priority (the lower the value, the higher
// the priority)", example 10) required, `ttl` optional.
fn write_mx(data: &RecordData) -> Option<Encoded> {
    let mx = Mx::from_data(data).ok()?;
    Some(Encoded::Mx {
        priority: u64::from(mx.preference),
        value: host(&mx.exchange)?,
    })
}

/// SRV: `priority`, `port` and the target, without its trailing dot, as `host`; only a value
/// whose weight is 0.
// Source: `create-dns-v2` "SRV запись": `type`, `service`, `protocol`, `priority` ("the target
// host's priority"), `port` ("the TCP or UDP port the service runs on") and `host` ("the
// canonical name of the host that provides the service", example `somedomain.ru`) required,
// `ttl` optional; no weight.
// Observed against the live API of Timeweb Cloud on 2026-12-06 (module documentation, "SRV"):
// a body with `weight` is refused, and the record is served with the weight 0.
fn write_srv(data: &RecordData) -> Option<Encoded> {
    let srv = Srv::from_data(data).ok().filter(|srv| srv.weight == 0)?;
    Some(Encoded::Srv {
        priority: u64::from(srv.priority),
        port: u64::from(srv.port),
        host: host(&srv.target)?,
    })
}

/// TXT: a value the API stores as it is sent (`txt::sendable`), itself, as `value`; a value
/// longer than 255 octets too, as one `value`.
// Source: `create-dns-v2` "TXT запись": `type`, `value` ("the record's text value") required,
// `ttl` optional; lego timewebcloud.go line 115 (commit `012a2c1e01`) sends the value unquoted.
fn write_txt(data: &RecordData) -> Option<Encoded> {
    let txt = Txt::from_data(data).ok().filter(super::txt::sendable)?;
    TXT_WRITE.write(&txt).map(Encoded::Value)
}

/// A host name as `value`: without its trailing dot, as the description's examples spell it;
/// `None` for the root, for a name of one label and for a name whose canonical text needs a
/// backslash escape.
// Observed against the live API of Timeweb Cloud on 2026-12-07 (probe of plain requests): a
// CNAME, MX or SRV host name with a trailing dot (`target.example.net.`) and one of a single
// label (`relative-zwprobe`) were refused with `400` `validation_error`, so a name of one label
// cannot be written in any form; a name in upper case was stored and served in lower case.
fn host(name: &TargetName) -> Option<String> {
    let text = name.as_str();
    let bare = text.strip_suffix('.').unwrap_or(text);
    if name.is_root() || text.contains('\\') || !bare.contains('.') {
        return None;
    }
    Some(bare.to_owned())
}

// ---- The record layer ----------------------------------------------------------------------------

/// Where the API takes an SRV record of the owner name `name`: the service and the protocol,
/// which are the name's two leftmost labels, and the name of the path, which is the rest
/// (module documentation, "SRV"). `None` when the name does not have that form within `zone`.
fn srv_place(zone: &DomainName, name: &DomainName) -> Option<(String, String, DomainName)> {
    let mut labels = name.labels();
    let service = labels.next().filter(|label| label.starts_with('_'))?;
    let protocol = labels.next().filter(|label| label.starts_with('_'))?;
    let at = name.parent()?.parent()?;
    at.is_within(zone)
        .then(|| (service.to_owned(), protocol.to_owned(), at))
}

/// Whether the leftmost label of `name` begins with an underscore.
fn underscore_name(name: &DomainName) -> bool {
    name.labels()
        .next()
        .is_some_and(|label| label.starts_with('_'))
}

/// The name of the path of an update or a delete of a record of `rtype` read at `name`, and for
/// an SRV record the other name to try when the first is answered "not found".
///
/// A record of another type is addressed by its own name. An SRV record is addressed by the
/// name its service belongs to, except where that name begins with an underscore: then by its
/// owner name. An SRV record read at a name without the two labels (one the listing states
/// without service and protocol) is addressed by that name.
// Observed against the live API of Timeweb Cloud on 2026-12-06: an SRV record of the owner
// `_sip._tcp.label.<zone>`, `label` a subdomain, was updated (`200`) and deleted (`204`)
// through the path of `label.<zone>` (`live_timeweb_cloud_assumptions`, the first probe). An
// SRV record of the owner `_sip._tcp._p-label.<zone>`, created through the path of
// `_p-label.<zone>`, which is no subdomain, was answered `404` `domain_not_found` to a
// `DELETE` through that path and `204` through the path of its owner name (plain requests of
// two later probes). The other path was tried in neither case, hence the second name: a delete
// answered "not found" through the first is sent through the other before it counts as an
// answer. An SRV record another writer made with a service without an underscore (`sip`) is
// read at its owner name `sip._tcp.<name>` and has no `srv_place`, so it is addressed by that
// owner name: observed on 2026-12-08 to be the one path its delete takes (`204`; the path of
// the name it was created through was `404`), and the delete that lets the zone be published
// again (module documentation).
fn path_of(
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
) -> (DomainName, Option<DomainName>) {
    if rtype == RecordType::SRV
        && let Some((_, _, at)) = srv_place(zone, name)
    {
        return if at != *zone && underscore_name(&at) {
            (name.clone(), Some(at))
        } else {
            (at, Some(name.clone()))
        };
    }
    (name.clone(), None)
}

fn bad_srv_name() -> Error {
    Error::InvalidInput {
        detail: Detail::constant(
            "the provider takes an SRV record by its service and protocol: the name must begin \
             with two labels that each begin with an underscore, such as _sip._tcp",
        ),
        code: None,
        maybe_applied: false,
    }
}

/// What `set_rrset` refuses before any request for an rrset this API cannot hold or does not
/// publish: an A or AAAA rrset at a name whose leftmost label begins with an underscore, an SRV
/// rrset whose service belongs to such a name (module documentation, "Records the provider
/// accepts and does not publish"), an SRV rrset at a name without the service and protocol
/// labels, and an SRV value with a weight other than 0 (module documentation, "SRV"). The record layer's own checks follow.
pub(super) fn check_set(zone: &DomainName, rrset: &RrSet) -> Result<(), Error> {
    if !rrset.name().is_within(zone) {
        return Ok(());
    }
    if matches!(rrset.rtype(), RecordType::A | RecordType::AAAA) && underscore_name(rrset.name()) {
        return Err(Error::InvalidInput {
            detail: Detail::constant(
                "the provider accepts an A or AAAA record at a name that begins with an \
                 underscore and its name servers never serve it (observed on 2026-12-06), so \
                 it is not written",
            ),
            code: None,
            maybe_applied: false,
        });
    }
    if rrset.rtype() != RecordType::SRV {
        return Ok(());
    }
    let Some((_, _, at)) = srv_place(zone, rrset.name()) else {
        return Err(bad_srv_name());
    };
    if at != *zone && underscore_name(&at) {
        return Err(Error::InvalidInput {
            detail: Detail::constant(
                "the provider accepts an SRV record whose service belongs to a name that begins \
                 with an underscore and then publishes no change of the whole zone while the \
                 record exists (observed on 2026-12-06), so it is not written",
            ),
            code: None,
            maybe_applied: false,
        });
    }
    let weighted = rrset
        .records()
        .iter()
        .filter_map(|data| Srv::from_data(data).ok())
        .any(|srv| srv.weight != 0);
    if weighted {
        return Err(Error::InvalidInput {
            detail: Detail::constant(
                "the provider's API has no field for the weight of an SRV record and serves 0; \
                 only a value with the weight 0 can be written",
            ),
            code: None,
            maybe_applied: false,
        });
    }
    Ok(())
}

/// The body of a create or an update: the fields of `encoded` for the type spelled
/// `type_name`, for SRV with the `service` and the `protocol`.
fn body<'a>(
    type_name: &'a str,
    encoded: &'a Encoded,
    service: Option<(&'a str, &'a str)>,
    ttl: Option<u32>,
) -> NewRecord<'a> {
    let record = NewRecord {
        rtype: type_name,
        ttl,
        ..NewRecord::default()
    };
    match encoded {
        Encoded::Value(value) => NewRecord {
            value: Some(value),
            ..record
        },
        Encoded::Mx { priority, value } => NewRecord {
            value: Some(value),
            priority: Some(*priority),
            ..record
        },
        Encoded::Srv {
            priority,
            port,
            host,
        } => NewRecord {
            service: service.map(|(service, _)| service),
            protocol: service.map(|(_, protocol)| protocol),
            priority: Some(*priority),
            port: Some(*port),
            host: Some(host),
            ..record
        },
    }
}

/// What a write back needs of a listed record: its identifier, its TTL and the fields of its
/// type exactly as the listing stated them.
#[derive(Clone, Debug)]
pub(crate) struct Handle {
    /// The identifier; the listing's schema allows a record without one, which can be read but
    /// neither changed nor deleted.
    id: Option<u64>,
    /// `ttl` as stated, in seconds: what an update that keeps the TTL sends (module
    /// documentation, "TTL").
    ttl: Option<u32>,
    /// `data.value` as stated.
    value: Option<String>,
    /// `data.priority` as stated, when a non-negative whole number.
    priority: Option<u64>,
    /// `data.port` as stated, when a non-negative whole number.
    port: Option<u64>,
    /// `data.host` as stated.
    host: Option<String>,
}

impl Handle {
    fn of(record: &Record) -> Handle {
        Handle {
            id: record.id(),
            ttl: record.ttl(),
            value: record.value().map(str::to_owned),
            priority: record.priority(),
            port: record.port(),
            host: record.host().map(str::to_owned),
        }
    }

    /// The fields of the record's type as listed, for a body that writes them back. An error
    /// when the listing does not state what the type's object requires.
    fn listed(&self, rtype: RecordType) -> Result<Encoded, Error> {
        if rtype == RecordType::SRV {
            return match (self.priority, self.port, self.host.clone()) {
                (Some(priority), Some(port), Some(host)) => Ok(Encoded::Srv {
                    priority,
                    port,
                    host,
                }),
                _ => Err(protocol(
                    "the provider lists the SRV record without a usable priority, port or host, \
                     so it cannot be written back",
                )),
            };
        }
        let value = self
            .value
            .clone()
            .ok_or_else(|| protocol("the provider lists the record without its value"))?;
        if rtype != RecordType::MX {
            return Ok(Encoded::Value(value));
        }
        match self.priority {
            Some(priority) => Ok(Encoded::Mx { priority, value }),
            None => Err(protocol(
                "the provider lists the MX record without a usable priority, so it cannot be \
                 written back",
            )),
        }
    }
}

impl RrsetBase for TimewebCloud {
    fn provider(&self) -> ProviderId {
        ProviderId::TimewebCloud
    }

    fn capabilities(&self) -> &Capabilities {
        &super::meta::META.capabilities
    }

    fn locks(&self) -> &NameLocks {
        &self.locks
    }

    fn can_send(&self, rtype: RecordType, data: &RecordData) -> bool {
        encode(rtype, data).is_some()
    }
}

fn not_sendable() -> Error {
    Error::InvalidInput {
        detail: Detail::constant("the provider's encoding of this record data is not established"),
        code: None,
        maybe_applied: false,
    }
}

fn protocol(text: &'static str) -> Error {
    Error::Protocol {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

/// A record of the operation's type whose stated name may be the operation's name or another.
pub(super) fn ambiguous() -> Error {
    protocol(
        "the provider states a record's name in a form that reads as two different names, and \
         its listings do not tell which; the record cannot be placed",
    )
}

/// The identifier of a record the layer wants to change or delete.
fn identifier(record: &Stored<Handle>) -> Result<u64, Error> {
    record.handle.id.ok_or_else(|| {
        protocol("the provider lists the record without an identifier, so it cannot be changed")
    })
}

/// The fields an update of `record` sends: the new data's encoding, or the record's own as
/// listed. An error for an update the client cannot write: the listing does not state what the
/// type's object requires (a value, an MX priority, the SRV fields).
fn written_back(
    rtype: RecordType,
    record: &Stored<Handle>,
    update: &RecordUpdate<'_>,
) -> Result<Encoded, Error> {
    if update.enable {
        // Every record this client reads is enabled, so the layer never asks for this.
        return Err(protocol("the provider has no disabled records to enable"));
    }
    match update.data {
        Some(data) => encode(rtype, data).ok_or_else(not_sendable),
        // The body is the whole object: the fields go back exactly as they were listed.
        None => record.handle.listed(rtype),
    }
}

/// The `ttl` an update of `record` sends: the requested one, otherwise the record's own exactly
/// as listed.
// Observed against the live API of Timeweb Cloud on 2026-12-06 (plain `PATCH`es of one A
// record): a body without `ttl` set the TTL to 600, from 3600 and again from 120. A `PATCH`
// does not keep a TTL it does not state, so the TTL to keep is always sent; it is left out only
// for a record the listing stated without one (not observed).
fn update_ttl(record: &Stored<Handle>, update: &RecordUpdate<'_>) -> Option<u32> {
    match update.ttl {
        Some(ttl) => api_ttl(Some(ttl)),
        None => record.handle.ttl,
    }
}

impl PerRecord for TimewebCloud {
    type Handle = Handle;
    /// The owner name is the key of every path, so no identifier is carried; the read lists
    /// every record of the name and carries what else is there.
    type Context = Neighbors;

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<RecordsRead<Handle, Neighbors>, Error> {
        let listings = self.api.zone_listings(zone, Some(name)).await?;
        let mut records = Vec::new();
        let mut others = Vec::new();
        for placed in names::place(zone, &listings)? {
            let stated = placed.record.rtype.parse::<RecordType>().ok();
            if placed.owner == Owner::At(name.clone()) {
                if stated == Some(rtype) {
                    records.push(placed.record);
                } else {
                    others.push(stated);
                }
            } else if placed.owner.may_be(name) {
                if stated == Some(rtype) {
                    return Err(ambiguous());
                }
                // Data of another type that may or may not be at the name: of an unknown type,
                // as far as the name is concerned.
                others.push(None);
            }
        }
        // The listings hold the records of the name of every type, and the API documents no
        // disabled records: the other records are all the data there besides this type.
        let neighbors = Neighbors::of(rtype, others);
        let records = records
            .into_iter()
            .map(|record| Stored {
                data: read_record(rtype, record),
                // The API documents no disabled records.
                enabled: true,
                ttl: read_ttl(record.ttl()),
                handle: Handle::of(record),
            })
            .collect();
        Ok(RecordsRead {
            context: neighbors,
            records,
        })
    }

    async fn create(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        _context: &Neighbors,
        data: &RecordData,
        ttl: SetTtl,
    ) -> Result<(), Error> {
        let encoded = encode(rtype, data).ok_or_else(not_sendable)?;
        // Always a number: the setting where the read stated no TTL for the set.
        let ttl = api_ttl(ttl.resolve(self.ttl).or(Some(self.ttl)));
        let type_name = rtype.to_string();
        if rtype == RecordType::SRV {
            let (service, protocol, at) = srv_place(zone, name).ok_or_else(bad_srv_name)?;
            let record = body(&type_name, &encoded, Some((&service, &protocol)), ttl);
            return self.create_at(zone, &at, &record).await;
        }
        let record = body(&type_name, &encoded, None, ttl);
        self.create_at(zone, name, &record).await
    }

    async fn update(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        _context: &Neighbors,
        record: &Stored<Handle>,
        update: &RecordUpdate<'_>,
    ) -> Result<(), Error> {
        let id = identifier(record)?;
        let encoded = written_back(rtype, record, update)?;
        let ttl = update_ttl(record, update);
        let type_name = rtype.to_string();
        let place = srv_place(zone, name).filter(|_| rtype == RecordType::SRV);
        let service = place
            .as_ref()
            .map(|(service, protocol, _)| (service.as_str(), protocol.as_str()));
        let (at, _) = path_of(zone, name, rtype);
        let body = body(&type_name, &encoded, service, ttl);
        match self.api.update_record(&at, id, &body).await? {
            Updated::Done => Ok(()),
            // The record, or the domain, went away after the read; nothing was written.
            Updated::NotFound => Err(Error::Conflict {
                detail: Detail::constant("the record was removed between the read and the update"),
                maybe_applied: false,
            }),
        }
    }

    async fn delete(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        _context: &Neighbors,
        record: &Stored<Handle>,
    ) -> Result<(), Error> {
        let id = identifier(record)?;
        let (at, other) = path_of(zone, name, rtype);
        let mut answer = self.api.delete_record(&at, id).await?;
        if let (Deleted::NotFound, Some(other)) = (&answer, &other) {
            // An SRV record has two names a path can state, and which one the provider takes
            // was observed to depend on the name its service belongs to (`path_of`).
            answer = self.api.delete_record(other, id).await?;
        }
        if let Deleted::NotFound = answer {
            // The record is gone, or the domain is and was created again. Only a new read tells
            // them apart.
            let now = self.read(zone, name, rtype).await?;
            if now.records.iter().any(|r| r.data == record.data) {
                return Err(Error::Conflict {
                    detail: Detail::constant(
                        "the value was found again after its delete was answered \
                         \"not found\"; the domain changed between the read and the delete",
                    ),
                    maybe_applied: false,
                });
            }
        }
        Ok(())
    }

    /// Refuses, before the first write, a plan with a step this client cannot send: an update
    /// or a delete of a record the listing states without an identifier, an update whose body
    /// cannot be written, a create of an SRV record at a name without the service and protocol
    /// labels. Otherwise the steps before it (the creates come first for a type that is not a
    /// singleton) would be applied and the set left half replaced.
    fn check_plan(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        _context: &Neighbors,
        steps: &[Step<'_, Handle>],
    ) -> Result<(), Error> {
        let srv_without_place = rtype == RecordType::SRV && srv_place(zone, name).is_none();
        steps.iter().try_for_each(|step| match step {
            Step::Update { record, update } => {
                identifier(record)?;
                if srv_without_place {
                    return Err(protocol(
                        "the provider lists an SRV record at a name without its service and \
                         protocol, so it cannot be written back",
                    ));
                }
                written_back(rtype, record, update).map(|_| ())
            }
            Step::Delete(record) => identifier(record).map(|_| ()),
            Step::Create { .. } if srv_without_place => Err(bad_srv_name()),
            Step::Create { .. } => Ok(()),
        })
    }

    fn holds_cname(&self, _rtype: RecordType, context: &Neighbors) -> Option<bool> {
        context.holds_cname()
    }

    fn holds_other_data(&self, _rtype: RecordType, context: &Neighbors) -> Option<bool> {
        context.holds_other_data()
    }
}

// ---- Listing -------------------------------------------------------------------------------------

/// A record's TTL as listed; `None` (not stated) for a record without one (a form the schema
/// allows and the live API was not seen to state, module documentation, "TTL") and for a number
/// outside the model's range.
pub(super) fn read_ttl(secs: Option<u32>) -> Option<RrsetTtl> {
    secs.and_then(|secs| RrsetTtl::from_secs(secs).ok())
}

/// The `ttl` a create sends, or an update that changes the TTL: the number.
pub(super) fn api_ttl(ttl: Option<RrsetTtl>) -> Option<u32> {
    ttl.and_then(RrsetTtl::explicit).map(Ttl::as_secs)
}

/// The records of one owner name and type, as the listing gathers them.
struct Group {
    name: Option<DomainName>,
    type_name: String,
    rtype: Option<RecordType>,
    ttl: Option<RrsetTtl>,
    records: Vec<RecordData>,
}

impl TimewebCloud {
    /// `list_rrsets`: the zone's listing and the listing of every subdomain the provider states
    /// for the zone, all pages, each record once, grouped by owner name and type (see the module
    /// documentation, which also says which records this cannot find).
    pub(super) async fn list_zone(&self, zone: &DomainName) -> Result<ZoneListing, Error> {
        rrsets::check_list(self, zone)?;
        let mut listings = self.api.zone_listings(zone, None).await?;
        // The zone's listing states SRV records without their names; the ones no other listing
        // placed may be at the zone itself, which the listing of that name settles (`names.rs`,
        // "SRV records in the zone's listing").
        for name in names::srv_owners_to_ask(zone, &listings)? {
            if let Some(listed) = self.api.listing_of(&name).await? {
                listings.push(listed);
            }
        }
        let mut groups: BTreeMap<(String, String), Group> = BTreeMap::new();
        // The rrsets an ambiguous record may belong to: (name, type key).
        let mut uncertain: BTreeSet<(DomainName, String)> = BTreeSet::new();
        for placed in names::place(zone, &listings)? {
            let record = placed.record;
            let rtype = record.rtype.parse::<RecordType>().ok();
            // Spellings of one type that mean the same land in one group.
            let type_key = rtype.map_or_else(|| format!("raw:{}", record.rtype), |t| t.to_string());
            let (name, name_key) = match placed.owner {
                Owner::At(name) => {
                    let key = name.as_str().to_owned();
                    (Some(name), key)
                }
                Owner::Ambiguous(relative, full) => {
                    let key = format!("ambiguous:{relative}|{full}");
                    uncertain.insert((relative, type_key.clone()));
                    uncertain.insert((full, type_key.clone()));
                    (None, key)
                }
                Owner::Unplaced => (
                    None,
                    format!("raw:{}", record.subdomain().unwrap_or_default()),
                ),
            };
            let data = match rtype {
                Some(rtype) => read_record(rtype, record),
                // A type name that maps to no record type is skipped by the listing whatever
                // the record holds; the data is then never parsed.
                None => RecordData::non_canonical(record.value().unwrap_or_default()),
            };
            let ttl = read_ttl(record.ttl());
            let group = groups.entry((name_key, type_key)).or_insert_with(|| Group {
                name,
                type_name: record.rtype.clone(),
                rtype,
                ttl: None,
                records: Vec::new(),
            });
            // The smallest TTL of the set (design section 3.6, `TtlSupport::PerRecord`).
            group.ttl = Listing::smallest_ttl([group.ttl, ttl]);
            group.records.push(data);
        }
        let mut listing = Listing::new(zone);
        for ((_, type_key), group) in groups {
            let type_name = group
                .rtype
                .map_or(group.type_name, |rtype| rtype.to_string());
            match group.name {
                // An ambiguous record may belong to this rrset: what the rrset holds is not
                // known, and `get_rrset` answers `Error::Protocol` for it.
                Some(name) if uncertain.contains(&(name.clone(), type_key)) => {
                    listing.skip(name, &type_name, SkipReason::NotPlainRecords);
                }
                name => listing.push(name, &type_name, group.ttl, group.records),
            }
        }
        listing.finish(ProviderId::TimewebCloud)
    }
}

#[cfg(test)]
mod tests {
    use super::{Encoded, body, check_set, encode, path_of, read_record, srv_place};
    use crate::error::ErrorKind;
    use crate::name::DomainName;
    use crate::providers::timeweb_cloud::api::Record;
    use crate::record::{RecordData, RecordType, RrSet};

    fn record(rtype: &str, value: &str, priority: serde_json::Value) -> Record {
        serde_json::from_value(serde_json::json!({
            "id": 1, "type": rtype, "ttl": 600,
            "data": {"subdomain": "www", "value": value, "priority": priority}
        }))
        .unwrap()
    }

    fn read(rtype: RecordType, value: &str, priority: serde_json::Value) -> RecordData {
        read_record(rtype, &record(&rtype.to_string(), value, priority))
    }

    fn data(rtype: RecordType, text: &str) -> RecordData {
        RecordData::parse(rtype, text).unwrap()
    }

    #[test]
    fn each_type_reads_into_canonical_text() {
        let none = serde_json::Value::Null;
        for (rtype, api, priority, canonical) in [
            (RecordType::A, "192.0.2.1", none.clone(), "192.0.2.1"),
            (
                RecordType::AAAA,
                "2001:DB8:0::1",
                none.clone(),
                "2001:db8::1",
            ),
            (
                RecordType::CNAME,
                "Target.example.net",
                none.clone(),
                "target.example.net.",
            ),
            (
                RecordType::CNAME,
                "target.example.net.",
                none.clone(),
                "target.example.net.",
            ),
            (
                RecordType::MX,
                "mail.example.org",
                serde_json::json!(10),
                "10 mail.example.org.",
            ),
            (
                RecordType::MX,
                "mail.example.org",
                serde_json::json!(10.0),
                "10 mail.example.org.",
            ),
            (
                RecordType::TXT,
                "v=spf1 -all",
                none.clone(),
                "\"v=spf1 -all\"",
            ),
            (
                RecordType::TXT,
                "\"quoted\" \"two\"",
                none.clone(),
                "\"quotedtwo\"",
            ),
        ] {
            let got = read(rtype, api, priority);
            assert!(got.is_canonical(), "{rtype} {api}");
            assert_eq!(got.as_str(), canonical, "{rtype} {api}");
        }
    }

    #[test]
    fn unparseable_fields_are_non_canonical() {
        for (rtype, api, priority, kept) in [
            (
                RecordType::A,
                "not an address",
                serde_json::Value::Null,
                "not an address",
            ),
            (RecordType::CNAME, "@", serde_json::Value::Null, "@"),
            (
                RecordType::MX,
                "mail.example.org",
                serde_json::Value::Null,
                "mail.example.org",
            ),
            (
                RecordType::MX,
                "mail.example.org",
                serde_json::json!(70000),
                "70000 mail.example.org",
            ),
            (
                RecordType::MX,
                "mail.example.org",
                serde_json::json!(1.5),
                "1.5 mail.example.org",
            ),
            (
                RecordType::SRV,
                "sip.example.org",
                serde_json::json!(10),
                "sip.example.org",
            ),
        ] {
            let got = read(rtype, api, priority);
            assert!(!got.is_canonical(), "{rtype} {api}");
            assert_eq!(got.as_str(), kept, "{rtype} {api}");
        }
    }

    #[test]
    fn each_type_writes_the_documented_fields() {
        for (rtype, text, value, priority) in [
            (RecordType::A, "192.0.2.1", "192.0.2.1", None),
            (RecordType::AAAA, "2001:db8::1", "2001:db8::1", None),
            (
                RecordType::CNAME,
                "target.example.net.",
                "target.example.net",
                None,
            ),
            (
                RecordType::MX,
                "10 mail.example.org.",
                "mail.example.org",
                Some(10),
            ),
            (RecordType::TXT, "\"v1\"", "v1", None),
        ] {
            let encoded = encode(rtype, &data(rtype, text)).unwrap();
            let expected = match priority {
                Some(priority) => Encoded::Mx {
                    priority,
                    value: value.to_owned(),
                },
                None => Encoded::Value(value.to_owned()),
            };
            assert_eq!(encoded, expected, "{rtype} {text}");
            // Read back through the same fields, the value is the same.
            let priority = priority.map_or(serde_json::Value::Null, |p| serde_json::json!(p));
            assert_eq!(read(rtype, value, priority), data(rtype, text), "{rtype}");
        }
    }

    #[test]
    fn values_without_an_established_encoding_are_not_sent() {
        for (rtype, text) in [
            (RecordType::MX, "0 ."),
            (RecordType::CNAME, "a\\.b.example.net."),
            // What the API refuses or would change: a space at either end, `"`, `\`.
            (RecordType::TXT, "\" lead\""),
            (RecordType::TXT, "\"trail \""),
            (RecordType::TXT, "\"two  spaces\""),
            (RecordType::TXT, "\"quo\\\"te\""),
            (RecordType::TXT, "\"back\\\\slash\""),
            // An SRV weight other than 0: the API has no field for it.
            (RecordType::SRV, "1 5 5060 sip.example.org."),
            (RecordType::SRV, "1 0 5060 ."),
            (RecordType::CAA, "0 issue \"ca.example.net\""),
            (RecordType::NS, "ns1.example.net."),
            (RecordType::TLSA, "3 1 1 0a1b"),
        ] {
            assert!(
                encode(rtype, &data(rtype, text)).is_none(),
                "{rtype} {text}"
            );
        }
        assert!(encode(RecordType::A, &RecordData::non_canonical("x")).is_none());
    }

    /// TXT values the live API was observed to store as sent on 2026-12-06: with a space
    /// inside, and of more than 255 octets, which goes out as one `value` and reads back, from
    /// one `value`, as the same data.
    #[test]
    fn txt_values_with_spaces_and_long_values_are_sent_as_they_are() {
        let long = "a".repeat(300);
        for value in [
            "two words",
            "v=spf1 include:_spf.example.net ~all",
            long.as_str(),
        ] {
            let wanted = crate::record::Txt::new(value).unwrap().to_data().unwrap();
            assert_eq!(
                encode(RecordType::TXT, &wanted),
                Some(Encoded::Value(value.to_owned())),
                "{value}"
            );
            let listed = read(RecordType::TXT, value, serde_json::Value::Null);
            assert_eq!(listed, wanted, "{value}");
        }
    }

    fn dn(s: &str) -> DomainName {
        DomainName::parse(s).unwrap()
    }

    /// An SRV record as the live API was observed to list it on 2026-12-06 (invented values).
    fn srv_listed() -> Record {
        serde_json::from_value(serde_json::json!({
            "data": {"host": "sip.example.net", "port": 5060, "priority": 10,
                     "protocol": "_TCP", "service": "_sip"},
            "id": 7001, "ttl": 600, "type": "SRV", "fqdn": "voice.example.org"
        }))
        .unwrap()
    }

    #[test]
    fn an_srv_record_reads_with_the_weight_zero() {
        let got = read_record(RecordType::SRV, &srv_listed());
        assert!(got.is_canonical());
        assert_eq!(got.as_str(), "10 0 5060 sip.example.net.");
        // Without one of the three fields it is non-canonical data.
        let partial: Record = serde_json::from_value(serde_json::json!({
            "data": {"host": "sip.example.net", "priority": 10,
                     "protocol": "_TCP", "service": "_sip"},
            "id": 7001, "ttl": 600, "type": "SRV", "fqdn": "voice.example.org"
        }))
        .unwrap();
        let got = read_record(RecordType::SRV, &partial);
        assert!(!got.is_canonical());
        assert_eq!(got.as_str(), "sip.example.net");
    }

    #[test]
    fn an_srv_value_writes_the_observed_body() {
        let value = data(RecordType::SRV, "10 0 5060 sip.example.net.");
        let encoded = encode(RecordType::SRV, &value).unwrap();
        assert_eq!(
            encoded,
            Encoded::Srv {
                priority: 10,
                port: 5060,
                host: "sip.example.net".to_owned()
            }
        );
        let sent =
            serde_json::to_value(body("SRV", &encoded, Some(("_sip", "_tcp")), None)).unwrap();
        // The body the live API accepted on 2026-12-06: no `weight`, no `value`, no `ttl`.
        assert_eq!(
            sent,
            serde_json::json!({
                "type": "SRV", "service": "_sip", "protocol": "_tcp",
                "priority": 10, "port": 5060, "host": "sip.example.net"
            })
        );
        // The bodies of the other types carry their own fields only.
        let mx = encode(RecordType::MX, &data(RecordType::MX, "10 mx.example.net.")).unwrap();
        assert_eq!(
            serde_json::to_value(body("MX", &mx, None, Some(300))).unwrap(),
            serde_json::json!({"type": "MX", "value": "mx.example.net", "priority": 10, "ttl": 300})
        );
        let a = encode(RecordType::A, &data(RecordType::A, "192.0.2.1")).unwrap();
        assert_eq!(
            serde_json::to_value(body("A", &a, None, None)).unwrap(),
            serde_json::json!({"type": "A", "value": "192.0.2.1"})
        );
    }

    #[test]
    fn an_srv_name_gives_the_service_the_protocol_and_the_path() {
        let zone = dn("example.org");
        assert_eq!(
            srv_place(&zone, &dn("_sip._tcp.voice.example.org")),
            Some((
                "_sip".to_owned(),
                "_tcp".to_owned(),
                dn("voice.example.org")
            ))
        );
        assert_eq!(
            srv_place(&zone, &dn("_sip._tcp.example.org")),
            Some(("_sip".to_owned(), "_tcp".to_owned(), zone.clone()))
        );
        for name in [
            "example.org",
            "voice.example.org",
            "_sip.example.org",
            "_sip.tcp.example.org",
            "sip._tcp.example.org",
            "_tcp.example.org",
        ] {
            assert_eq!(srv_place(&zone, &dn(name)), None, "{name}");
        }
        // The two labels reach into the zone's own name: nothing is left for the path.
        assert_eq!(
            srv_place(&dn("_tcp.example.org"), &dn("_sip._tcp.example.org")),
            None
        );
        // The path of an update or a delete, and the other name a delete tries.
        let owner = dn("_sip._tcp.voice.example.org");
        assert_eq!(
            path_of(&zone, &owner, RecordType::SRV),
            (dn("voice.example.org"), Some(owner.clone()))
        );
        assert_eq!(
            path_of(&zone, &dn("_sip._tcp.example.org"), RecordType::SRV),
            (zone.clone(), Some(dn("_sip._tcp.example.org")))
        );
        // Below a name that begins with an underscore: the owner name first (observed against
        // the live API on 2026-12-06: the other path is "not found").
        let hidden = dn("_sip._tcp._p.example.org");
        assert_eq!(
            path_of(&zone, &hidden, RecordType::SRV),
            (hidden.clone(), Some(dn("_p.example.org")))
        );
        assert_eq!(path_of(&zone, &owner, RecordType::TXT), (owner, None));
        assert_eq!(
            path_of(&zone, &dn("voice.example.org"), RecordType::SRV),
            (dn("voice.example.org"), None)
        );
    }

    #[test]
    fn an_srv_set_the_api_cannot_hold_is_refused_before_any_request() {
        let zone = dn("example.org");
        let set = |name: &str, values: &[&str]| {
            RrSet::new(
                dn(name),
                RecordType::SRV,
                None,
                values.iter().map(|v| data(RecordType::SRV, v)),
            )
            .unwrap()
        };
        let kind = |rrset: &RrSet| check_set(&zone, rrset).map_err(|e| e.kind());
        assert_eq!(
            kind(&set(
                "_sip._tcp.voice.example.org",
                &["10 0 5060 sip.example.net."]
            )),
            Ok(())
        );
        // A weight other than 0, also beside a value that could be written.
        assert_eq!(
            kind(&set(
                "_sip._tcp.voice.example.org",
                &["10 0 5060 sip.example.net.", "10 20 5061 sip2.example.net."]
            )),
            Err(ErrorKind::InvalidInput)
        );
        // A name without the service and protocol labels, or with one of them without its
        // underscore: the service `sip` stopped the zone's publication (observed against the
        // live API on 2026-12-07 and 2026-12-08).
        for name in [
            "voice.example.org",
            "sip._tcp.voice.example.org",
            "_sip.tcp.voice.example.org",
            "sip.tcp.voice.example.org",
            "sip._tcp.example.org",
        ] {
            assert_eq!(
                kind(&set(name, &["10 0 5060 sip.example.net."])),
                Err(ErrorKind::InvalidInput),
                "{name}"
            );
        }
        // A service that belongs to a name beginning with an underscore: the record would stop
        // the zone's publication (observed against the live API on 2026-12-06).
        for name in ["_sip._tcp._p.example.org", "_sip._tcp._p.voice.example.org"] {
            assert_eq!(
                kind(&set(name, &["10 0 5060 sip.example.net."])),
                Err(ErrorKind::InvalidInput),
                "{name}"
            );
        }
        // At the zone itself and below an ordinary name it is written.
        assert_eq!(
            kind(&set(
                "_sip._tcp.example.org",
                &["10 0 5060 sip.example.net."]
            )),
            Ok(())
        );
        // An A or AAAA set at a name that begins with an underscore is never served.
        for (rtype, value) in [
            (RecordType::A, "192.0.2.1"),
            (RecordType::AAAA, "2001:db8::1"),
        ] {
            let at =
                |name: &str| RrSet::new(dn(name), rtype, None, vec![data(rtype, value)]).unwrap();
            assert_eq!(
                check_set(&zone, &at("_u.example.org")).map_err(|e| e.kind()),
                Err(ErrorKind::InvalidInput)
            );
            assert_eq!(
                check_set(&zone, &at("u_v.example.org")).map_err(|e| e.kind()),
                Ok(())
            );
        }
        // A name outside the zone is the record layer's to refuse.
        assert_eq!(
            kind(&set(
                "_sip._tcp.example.net",
                &["10 20 5060 sip.example.net."]
            )),
            Ok(())
        );
        // Other types are not looked at.
        let a = RrSet::new(
            dn("voice.example.org"),
            RecordType::A,
            None,
            vec![data(RecordType::A, "192.0.2.1")],
        )
        .unwrap();
        assert_eq!(check_set(&zone, &a).map_err(|e| e.kind()), Ok(()));
    }
}
