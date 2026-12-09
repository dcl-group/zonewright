//! Record-level operations: the `PerRecord` shape of the record layer (`crate::rrsets`) over the
//! record API, the listing of a zone, and the mapping between the API's record fields and
//! `RecordData`.
//!
//! The native unit is the individual record with an identifier, hence the per-record shape,
//! `Preconditions::ReadThenWrite` and no `atomic_rrset_write`: replacing an rrset is several
//! requests, creates first and deletes last (the record layer decides the order). The record
//! layer does the checks, takes the per-name lock, reads, evaluates the expectation and computes
//! the requests; this file turns them into the API's calls:
//!
//! - read: `GET …/records?type=&name=`, every page, an exact name and type match on the client's
//!   side as well (the filters' exactness is not documented; observed on 2026-12-08, see
//!   `api.rs`, they are exact);
//! - create: `POST …/records`, sent once, with the absolute name (the form `txt.rs` sends, see
//!   `api::NewRecord`), the type's fields and the TTL the layer chose;
//! - update: `PATCH …/records/{id}`, sent once, with the type and the attributes that change (a
//!   TTL, or the value of a CNAME replaced in place); for a CNAME, MX, NS or CAA record the value
//!   is stated again in every edit, because the API checks the form of `data` on an edit too (see
//!   "Edits" below). A `404` means the record went away after the read: nothing was written,
//!   `Error::Conflict`, and the caller's repeat reads again;
//! - delete: `DELETE …/records/{id}`, repeated by the transport (idempotent). A `404` counts as
//!   done only when a new read finds no record with the value at the name: the domain may have
//!   been deleted and created again with the value under a new identifier.
//!
//! # Fields per type
//!
//! The API carries a value in `data` plus, for some types, `priority`, `port`, `weight`, `flags`
//! and `tag` (OpenAPI `models/domain_record.yml`). Which type uses which field, and how `data` is
//! spelled, is taken from these sources, all opened for this client:
//!
//! - "API": the reference, <https://docs.digitalocean.com/reference/api/reference/domain-records/>,
//!   and the OpenAPI description it is built from (<https://github.com/digitalocean/openapi>,
//!   commit `9981928`, `specification/resources/domains/`): the field descriptions, the required
//!   fields per type (`models/domain_record_types.yml`), the examples (`examples.yml`: an answer
//!   with `NS` data `ns1.digitalocean.com`, without a trailing dot, and `A` data `1.2.3.4`);
//! - "dns-update": `src/providers/digitalocean.rs` at commit `f46313b` (lines 73 to 104 the
//!   fields per type, lines 329 to 335 and 373 to 408 the values it sends: host names made
//!   absolute with a trailing dot, CAA as flags, tag and the bare value);
//! - "lego": `providers/dns/digitalocean/digitalocean.go` line 129 (TXT: the value itself in
//!   `data`);
//! - "limits": <https://docs.digitalocean.com/products/networking/dns/details/limits/> (CAA: no
//!   `;` as the value and no name-value parameters after the CA name).
//!
//! | Type  | Canonical text from the API's fields  | Source                  |
//! | ----- | ------------------------------------- | ----------------------- |
//! | A     | `data`, the address                   | API, dns-update         |
//! | AAAA  | `data`, the address                   | API, dns-update         |
//! | CNAME | `data`, the target (1)                | dns-update              |
//! | NS    | `data`, the name server (1)           | API example, dns-update |
//! | MX    | `<priority> <data>` (1)               | API, dns-update         |
//! | SRV   | `<priority> <weight> <port> <data>`   | API, dns-update         |
//! | CAA   | `<flags> <tag> "<data>"` (2)          | API, limits, observed   |
//! | TXT   | `data`, the value itself (3)          | lego, observed          |
//! | SOA   | `data`, read only (4)                 | API                     |
//!
//! (1) Written absolute with a trailing dot. (2) `data` is the bare property value for `iodef`;
//! for `issue` and `issuewild` it is the CA's domain name with a final dot, which is not part of
//! the value (see "CAA" below). (3) TXT dialect `Raw` on write and on read (see "TXT" below). (4) Through the
//! strict parser, else non-canonical.
//!
//! Reading: a host name in `data` without a trailing dot is absolute (the API's own NS example
//! states `ns1.digitalocean.com`), which is how `RecordData::parse` reads it. Observed against
//! the live API of DigitalOcean on 2026-12-06 (a probe of plain requests): an MX record created
//! with `data` `mx.example.net.` is stated `mx.example.net`; a CNAME record created with
//! `www.<zone>.` is stated `www.<zone>`, absolute without the final dot and not relative to the
//! domain; the NS records of the domain itself are stated `ns1.digitalocean.com`; a CAA record
//! with the tag `issue` created with `letsencrypt.org.` is stated `letsencrypt.org`. In the live
//! tests of that day every target inside the zone, outside it and the zone itself read back
//! equal to what was written. Observed against the live API of DigitalOcean on 2026-12-07 (a
//! probe of plain requests, the create answer, a read by identifier and the listing filtered by
//! name and type): names and host names sent in upper case are stated in lower case (`name`
//! `UP.<label>` as `up.<label>`, `_SIP._TCP.<label>` as `_sip._tcp.<label>`, an NS and an SRV
//! target `NS1.EXAMPLE.NET.` as `ns1.example.net`, without the final dot); an AAAA address
//! `2001:DB8::AB` is stated `2001:db8::ab`; a wildcard name is stated `*.<label>`; two A records
//! of one name are listed in the order they were created. The client sends names in lower case
//! and compares values in canonical form, so none of this changes what it reads. A host name
//! stated as exactly `@` is the domain itself (see `stated_host`). Observed against the live API
//! of DigitalOcean on 2026-12-08 (a probe of plain requests, the create answer and a read by
//! identifier): a CNAME, an MX, an NS and an SRV record below the label whose target was the
//! domain itself, sent as `<zone>.`, were each stated with `data` `@`. Text the parser refuses — a missing `priority`, a
//! field out of range — is kept as non-canonical data (design section 4.9): listed, compared by
//! text, written back only as it is.
//!
//! Writing stays within what the sources show, and [`RrsetBase::can_send`] refuses everything
//! else with `Error::InvalidInput` before any write:
//!
//! - host names: absolute with a trailing dot, never the root and never with a backslash
//!   escape. Observed against the live API of DigitalOcean on 2026-12-08 (a probe of plain
//!   requests): an MX record with `data` `.` was refused (`422`, "record hostname is missing");
//!   an SRV record with the target `.` and priority, weight and port 0 was taken, stated `.`
//!   and, in a second probe the same day (`served`), served as `0 0 0 .`, so that form, the SRV
//!   "no service", is sent; the root as any other SRV target is not. The same
//!   probe saw MX, CNAME and NS `data` without the final dot refused (`422`, "Data needs to end
//!   with a dot (.)"), and an SRV target without it taken as relative to the domain
//!   (`sip.example.net` stated `sip.example.net.<zone>`), which the client's final dot rules
//!   out;
//! - TXT: the value itself as `data`, for every value the API was observed to take as it is
//!   (see "TXT" below); a value with a backslash and the few forms that were not observed are
//!   refused. The TXT value operations follow the same rule;
//! - CAA: the tags `issue`, `issuewild` and `iodef` (the API: "Valid values are ..."), flags 0 to
//!   255, and a value of printable ASCII without space, `"`, `\` and `;` (limits: no `;` value and
//!   no parameters); for `issue` and `issuewild` the value must also be a domain name without a
//!   final dot (see "CAA" below).
//!
//! # TXT
//!
//! Observed against the live API of DigitalOcean on 2026-12-06 (a probe of plain requests: a
//! create with each `data`, the `data` of the answer and of a later listing, and what a name
//! server of the zone served). The API takes `data` as the value itself, with no quoting or
//! escaping of its own, states it back exactly as sent, and serves its octets:
//!
//! - `plain`, `two words` and `semi;colon` are each served as one string with that text;
//! - a double quote is an octet like any other: `a"b` is served as the string `a"b`, and
//!   `"quoted plain"` and `"two words"`, sent with the quote characters, are served as strings
//!   that contain the quotes; `"part one" "part two"` is one string with both pairs of quotes
//!   and the space in it;
//! - `café` in UTF-8 is stated back as sent and served as its octets;
//! - 300 times `x` is stated back as sent and served as two character-strings of 255 and 45
//!   octets;
//! - every `data` with a backslash was answered `422` `unprocessable_entity`, "Data does not
//!   support newlines" (the data had no newline): `"a\"b"`, `"a\\b"`, `a\b` and
//!   `"caf\195\169"`.
//!
//! So the client reads `data` as the value, quotes included (dialect `Raw`; until then it read
//! `data` that begins with a quote as zone-file text, which would have dropped quotes the value
//! holds), and writes a value as its text. The record model holds a TXT value as its octets and
//! not as a list of strings (design section 4.4), so a long value compares equal to what the
//! name servers serve in pieces of 255 octets. Refused with `Error::InvalidInput`
//! (`sendable_txt`), by `set_rrset` after its read and before any write, and by the TXT value
//! operations before any request:
//!
//! - a value with a backslash: the API refuses it;
//! - a value that is not valid UTF-8: JSON text cannot carry it and the API has no escape;
//! - an empty value: the API refuses it;
//! - a value with a control character: a tab is stored but not served as sent, and the refusal
//!   above names newlines.
//!
//! Observed against the live API of DigitalOcean on 2026-12-07 (a probe of plain requests, a
//! create with each `data`, the `data` of the answer and of a read by identifier, and what each
//! of the zone's three name servers served): ` zw-probe-lead` and `zw-probe-trail `, a space at
//! the start or at the end, were stated back as sent and served so by every server, so the
//! client writes such a value; an empty `data` was answered `422` `unprocessable_entity`, "Data
//! can't be blank"; `zw-probe<TAB>tab` was stated back as sent and served as `zw-probettab` by
//! every server. `zw-probe  two`, two spaces in a row, was stated back as sent and served so by
//! every server (a second run of the probe the same day); the client writes it, as it writes
//! every value with spaces inside.
//!
//! Observed against the live API of DigitalOcean on 2026-12-08 (the same kind of probe): a
//! value with a double quote at the start only and one with it at the end only, and values of
//! exactly 255 and 256 octets, were stated back and served as sent, which the client writes; a
//! line feed was refused (`422`, "Data does not support newlines"); a carriage return, the
//! octets 0x01, 0x07 and 0x7f were stated back as sent and served altered by every server
//! (`zw-probe<CR>cr` as `zw-probercr`, `<0x01>` as `x01`, `<0x07>` as `a`, `<0x7f>` as `x7f`), so
//! control characters stay refused.
//!
//! The longest value observed is 300 octets; the client sets no bound of its own below the
//! record model's, and a longer value the API refuses comes back as `Error::Rejected`.
//!
//! # CAA
//!
//! Observed against the live API of DigitalOcean on 2026-12-06 (`live_digitalocean_assumptions`):
//! a create of a CAA record with the tag `issue` and `data` `letsencrypt.org`, and one with the
//! flags 128 and `data` `ca.example.net`, was answered `422` `unprocessable_entity`, "Data needs
//! to be a FQDN with issue or issuewild"; a create with the tag `iodef` and `data`
//! `mailto:security@example.net` was accepted, read back equal and served by the name servers.
//! dns-update (digitalocean.rs lines 398 to 405) sends the bare value for every tag, which the
//! API therefore refuses for two of them. DigitalOcean's own Terraform provider
//! (`digitalocean/domain/resource_record.go` at commit `5c5eea1`, lines 218 to 222) appends a
//! final dot to the `data` of a CAA record it reads, so its users state the CA's domain with the
//! dot.
//!
//! The client therefore sends the value of an `issue` or `issuewild` record with a final dot
//! appended, and removes one final dot from the `data` of such a record it reads: the value in
//! the record model is the one RFC 8659 defines (`letsencrypt.org`), with or without the dot in
//! the API's answer. Observed against the live API of DigitalOcean on 2026-12-06 (the second run
//! of `live_digitalocean_assumptions`): sets with `0 issue "letsencrypt.org"`, `0 issuewild
//! "ca.example.net"` and `128 issue "ca.example.net"`, sent with the dot, were created, read back
//! equal through the client and served by the name servers as the value without the dot. The
//! API's answer states the value without the dot (a probe of plain requests the same day: a
//! record created with `letsencrypt.org.` is stated `letsencrypt.org`); the client reads both
//! forms. A value that is refused after the read and before any write, with
//! `Error::InvalidInput`, because no source shows a form the API takes for it:
//!
//! - an empty value: the API refuses it (below). `;` ("no CA may issue"), which the limits page
//!   says is not supported, was taken and served (observed on 2026-12-08, below) and is sent;
//! - a value with parameters (`ca.example.net; account=1`): the limits page says name-value
//!   parameters are not supported;
//! - an `issue` or `issuewild` value that is not a domain name, or that ends with a dot itself:
//!   the dot the client would append and the one it removes on a read could not be told apart.
//!
//! Observed against the live API of DigitalOcean on 2026-12-08 (a probe of plain requests, one
//! create each): `issue` with `ca.example.net; account=1` was refused (`422`, "Data needs to be
//! a FQDN with issue or issuewild"), with empty `data` refused ("Data can't be blank and Data
//! needs to be a FQDN with issue or issuewild"), with `ca.example.net..` refused ("must be a
//! fully qualified domain name"), and without the final dot refused (the FQDN text), as the
//! client expects; `issue` with `;` alone was taken and stated `;`; a second probe the same day
//! (`served`) found `issue ";"` and `issuewild ";"` served by the three name servers as sent, so
//! the client sends that value; the tags `issuemail` and `contactemail` were
//! refused ("Tag must be issue, issuewild, or iodef"), which the client does not send; the flags
//! 1, 64 and 255 were taken and 256 refused ("Flags must be an integer between 0 and 255"): the
//! client sends any flags from 0 to 255.
//!
//! # Edits
//!
//! Observed against the live API of DigitalOcean on 2026-12-06
//! (`live_digitalocean_assumptions`): a `PATCH` of an MX record that carried the type and a new
//! `ttl` and no `data` was answered `422` `unprocessable_entity`, "Data needs to end with a dot
//! (.)". The record had been created with `data` `host.<label>.<zone>.` or `mx.example.net.`,
//! ending with the dot, and the create was accepted and the record served. So the API checks the
//! `data` of the whole record on an edit, and what it keeps for an MX record created with the
//! final dot does not pass that check. The same `PATCH` with the type and a `ttl` alone was
//! answered `200` for the two records of an A set and of an SRV set, and a `PATCH` of a CNAME
//! record with the type and a new `data` ending with the dot was answered `200`.
//!
//! The client therefore states the value again, in the form a create sends, in every edit of a
//! CNAME, MX, NS or CAA record (`restated_in_an_edit`). For MX this is what the refusal asks
//! for. Observed against the live API of DigitalOcean on 2026-12-06 (the second run of
//! `live_digitalocean_assumptions`), each a change of the TTL alone answered `200` and read back
//! with the value unchanged: an MX edit with `data` ending with the dot, `priority` and `ttl`;
//! an NS and a CNAME edit with `data` ending with the dot and `ttl`; a CAA edit with `flags`,
//! `tag`, `ttl` and `data` (with the final dot for `issue` and `issuewild`, bare for `iodef`);
//! and an A, AAAA, SRV and TXT edit with the type and the TTL alone, which is how the client
//! edits those four types. Observed against the live API of DigitalOcean on 2026-12-08 (a probe
//! of plain requests): an edit with the type and a `ttl` alone was refused for an NS and a CNAME
//! record (`422`, "Data needs to end with a dot (.)") and for a CAA `issue` record ("Data needs
//! to be a FQDN with issue or issuewild"), and taken for a CAA `iodef` record; the API keeps
//! those values without the final dot, as for MX, and checks them again on every edit, which is
//! what the client's restating answers. A record whose stored value the
//! client cannot encode (non-canonical data) is edited with the type and the TTL alone, and the
//! API's answer stands.
//!
//! The API documents no record that is disabled, no comment and no other attribute the model
//! does not carry; per-record TTLs are the one, and the layer keeps them: a write without a TTL
//! leaves every record's own, a write with one sets it on every record (design section 3.6).
//!
//! SOA: "Can only have ttl changed, cannot be deleted" (the API's record type table): read only
//! as an rrset; `soa.rs` changes its TTL through `update_soa`.
//!
//! # The zone apex
//!
//! The NS rrset at the apex holds the provider's name servers ("NS records pointing at
//! DigitalOcean's name servers are automatically created",
//! <https://docs.digitalocean.com/products/networking/dns/how-to/manage-records/>), as ordinary
//! records. Observed against the live API of DigitalOcean on 2026-12-09 in a throwaway domain
//! that was never delegated: a create of `{"type":"NS","name":"@","data":"<host>.","ttl":1800}`
//! was answered `201`, listed as a fourth NS record at `@` (`data` without the final dot) and
//! served; its delete by identifier was answered `204`; the delete of one of the provider's own
//! three records was answered `204`, the listing then held two and the servers converged on
//! them; the same record created again was answered `201` with a new identifier. So the record
//! layer writes the set under `Expect::Matches` (`Capabilities::apex_ns`), creates first and
//! deletes last, so the set is never empty; an NS record at the apex is created with the name
//! `@`, the form observed. Nothing keeps the provider's servers in the set.
//!
//! DS, TLSA and the other types are not documented
//! for the API: a listing carries them, they cannot be read alone or written. Observed against
//! the live API of DigitalOcean on 2026-12-08 (a probe of plain requests): a create of TLSA, DS,
//! HTTPS, SSHFP, ALIAS, of an unknown type and without a type was refused (`422`, "Record type
//! is not included in the list"), a create of SOA below the zone ("record type is invalid"); the
//! zone's SOA is listed with the name `@`, `data` `1800` and the TTL 1800.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::{DomainName, TargetName};
use crate::provider::ZoneListing;
use crate::record::{Caa, Mx, RecordData, RecordType, RrsetTtl, Srv, Ttl, Txt, TxtDialect};
use crate::redact::Detail;
use crate::rrsets::{
    self, Listing, PerRecord, RecordUpdate, RecordsRead, RrsetBase, SetTtl, Stored,
};

use super::api::{Extra, NewRecord, Record, RecordPatch, Written, normalize_name};
use super::client::{DigitalOcean, create_ttl};

/// How TXT data is read: `data` is the value itself, quotes included (module documentation,
/// "TXT": observed against the live API on 2026-12-06).
pub(super) const TXT_READ: TxtDialect = TxtDialect::Raw;

/// How TXT data is written: the value itself (lego digitalocean.go line 129; module
/// documentation, "TXT").
pub(super) const TXT_WRITE: TxtDialect = TxtDialect::Raw;

/// The client sends this TXT value: valid UTF-8 of at least one character, without a backslash
/// and without a control character (module documentation, "TXT": the API refuses a backslash
/// and an empty value, and does not serve a tab as stored). A space at either end is sent.
pub(super) fn sendable_txt(value: &Txt) -> bool {
    value
        .as_str()
        .is_some_and(|text| !text.is_empty() && !text.chars().any(|c| c == '\\' || c.is_control()))
}

/// The CAA tags the API accepts.
// Source: OpenAPI `models/domain_record.yml`, `tag`: "Valid values are "issue", "issuewild", or
// "iodef"".
const CAA_TAGS: &[&str] = &["issue", "issuewild", "iodef"];

// ---- Reading -------------------------------------------------------------------------------------

/// A value as the API returned it: canonical where the type's fields parse, non-canonical
/// otherwise (see the module documentation).
pub(super) fn read_record(rtype: RecordType, record: &Record, zone: &DomainName) -> RecordData {
    let data = record.data.as_deref().unwrap_or_default();
    match rtype {
        RecordType::A => read_a(data),
        RecordType::AAAA => read_aaaa(data),
        RecordType::CNAME => read_cname(stated_host(data, zone)),
        RecordType::NS => read_ns(stated_host(data, zone)),
        RecordType::MX => read_mx(record, stated_host(data, zone)),
        RecordType::SRV => read_srv(record, stated_host(data, zone)),
        RecordType::CAA => read_caa(record, data),
        RecordType::TXT => read_txt(data),
        other => read_other(other, data),
    }
}

/// The host name in the `data` of a CNAME, NS, MX or SRV record: exactly `@` is the domain
/// itself, anything else is read as it is.
// Source: DigitalOcean's own Terraform provider,
// github.com/digitalocean/terraform-provider-digitalocean,
// `digitalocean/domain/resource_record.go` at commit `5c5eea1`: the read appends a trailing dot
// to the `data` of CNAME, MX, NS, SRV and CAA records "if rec.Data != "@"" (lines 218 to 222),
// and the `value` attribute treats a stated `@` as equal to "<domain>." (lines 88 to 96), so the
// API answers `@` for a target that is the domain. The control panel's guide,
// <https://docs.digitalocean.com/products/networking/dns/how-to/manage-records/>, offers "the apex
// of a domain (@)" as the target of CNAME, MX, NS and SRV records. Both opened 2026-11-14. Only
// the exact text `@` is mapped; it is not a host name in any other reading, so the mapping cannot
// make one name read as another.
fn stated_host<'a>(data: &'a str, zone: &'a DomainName) -> &'a str {
    if data == "@" { zone.as_str() } else { data }
}

/// A: the IPv4 address in `data`.
// Source: API, `data`: "the "data" value for an A record would be the IPv4 address"; the example
// `1.2.3.4`. dns-update digitalocean.rs line 75 (`data: Ipv4Addr`).
fn read_a(data: &str) -> RecordData {
    RecordData::from_provider(RecordType::A, data, None, TXT_READ)
}

/// AAAA: the IPv6 address in `data`.
// Source: dns-update digitalocean.rs line 78 (`data: Ipv6Addr`); the API's type table ("used to
// map an IPv6 address to a hostname").
fn read_aaaa(data: &str) -> RecordData {
    RecordData::from_provider(RecordType::AAAA, data, None, TXT_READ)
}

/// CNAME: the target name in `data`, absolute with or without its trailing dot.
// Source: dns-update digitalocean.rs lines 80 to 82 and 380 to 382 (the target in `data`).
fn read_cname(data: &str) -> RecordData {
    RecordData::from_provider(RecordType::CNAME, data, None, TXT_READ)
}

/// NS: the name server in `data`, absolute with or without its trailing dot.
// Source: API, `examples.yml` `domain_records_all` (`data: ns1.digitalocean.com`); dns-update
// digitalocean.rs lines 83 to 85.
fn read_ns(data: &str) -> RecordData {
    RecordData::from_provider(RecordType::NS, data, None, TXT_READ)
}

/// MX: `priority` and the exchange in `data`.
// Source: API, `priority`: "The priority for SRV and MX records"; `domain_record_mx` requires
// `data` and `priority`. dns-update digitalocean.rs lines 86 to 89.
fn read_mx(record: &Record, data: &str) -> RecordData {
    match number(record.priority.as_ref()) {
        Some(priority) => RecordData::from_provider(
            RecordType::MX,
            &format!("{priority} {data}"),
            None,
            TXT_READ,
        ),
        None => RecordData::non_canonical(data),
    }
}

/// SRV: `priority`, `weight`, `port` and the target in `data`.
// Source: API, `priority`, `port` ("The port for SRV records") and `weight` ("The weight for SRV
// records"). dns-update digitalocean.rs lines 93 to 98.
fn read_srv(record: &Record, data: &str) -> RecordData {
    let fields = (
        number(record.priority.as_ref()),
        number(record.weight.as_ref()),
        number(record.port.as_ref()),
    );
    match fields {
        (Some(priority), Some(weight), Some(port)) => RecordData::from_provider(
            RecordType::SRV,
            &format!("{priority} {weight} {port} {data}"),
            None,
            TXT_READ,
        ),
        _ => RecordData::non_canonical(data),
    }
}

/// CAA: `flags`, `tag` and the property value, unquoted, in `data`; for `issue` and `issuewild`
/// one final dot of `data` is not part of the value (module documentation, "CAA").
// Source: API, `flags` ("An unsigned integer between 0-255 used for CAA records"), `tag` ("The
// parameter tag for CAA records") and `data` ("For a CAA record, it would contain the domain name
// of the CA"). dns-update digitalocean.rs lines 99 to 103 and 398 to 405 (the value in `data`,
// unquoted). The final dot: the refusal observed on 2026-12-06 and the Terraform provider's
// read, both in the module documentation.
fn read_caa(record: &Record, data: &str) -> RecordData {
    let flags = number(record.flags.as_ref()).and_then(|f| u8::try_from(f).ok());
    let tag = record.tag.as_deref();
    if let (Some(flags), Some(tag)) = (flags, tag) {
        // Tags compare case-insensitively (RFC 8659 section 4.1; design section 4.5).
        let tag = tag.to_ascii_lowercase();
        let value = match data.strip_suffix('.') {
            Some(domain) if caa_names_a_domain(&tag) && !domain.is_empty() => domain,
            _ => data,
        };
        let caa = Caa {
            flags,
            tag,
            value: value.as_bytes().to_vec(),
        };
        if let Ok(parsed) = caa.to_data() {
            return parsed;
        }
    }
    let shown = |v: Option<String>| v.unwrap_or_default();
    RecordData::non_canonical(&format!(
        "{} {} {data}",
        shown(record.flags.as_ref().map(Value::to_string)),
        shown(tag.map(str::to_owned)),
    ))
}

/// TXT: the value itself in `data`, quotes included.
// Source: lego digitalocean.go line 129 (the value itself in `data`); observed against the live
// API on 2026-12-06 (module documentation, "TXT").
fn read_txt(data: &str) -> RecordData {
    RecordData::from_provider(RecordType::TXT, data, None, TXT_READ)
}

/// SOA and every type the client does not write: `data` through the strict parser.
// Source: none for the text form (the API documents none); text the parser refuses is carried as
// non-canonical data, which is harmless for a type that is only read or listed.
fn read_other(rtype: RecordType, data: &str) -> RecordData {
    RecordData::from_provider(rtype, data, None, TXT_READ)
}

/// A non-negative integer field.
fn number(value: Option<&Value>) -> Option<u64> {
    value.and_then(Value::as_u64)
}

// ---- Writing -------------------------------------------------------------------------------------

/// A value as the API takes it: `data` and the type's other fields.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Encoded {
    /// The `data` field.
    pub(super) data: String,
    /// MX preference or SRV priority.
    priority: Option<u16>,
    /// SRV port.
    port: Option<u16>,
    /// SRV weight.
    weight: Option<u16>,
    /// CAA flags.
    flags: Option<u8>,
    /// CAA tag.
    tag: Option<String>,
}

impl Encoded {
    fn data(data: String) -> Encoded {
        Encoded {
            data,
            priority: None,
            port: None,
            weight: None,
            flags: None,
            tag: None,
        }
    }

    /// The fields beyond `data`, for a request body.
    pub(super) fn extra(&self) -> Extra<'_> {
        Extra {
            priority: self.priority,
            port: self.port,
            weight: self.weight,
            flags: self.flags,
            tag: self.tag.as_deref(),
        }
    }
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
        RecordType::NS => write_ns(data),
        RecordType::MX => write_mx(data),
        RecordType::SRV => write_srv(data),
        RecordType::CAA => write_caa(data),
        RecordType::TXT => write_txt(data),
        _ => None,
    }
}

/// A: the canonical address (four decimal octets) as `data`.
// Source: API, the create example (`"type":"A"`, `"data":"162.10.66.0"`); dns-update
// digitalocean.rs line 378.
fn write_a(data: &RecordData) -> Option<Encoded> {
    Some(Encoded::data(data.as_str().to_owned()))
}

/// AAAA: the canonical address (RFC 5952) as `data`.
// Source: dns-update digitalocean.rs line 379 (`DnsRecord::AAAA(content)` into `data`).
fn write_aaaa(data: &RecordData) -> Option<Encoded> {
    Some(Encoded::data(data.as_str().to_owned()))
}

/// CNAME: the target, absolute with its trailing dot, as `data`.
// Source: dns-update digitalocean.rs lines 380 to 382 (`ensure_absolute`, lines 329 to 335).
fn write_cname(data: &RecordData) -> Option<Encoded> {
    TargetName::parse(data.as_str())
        .ok()
        .and_then(|target| host(&target))
        .map(Encoded::data)
}

/// NS: the name server, absolute with its trailing dot, as `data`.
// Source: dns-update digitalocean.rs lines 383 to 385.
fn write_ns(data: &RecordData) -> Option<Encoded> {
    TargetName::parse(data.as_str())
        .ok()
        .and_then(|target| host(&target))
        .map(Encoded::data)
}

/// MX: the preference as `priority`, the exchange, absolute with its trailing dot, as `data`.
// Source: API, `domain_record_mx` (`data`, `priority` required); dns-update digitalocean.rs lines
// 386 to 389.
fn write_mx(data: &RecordData) -> Option<Encoded> {
    let mx = Mx::from_data(data).ok()?;
    Some(Encoded {
        priority: Some(mx.preference),
        ..Encoded::data(host(&mx.exchange)?)
    })
}

/// SRV: `priority`, `weight`, `port`, and the target, absolute with its trailing dot, as
/// `data`.
// Source: API, `domain_record_srv` (`name`, `data`, `priority`, `port` required; `weight` "for
// SRV records"); dns-update digitalocean.rs lines 391 to 396.
// Observed against the live API of DigitalOcean on 2026-12-08 (a probe of plain requests): an SRV
// record with priority, weight and port 0 and the target `.` was created (`201`), stated with
// `data` `.` and served by the three name servers as `0 0 0 .`; that form, the SRV "no service"
// of RFC 2782, is sent. The root as the target of any other SRV record was not observed and is
// not sent.
fn write_srv(data: &RecordData) -> Option<Encoded> {
    let srv = Srv::from_data(data).ok()?;
    if srv.target.is_root() {
        return (srv.priority == 0 && srv.weight == 0 && srv.port == 0).then(|| Encoded {
            priority: Some(0),
            weight: Some(0),
            port: Some(0),
            ..Encoded::data(".".to_owned())
        });
    }
    Some(Encoded {
        priority: Some(srv.priority),
        weight: Some(srv.weight),
        port: Some(srv.port),
        ..Encoded::data(host(&srv.target)?)
    })
}

/// The CAA tags whose value is the domain name of a CA, which the API takes with a final dot.
fn caa_names_a_domain(tag: &str) -> bool {
    matches!(tag, "issue" | "issuewild")
}

/// CAA: `flags`, `tag`, and as `data` the value: bare for `iodef`, with a final dot appended for
/// `issue` and `issuewild` (module documentation, "CAA").
// Source: API, `domain_record_caa` (`name`, `data`, `flags`, `tag` required), the valid tags;
// limits (no `;` value, no parameters). Observed against the live API of DigitalOcean on
// 2026-12-06 (`live_digitalocean_assumptions`): `iodef` with the bare value
// `mailto:security@example.net` was accepted; `issue` with the bare value `letsencrypt.org` was
// answered `422`, "Data needs to be a FQDN with issue or issuewild".
// Observed against the live API of DigitalOcean on 2026-12-08 (a probe of plain requests):
// `issue` and `issuewild` with `data` `;` alone were created (`201`), stated `;` and served by the
// three name servers as `0 issue ";"` and `0 issuewild ";"`, although the limits page says `;` is
// not supported. That value ("no CA may issue", RFC 8659 section 4.2) is sent as `;`, without the
// final dot of a domain name.
fn write_caa(data: &RecordData) -> Option<Encoded> {
    let caa = Caa::from_data(data).ok()?;
    if !CAA_TAGS.contains(&caa.tag.as_str()) {
        return None;
    }
    if caa_names_a_domain(&caa.tag) && caa.value == b";" {
        return Some(Encoded {
            flags: Some(caa.flags),
            tag: Some(caa.tag),
            ..Encoded::data(";".to_owned())
        });
    }
    let plain = !caa.value.is_empty()
        && caa
            .value
            .iter()
            .all(|&b| (0x21..=0x7e).contains(&b) && !matches!(b, b'"' | b'\\' | b';'));
    if !plain {
        return None;
    }
    let mut value = String::from_utf8(caa.value).ok()?;
    if caa_names_a_domain(&caa.tag) {
        // A domain name, and not one that ends with a dot itself: on a read one final dot is
        // removed, so such a value would not come back as written.
        let domain = TargetName::parse(&format!("{value}.")).ok()?;
        if value.ends_with('.') || domain.is_root() {
            return None;
        }
        value.push('.');
    }
    Some(Encoded {
        flags: Some(caa.flags),
        tag: Some(caa.tag),
        ..Encoded::data(value)
    })
}

/// TXT: the value itself as `data`, where the client sends it ([`sendable_txt`]).
// Source: lego digitalocean.go line 129; dns-update digitalocean.rs line 390; observed against
// the live API on 2026-12-06 (module documentation, "TXT").
fn write_txt(data: &RecordData) -> Option<Encoded> {
    let txt = Txt::from_data(data).ok().filter(sendable_txt)?;
    TXT_WRITE.write(&txt).map(Encoded::data)
}

/// A host name as `data`: absolute with its trailing dot; `None` for the root and for a name
/// whose canonical text needs a backslash escape.
fn host(name: &TargetName) -> Option<String> {
    let text = name.as_str();
    (!name.is_root() && !text.contains('\\')).then(|| text.to_owned())
}

// ---- The record layer ----------------------------------------------------------------------------

impl RrsetBase for DigitalOcean {
    fn provider(&self) -> ProviderId {
        ProviderId::DigitalOcean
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

/// An edit of a record of this type states its value again, in the form a create sends, also
/// when only the TTL changes (module documentation, "Edits").
// Observed against the live API of DigitalOcean on 2026-12-06 (`live_digitalocean_assumptions`):
// MX refused without `data` (`422`, "Data needs to end with a dot (.)") and accepted with it; NS,
// CNAME and CAA accepted with it; A, AAAA, SRV and TXT accepted without it. Observed on
// 2026-12-08 (a probe of plain requests): NS, CNAME and CAA `issue` refused without it too; CAA
// `iodef` taken without it.
fn restated_in_an_edit(rtype: RecordType) -> bool {
    matches!(
        rtype,
        RecordType::CNAME | RecordType::MX | RecordType::NS | RecordType::CAA
    )
}

fn not_sendable() -> Error {
    Error::InvalidInput {
        detail: Detail::constant("the provider's encoding of this record data is not established"),
        code: None,
        maybe_applied: false,
    }
}

impl PerRecord for DigitalOcean {
    /// The record's identifier.
    type Handle = u64;
    /// The domain's name is the key of every path: nothing to carry.
    type Context = ();

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<RecordsRead<u64, ()>, Error> {
        let records = self
            .api
            .records(zone, name, &rtype.to_string())
            .await?
            .into_iter()
            .filter(|record| {
                record.rtype.parse::<RecordType>().ok() == Some(rtype)
                    && record
                        .name
                        .as_deref()
                        .and_then(|stated| normalize_name(stated, zone))
                        .as_ref()
                        == Some(name)
            })
            .map(|record| Stored {
                data: read_record(rtype, &record, zone),
                // The API has no disabled records.
                enabled: true,
                ttl: record.ttl.and_then(|secs| RrsetTtl::from_secs(secs).ok()),
                handle: record.id,
            })
            .collect();
        Ok(RecordsRead {
            context: (),
            records,
        })
    }

    async fn create(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        _context: &(),
        data: &RecordData,
        ttl: SetTtl,
    ) -> Result<(), Error> {
        let encoded = encode(rtype, data).ok_or_else(not_sendable)?;
        let chosen = match ttl {
            SetTtl::Requested(RrsetTtl::Explicit(ttl))
            | SetTtl::Existing(Some(RrsetTtl::Explicit(ttl))) => Some(ttl),
            // A new set without a requested TTL, or a set whose TTL was not reported: no
            // number is chosen, and `create_ttl` sends the client's `ttl` setting.
            SetTtl::Default
            | SetTtl::Requested(RrsetTtl::ProviderDefault)
            | SetTtl::Existing(None | Some(RrsetTtl::ProviderDefault)) => None,
        };
        let type_name = rtype.to_string();
        // An NS record at the apex is created at `@`, the form the probe of 2026-12-09 used
        // (module documentation, "The zone apex"); every other record at its absolute name.
        let owner = if name == zone && rtype == RecordType::NS {
            "@"
        } else {
            name.as_str()
        };
        let record = NewRecord {
            rtype: &type_name,
            name: owner,
            data: &encoded.data,
            ttl: Some(create_ttl(chosen, self.ttl)),
            extra: encoded.extra(),
        };
        match self.api.create_record(zone, &record).await? {
            Written::Done => Ok(()),
            // The domain does not exist (any more): nothing was written.
            Written::NotFound => Err(Error::zone_not_found(zone.clone())),
        }
    }

    async fn update(
        &self,
        zone: &DomainName,
        _name: &DomainName,
        rtype: RecordType,
        _context: &(),
        record: &Stored<u64>,
        update: &RecordUpdate<'_>,
    ) -> Result<(), Error> {
        if update.enable {
            // Every record this client reads is enabled, so the layer never asks for this.
            return Err(Error::Protocol {
                detail: Detail::constant("the provider has no disabled records to enable"),
                maybe_applied: false,
            });
        }
        let encoded = match update.data {
            Some(data) => Some(encode(rtype, data).ok_or_else(not_sendable)?),
            // The value stays. Where the API checks `data` on every edit it is stated again;
            // a stored value the client cannot encode is left to the API.
            None if restated_in_an_edit(rtype) => encode(rtype, &record.data),
            None => None,
        };
        let type_name = rtype.to_string();
        let patch = RecordPatch {
            rtype: &type_name,
            data: encoded.as_ref().map(|e| e.data.as_str()),
            ttl: update.ttl.and_then(RrsetTtl::explicit).map(Ttl::as_secs),
            extra: encoded.as_ref().map(Encoded::extra).unwrap_or_default(),
        };
        match self.api.update_record(zone, record.handle, &patch).await? {
            Written::Done => Ok(()),
            // The record, or the domain, went away after the read; nothing was written.
            Written::NotFound => Err(Error::Conflict {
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
        _context: &(),
        record: &Stored<u64>,
    ) -> Result<(), Error> {
        match self.api.delete_record(zone, record.handle).await? {
            Written::Done => Ok(()),
            // The record is gone, or the domain is and was created again with the value under
            // a new identifier. Only a new read tells them apart (the record layer's rule for a
            // per-record API, design sections 3.5 and 3.8).
            Written::NotFound => {
                let now = <Self as PerRecord>::read(self, zone, name, rtype).await?;
                if now.records.iter().any(|r| r.data == record.data) {
                    Err(Error::Conflict {
                        detail: Detail::constant(
                            "the record was found again after its delete was answered \"not \
                             found\"; the domain changed between the read and the delete",
                        ),
                        maybe_applied: false,
                    })
                } else {
                    Ok(())
                }
            }
        }
    }
}

// ---- Listing -------------------------------------------------------------------------------------

/// The records of one owner name and type, as the listing gathers them.
struct Group {
    name: Option<DomainName>,
    type_name: String,
    rtype: Option<RecordType>,
    ttl: Option<RrsetTtl>,
    records: Vec<RecordData>,
}

impl DigitalOcean {
    /// `list_rrsets`: every record of the domain, all pages, grouped by owner name and type.
    pub(super) async fn list_zone(&self, zone: &DomainName) -> Result<ZoneListing, Error> {
        rrsets::check_list(self, zone)?;
        let all = self.api.all_records(zone).await?;
        let mut groups: BTreeMap<(String, String), Group> = BTreeMap::new();
        for record in &all {
            let stated = record.name.as_deref().unwrap_or_default();
            let name = normalize_name(stated, zone);
            let rtype = record.rtype.parse::<RecordType>().ok();
            // Spellings of one name or type that mean the same land in one group.
            let key = (
                name.as_ref()
                    .map_or_else(|| format!("raw:{stated}"), |n| n.as_str().to_owned()),
                rtype.map_or_else(|| format!("raw:{}", record.rtype), |t| t.to_string()),
            );
            let data = match rtype {
                Some(rtype) => read_record(rtype, record, zone),
                // A type name that maps to no record type is skipped by the listing whatever
                // the record holds; the data is then never parsed.
                None => RecordData::non_canonical(record.data.as_deref().unwrap_or_default()),
            };
            let ttl = record.ttl.and_then(|secs| RrsetTtl::from_secs(secs).ok());
            let group = groups.entry(key).or_insert_with(|| Group {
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
        for group in groups.into_values() {
            let type_name = group
                .rtype
                .map_or(group.type_name, |rtype| rtype.to_string());
            listing.push(group.name, &type_name, group.ttl, group.records);
        }
        listing.finish(ProviderId::DigitalOcean)
    }
}

#[cfg(test)]
mod tests {
    use super::{Encoded, encode, read_record};
    use crate::name::DomainName;
    use crate::providers::digitalocean::api::Record;
    use crate::record::{RecordData, RecordType};

    fn record(rtype: &str, data: &str, fields: serde_json::Value) -> Record {
        let mut json = serde_json::json!({
            "id": 1, "type": rtype, "name": "www", "data": data, "ttl": 1800,
            "priority": null, "port": null, "weight": null, "flags": null, "tag": null
        });
        if let (Some(target), Some(extra)) = (json.as_object_mut(), fields.as_object()) {
            for (k, v) in extra {
                target.insert(k.clone(), v.clone());
            }
        }
        serde_json::from_value(json).unwrap()
    }

    fn read(rtype: RecordType, data: &str, fields: serde_json::Value) -> RecordData {
        let zone = DomainName::parse("example.org").unwrap();
        read_record(rtype, &record(&rtype.to_string(), data, fields), &zone)
    }

    fn data(rtype: RecordType, text: &str) -> RecordData {
        RecordData::parse(rtype, text).unwrap()
    }

    #[test]
    fn each_type_reads_into_canonical_text() {
        let none = serde_json::json!({});
        for (rtype, api, fields, canonical) in [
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
                RecordType::NS,
                "ns1.digitalocean.com",
                none.clone(),
                "ns1.digitalocean.com.",
            ),
            (
                RecordType::MX,
                "mail.example.org",
                serde_json::json!({"priority": 10}),
                "10 mail.example.org.",
            ),
            (
                RecordType::SRV,
                "sip.example.org.",
                serde_json::json!({"priority": 1, "weight": 5, "port": 5060}),
                "1 5 5060 sip.example.org.",
            ),
            (
                RecordType::CAA,
                "letsencrypt.org",
                serde_json::json!({"flags": 0, "tag": "issue"}),
                "0 issue \"letsencrypt.org\"",
            ),
            // The final dot the API takes for `issue` and `issuewild` is not part of the value.
            (
                RecordType::CAA,
                "letsencrypt.org.",
                serde_json::json!({"flags": 0, "tag": "issue"}),
                "0 issue \"letsencrypt.org\"",
            ),
            (
                RecordType::CAA,
                "ca.example.net.",
                serde_json::json!({"flags": 128, "tag": "IssueWild"}),
                "128 issuewild \"ca.example.net\"",
            ),
            // For `iodef` a final dot is part of the value.
            (
                RecordType::CAA,
                "https://example.org/report.",
                serde_json::json!({"flags": 0, "tag": "iodef"}),
                "0 iodef \"https://example.org/report.\"",
            ),
            (
                RecordType::CAA,
                "mailto:sec@example.org",
                serde_json::json!({"flags": 128, "tag": "IODEF"}),
                "128 iodef \"mailto:sec@example.org\"",
            ),
            (
                RecordType::TXT,
                "v=spf1 -all",
                none.clone(),
                "\"v=spf1 -all\"",
            ),
            // `data` is the value itself: quotes in it are part of the value (observed against
            // the live API on 2026-12-06).
            (
                RecordType::TXT,
                "\"quoted\" \"two\"",
                none.clone(),
                "\"\\\"quoted\\\" \\\"two\\\"\"",
            ),
            (RecordType::TXT, "a\"b", none.clone(), "\"a\\\"b\""),
            (RecordType::TXT, "café", none.clone(), "\"caf\\195\\169\""),
            (RecordType::CNAME, "@", none.clone(), "example.org."),
            (RecordType::NS, "@", none.clone(), "example.org."),
            (
                RecordType::MX,
                "@",
                serde_json::json!({"priority": 10}),
                "10 example.org.",
            ),
            (
                RecordType::SRV,
                "@",
                serde_json::json!({"priority": 1, "weight": 5, "port": 5060}),
                "1 5 5060 example.org.",
            ),
        ] {
            let got = read(rtype, api, fields);
            assert!(got.is_canonical(), "{rtype} {api}");
            assert_eq!(got.as_str(), canonical, "{rtype} {api}");
        }
    }

    #[test]
    fn unparseable_fields_are_non_canonical() {
        for (rtype, api, fields, kept) in [
            (
                RecordType::A,
                "not an address",
                serde_json::json!({}),
                "not an address",
            ),
            // `@` is the domain only where a host name is expected.
            (RecordType::A, "@", serde_json::json!({}), "@"),
            (
                RecordType::MX,
                "mail.example.org",
                serde_json::json!({}),
                "mail.example.org",
            ),
            (
                RecordType::MX,
                "mail.example.org",
                serde_json::json!({"priority": 70000}),
                "70000 mail.example.org",
            ),
            (
                RecordType::SRV,
                "sip.example.org",
                serde_json::json!({"priority": 1, "port": 5060}),
                "sip.example.org",
            ),
            (
                RecordType::CAA,
                "ca.example.net",
                serde_json::json!({"flags": 300, "tag": "issue"}),
                "300 issue ca.example.net",
            ),
            (
                RecordType::CAA,
                "ca.example.net",
                serde_json::json!({"flags": 0, "tag": "bad tag"}),
                "0 bad tag ca.example.net",
            ),
            (RecordType::SOA, "1800", serde_json::json!({}), "1800"),
        ] {
            let got = read(rtype, api, fields);
            assert!(!got.is_canonical(), "{rtype} {api}");
            assert_eq!(got.as_str(), kept, "{rtype} {api}");
        }
    }

    fn fields(e: &Encoded) -> serde_json::Value {
        let mut value = serde_json::to_value(e.extra()).unwrap();
        value["data"] = serde_json::json!(e.data);
        value
    }

    #[test]
    fn each_type_writes_the_documented_fields() {
        for (rtype, text, expected) in [
            (
                RecordType::A,
                "192.0.2.1",
                serde_json::json!({"data": "192.0.2.1"}),
            ),
            (
                RecordType::AAAA,
                "2001:db8::1",
                serde_json::json!({"data": "2001:db8::1"}),
            ),
            (
                RecordType::CNAME,
                "target.example.net.",
                serde_json::json!({"data": "target.example.net."}),
            ),
            (
                RecordType::NS,
                "ns1.example.net.",
                serde_json::json!({"data": "ns1.example.net."}),
            ),
            (
                RecordType::MX,
                "10 mail.example.org.",
                serde_json::json!({"data": "mail.example.org.", "priority": 10}),
            ),
            (
                RecordType::SRV,
                "1 5 5060 sip.example.org.",
                serde_json::json!({
                    "data": "sip.example.org.", "priority": 1, "weight": 5, "port": 5060
                }),
            ),
            (
                RecordType::CAA,
                "128 issuewild \"ca.example.net\"",
                serde_json::json!({"data": "ca.example.net.", "flags": 128, "tag": "issuewild"}),
            ),
            (
                RecordType::CAA,
                "0 issue \"letsencrypt.org\"",
                serde_json::json!({"data": "letsencrypt.org.", "flags": 0, "tag": "issue"}),
            ),
            (
                RecordType::CAA,
                "0 iodef \"mailto:security@example.net\"",
                serde_json::json!({
                    "data": "mailto:security@example.net", "flags": 0, "tag": "iodef"
                }),
            ),
            (RecordType::TXT, "\"v1\"", serde_json::json!({"data": "v1"})),
            (
                RecordType::TXT,
                "\"two words\"",
                serde_json::json!({"data": "two words"}),
            ),
            (
                RecordType::TXT,
                "\"say \\\"hi\\\"\"",
                serde_json::json!({"data": "say \"hi\""}),
            ),
            (
                RecordType::TXT,
                "\"caf\\195\\169\"",
                serde_json::json!({"data": "café"}),
            ),
        ] {
            let encoded = encode(rtype, &data(rtype, text)).unwrap();
            assert_eq!(fields(&encoded), expected, "{rtype} {text}");
            // Read back through the same fields, the value is the same.
            let mut extra = expected.clone();
            let api = extra["data"].as_str().unwrap().to_owned();
            extra.as_object_mut().unwrap().remove("data");
            assert_eq!(read(rtype, &api, extra), data(rtype, text), "{rtype}");
        }
    }

    /// A space at either end is sent as it is (observed on 2026-12-07: stated back and served
    /// as sent).
    #[test]
    fn a_txt_value_with_a_space_at_either_end_is_sent_as_its_text() {
        for (text, sent) in [
            ("\" leading\"", " leading"),
            ("\"trailing \"", "trailing "),
            ("\" both \"", " both "),
        ] {
            let encoded = encode(RecordType::TXT, &data(RecordType::TXT, text));
            assert_eq!(encoded.map(|e| e.data), Some(sent.to_owned()), "{text}");
        }
    }

    #[test]
    fn values_without_an_established_encoding_are_not_sent() {
        for (rtype, text) in [
            (RecordType::MX, "0 ."),
            (RecordType::SRV, "1 0 5060 ."),
            (RecordType::CNAME, "a\\.b.example.net."),
            (RecordType::TXT, "\"back\\\\slash\""),
            (RecordType::TXT, "\"\""),
            (RecordType::TXT, "\"line\\010feed\""),
            (RecordType::TXT, "\"tab\\009bed\""),
            (RecordType::TXT, "\"not\\255utf8\""),
            (RecordType::CAA, "0 issue \"ca.example.net; account=1\""),
            (RecordType::CAA, "0 issue \"\""),
            (RecordType::CAA, "0 issue \"ca.example.net.\""),
            (RecordType::CAA, "0 issue \".\""),
            (RecordType::CAA, "0 issue \"ca..example.net\""),
            (RecordType::CAA, "0 iodef \"\""),
            (RecordType::CAA, "0 contactemail \"a@example.org\""),
            (
                RecordType::SOA,
                "ns1.example.org. admin.example.org. 1 7200 3600 1209600 300",
            ),
            (RecordType::TLSA, "3 1 1 0a1b"),
        ] {
            assert!(
                encode(rtype, &data(rtype, text)).is_none(),
                "{rtype} {text}"
            );
        }
        assert!(encode(RecordType::A, &RecordData::non_canonical("x")).is_none());
    }
}
