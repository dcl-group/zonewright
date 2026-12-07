//! Record-level operations: the `PerRecord` shape of the record layer (`crate::rrsets`) over the
//! record API, inside the zone protocol that staged changes require; the listing of a zone; and
//! the mapping between the API's record elements and `RecordData`.
//!
//! # Staged changes
//!
//! Every edit (`PUT …/records` with one record, `DELETE …/records/{id}`) is staged, and nothing is
//! published until a commit, which publishes every staged change of the zone at once (Docs 4.3.1,
//! 4.5.1, 4.5.3). The record layer decides which records to create and which to delete and calls
//! [`PerRecord::create`] and [`PerRecord::delete`] on a [`RecordOp`], which exists for one
//! operation and keeps the protocol of the TXT value operations (design section 11.3):
//!
//! - its read takes the zone lock (after the name lock the layer holds) and keeps it until the
//!   operation has ended, commit included; a zone with staged changes this process did not make,
//!   or cannot show to be its own (an unconfirmed mark, see `Mark`), is `Error::Rejected`;
//!   staged changes of this process left by an earlier operation under a confirmed mark are
//!   committed or rolled back first, as their mark says;
//! - before its first edit the zone is marked "staged changes of this process, to be rolled
//!   back": an operation that fails or is dropped part-way leaves a mark that makes the next
//!   operation discard its edits, never publish them;
//! - after the layer has returned with every edit staged ([`RecordOp::finish`]) the mark becomes
//!   "to be committed" and the zone is committed once for the whole operation (up to three
//!   attempts). The published rrset thus goes from the old set to the new one in one step: a
//!   replacement is never published half-applied. `atomic_rrset_write` stays false all the
//!   same, since it says whether a replacement is one request. A commit the provider refuses
//!   for what is staged is not repeated: the operation's edits are rolled back and the refusal
//!   is the result (`Nicru::commit_own`);
//! - after the layer has returned an error with edits possibly staged, the zone is listed again
//!   and rolled back (Docs 4.2) if it has staged changes; an edit that was certainly refused
//!   stages nothing and only clears the mark. A commit or rollback whose attempts all fail is
//!   followed by one more listing: a clean zone loses its mark, staged changes confirm it, and a
//!   failed listing leaves it unconfirmed. A mark confirmed after an attempt of unknown outcome
//!   is unsure, and nothing is rolled back under it (see `Mark`).
//!
//! The commit and the rollback happen after the record layer has released the name lock, which
//! `crate::rrsets` holds only inside its functions, but while the zone lock is still held: every
//! operation of this client in the zone, on any name, waits for that lock, so operations on one
//! name stay serialized.
//!
//! The API has no edit call, so a TTL change of a record that stays is staged as a new record
//! with the same value and the new TTL (none for the zone's default, which a record without
//! `<ttl>` takes, Docs 4.6) followed by the deletion of the old one (for a CNAME or
//! DNAME the deletion first, so that two records of the type are never staged at once), and a
//! CNAME or DNAME is replaced by a deletion and a creation (`updates_in_place` false); both are
//! published by the one commit.
//!
//! # Reads
//!
//! `get_rrset` and `list_rrsets` take the zone lock too, so they never see this process's edits
//! between staging and commit, and they first settle staged changes this process left behind
//! under a confirmed mark (commit or rollback, as the mark says), as a write does; under an
//! unconfirmed mark they refuse the zone, as a write does. The record listing shows the staged
//! state of the zone, not the published one. The documentation does not say so ("resource
//! records which are already created in the zone file", Docs 4.5.2). Observed against the live
//! API of nic.ru on 2026-12-06 (plain requests, in a zone left with one staged record): `GET
//! …/records` listed the record that was staged and never committed, with an identifier of its
//! own, next to the committed records, and both the listed `zone` element and the zone in `GET
//! /zones` had `has-changes="true"`; after a rollback the record was gone from the listing and
//! both attributes were `false`. A zone with other staged changes, by `GET /zones` or by the
//! `has-changes` attribute of the record listing itself, is therefore not read:
//! `Error::Rejected`.
//! The same check makes a write refuse a zone in which a foreign edit was staged between its zone
//! lookup and its record listing.
//!
//! # Elements per type
//!
//! Source of every row: Docs 4.6 and the type's subsection (`api::SHAPES`); "Docs" is the
//! provider's request description cited in `api.rs`, opened for this client on 2026-11-14 in the
//! Internet Archive copy.
//!
//! | Type  | Element and fields → canonical text                                   | Written |
//! | ----- | --------------------------------------------------------------------- | ------- |
//! | A     | `<a>IP</a>` (4.6.2)                                                   | yes     |
//! | AAAA  | `<aaaa>ipv6</aaaa>` (4.6.3)                                           | yes     |
//! | CNAME | `<cname><name>` (4.6.4) (1)                                           | yes     |
//! | NS    | `<ns><name>` (4.6.5) (1)                                              | yes (2) |
//! | MX    | `<mx><preference>`, `<exchange><name>` → `pref exchange` (4.6.6) (1)  | yes     |
//! | SRV   | `<srv>` `priority`, `weight`, `port`, `<target><name>` (4.6.7) (1)    | yes     |
//! | PTR   | `<ptr><name>` (4.6.8) (1)                                             | yes     |
//! | TXT   | `<txt>(<string>text</string>)+` (4.6.9) (3)                           | yes     |
//! | DNAME | `<dname><name>` (4.6.10) (1)                                          | yes     |
//! | SOA   | `<soa>` `mname/name`, `rname/name` and five numbers (4.6.1) (1)       | no      |
//! | HINFO, NAPTR, RP | 4.6.11 to 4.6.13                                           | no (4)  |
//!
//! (1) Domain names. Every example of the documentation writes them absolute with the trailing
//! dot (4.5.1, 4.5.2 and each subsection), and 4.6.8 says the PTR host name is "absolute host
//! name (with the dot at the end of the name)". They are written so. A name whose canonical
//! text needs a backslash escape is not written: no source shows how the API takes one. The
//! root (`.`) is written as `<name>.</name>`, as the NAPTR example of 4.6.12 shows it.
//!
//! A name read with the trailing dot is absolute; one read without it is a name relative to
//! the zone and reads as the absolute name below the zone (`ns.label` in the zone
//! `example.org` as `ns.label.example.org.`). The documentation does not say so. Observed
//! against the live API of nic.ru on 2026-12-06 (`live_nicru_probes` and two probes of plain
//! requests): an NS, a CNAME and an MX record sent with the target `ns.<label>.<zone>.`,
//! absolute with the trailing dot as this client writes every name, were listed with the
//! target `ns.<label>`, in `name` and `idn-name` alike, in the answer to the `PUT`, in the
//! listing while they were staged and in the listing after the commit; a CNAME sent with the
//! target `target.example.net.` and the provider's own NS and MX records, whose targets are
//! outside the zone, were listed absolute with the trailing dot. So the provider states every
//! target inside the zone relative, whatever form it was sent in, and what is read equals
//! what was written and what the name servers answer. The rule is applied to every name the
//! client reads in a value: NS, CNAME and MX as observed, and SRV, PTR, DNAME and the two
//! names of SOA by inference. They are the same `name` element (4.6), the zone-file
//! convention the listing follows for owner names gives a dotless name no other meaning, and
//! a provider that turns an absolute name inside the zone into a relative one in three
//! elements would have to treat the others differently for the inference to be wrong; read
//! as non-canonical data instead, such a set could not be written back unchanged. Observed
//! against the live API of nic.ru on 2026-12-07 (a probe of plain requests, and
//! `live_nicru_assumptions`): a PTR and a DNAME target inside the zone were listed relative as
//! well, so the rule is observed for PTR and DNAME too (SRV was not written, see below); the
//! letter case of a name is kept as sent (`HOST.label` listed so; the client compares names
//! without regard to case); and a CNAME, MX, PTR and DNAME target that is the zone itself,
//! sent as the zone's absolute name, was listed as `@`, and a CNAME, MX and PTR so listed were
//! served as the zone's name. `@` inside a value is therefore read as the zone itself, and the
//! client writes the zone's absolute name for it. An empty name inside a value was not
//! observed and is carried as non-canonical data.
//!
//! What the provider checks at the commit, observed on the same day: a DNAME target inside the
//! zone needs an address record there as an NS target does (a DNAME to the zone itself, which
//! had no address record at its apex, was refused with `409`, code 4019, "Address record for
//! host '@' not found in current zone"; a DNAME to a name with an A record was committed); an
//! AAAA record at the target's name satisfies the check of an NS target; a wildcard that covers
//! the name and a CNAME at it do not (both refused with code 4019); an MX target inside the zone
//! at which nothing exists was committed. The client makes none of these checks itself (see
//! below); the refusal at the commit is answered by a rollback.
//!
//! SRV owner names: the API refuses an SRV record whose name, relative to the zone, is
//! `_svc._tcp.label` (observed on 2026-12-07: `409`, code 4315, "Invalid label for service name
//! and protocol '_svc._tcp.label' for SRV record. Use format 'Descriptive name'._service.
//! _protocol or _service._protocol RFC 2782, 6763"). The client follows the two forms the
//! message names: the relative name is `_service._protocol` or `name._service._protocol`, the
//! last two labels each beginning with `_`. Another SRV name is refused before any write
//! (`Error::InvalidInput`). Which service and protocol labels the API takes in those forms was
//! not observed.
//!
//! The same runs showed what the provider checks at the commit and not at the edit: an NS
//! record whose target `ns.<label>` had no address record in the zone was accepted by `PUT
//! …/records` and refused by every commit (`409`, code 4019, "Address record for host
//! `ns.<label>` not found in current zone. Add necessary record or enter absolute value").
//! Writing the target absolute is not a way around the check: an absolute name inside the
//! zone is the same host to the provider. With an A record at `ns.<label>` staged in the same
//! change, the NS record was committed (200). A CNAME record whose target is a name inside
//! the zone at which nothing exists was staged and committed (200) as well, so the check is
//! about NS as far as observed. The client does not make this check itself before it stages
//! an NS record. Whether an AAAA record, a CNAME or a wildcard at the name satisfies it, and
//! whether MX or SRV targets are checked, was not seen; a check of the client's own that is
//! stricter than the provider's would refuse writes the provider accepts (the committed
//! CNAME shows how easily a guess would be), and one that is looser changes nothing. The
//! provider's refusal at the commit is exact, and the client answers it by rolling its
//! staged edits back and returning the refusal (`Nicru::commit_own`), which costs a commit
//! and a rollback and leaves nothing behind (`live_nicru_assumptions` passed against the
//! live API on 2026-12-06: the refused commit was followed by one rollback answered 200,
//! and the zone took writes afterwards).
//! (2) Not at the zone apex (design section 3.4; refused by the record layer).
//! (3) TXT dialect `Raw` on read and write, as for the TXT value operations: the example of 4.6.9
//! carries `Location this machine: City` in a `string` element for the record
//! `IN TXT "Location this machine: City"`, so a string is the text itself, spaces included, and a
//! record holds one or more strings of "up to 255 bytes".
//!
//! Observed against the live API of nic.ru on 2026-12-07 (a probe of plain requests: one TXT
//! record per value staged with `PUT …/records`, one commit, the listing, and the answers of the
//! zone's name server): the text of each `string` element is taken literally as one
//! character-string, with no escape processing. `plain`, `two words`, `semi;colon k=v`, `a"b`
//! (sent XML-escaped as `a&quot;b`), `a\b`, `café` (raw UTF-8), `"quoted words"` (the quotes
//! part of the string), `a\\b` (two backslashes) and `caf\195\169` were each accepted (200),
//! listed after the commit exactly as sent, and served exactly so: `"a\"b"`, `"a\\b"`,
//! `"\"quoted words\""`, `"a\\\\b"`, `"caf\\195\\169"` (the literal text, not two octets) and
//! `"caf\195\169"` for the raw `café`. A record of two `string` elements was listed and served
//! as those two strings; one `string` of 300 `x` was accepted, listed whole and served as
//! strings of 255 and 45 octets.
//!
//! So a value is written as its text, XML-escaped (`api::add_request`), and read as the text of
//! its strings joined. A value longer than 255 octets is written as several strings of at most
//! 255 octets, as the documentation states the limit and as the observed two-string record
//! shows, rather than as one long string: the API accepted one of 300 octets, but no source
//! states how long one may be. The record model compares TXT data as the octets of all its
//! strings together, wherever the strings are cut (design section 4.4), so the value read and
//! the value served equal the value written either way. A cut falls between two characters
//! (an element's text is characters, not octets) and where neither side of the cut is a space.
//!
//! A second probe of plain requests on 2026-12-07 showed what the API does with white space and
//! other edges, each listed after the commit: a space at the end of a string is removed
//! (`trailing space ` listed as `trailing space`, and served so); two spaces in a row become one
//! (`two  spaces` listed and served as `two spaces`); a tab, a line feed and a carriage return
//! each become a space; a space at the start is kept in the listing (how it is served was not
//! seen: the name servers had not yet published the record when they were asked); U+007F is
//! kept and served as `\127`; an empty `string` is refused (`409`, code 4305, "One of text
//! blocks in TXT record is empty or longer than 65535 characters"); `&#1;` is refused as XML
//! that is not well formed (`400`, code 4008, "Invalid structure XML."); a `txt` element without
//! a `string` is stored as `_`; strings of 255 and 256 octets are taken.
//!
//! Refused before any request, as not established, not expressible, or changed by the API: an
//! empty value (refused by the API); a value that ends with a space or holds two spaces in a row
//! (the API changes it, so it would not read back as written); a value that starts with a space,
//! or that cannot be cut without a space at the edge of a string (not observed served); octets
//! that are not valid UTF-8 (XML text carries characters, and the API takes `\DDD` literally,
//! so no form for them is known); control characters (U+0000 to U+001F, U+007F to U+009F: tab,
//! line feed and carriage return become a space, U+0001 is refused as XML, U+007F was kept but
//! the others were not tried) and U+FFFE and U+FFFF, which are not XML characters. `&`, `<`,
//! `>` and `'` go through the same XML escaping as `"` (`&amp;`, `&lt;`, `&gt;`, `&apos;`);
//! only `&quot;` was observed.
//! (4) The crate has no canonical text for these types (design section 4.7); a listing carries
//! them as non-canonical data and they are not among `record_types`.
//!
//! Owner names are written relative to the zone, `@` for the apex, as the TXT value operations
//! do (lego fixtures and Docs 4.5.1), in Punycode. A TTL is written in seconds; one read in BIND
//! form (Docs 4.6) is converted. The API documents no disabled records, comments or other
//! attributes the model does not carry.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::{NameGuard, NameLocks};
use crate::meta::Capabilities;
use crate::name::{DomainName, TargetName};
use crate::provider::{SkipReason, ZoneListing};
use crate::record::{Mx, RecordData, RecordType, RrsetTtl, Srv, Ttl, Txt, TxtDialect, singleton};
use crate::redact::Detail;
use crate::rrsets::{
    self, Listing, Neighbors, PerRecord, RecordUpdate, RecordsRead, RrsetBase, SetTtl, Stored,
};

use super::Pending;
use super::api::{Content, EditError, Rr, Shape, TXT, shape};
use super::client::{Commit, Nicru, keep, rejected};
use super::txt::FOREIGN_CHANGES;

/// How TXT data is read: each `string` is the text itself (module documentation, note 3).
const TXT_READ: TxtDialect = TxtDialect::Raw;

/// How TXT data is written.
const TXT_WRITE: TxtDialect = TxtDialect::Raw;

/// The most bytes one `string` of a TXT record holds.
// Source: Docs 4.6.9 ("text — arbitrary binary data record, up to 255 bytes").
const STRING_MAX: usize = 255;

/// Why a zone with staged changes is not read.
pub(super) const STAGED_READ: &str = "the zone has staged changes that are not committed; its record \
     listing could show them as if they were published, so it is not read until they are \
     committed or rolled back";

// ---- Reading -------------------------------------------------------------------------------------

/// A value as the API listed it, for a record of type `rtype`: canonical where its fields parse,
/// non-canonical otherwise (design section 4.9).
pub(super) fn read_record(rtype: RecordType, rr: &Rr, zone: &DomainName) -> RecordData {
    match rtype {
        RecordType::TXT => read_txt(rr),
        RecordType::A | RecordType::AAAA => read_address(rtype, &rr.fields, zone),
        RecordType::CNAME | RecordType::NS | RecordType::PTR | RecordType::DNAME => {
            read_target(rtype, &rr.fields, zone)
        }
        RecordType::MX => read_mx(&rr.fields, zone),
        RecordType::SRV => read_srv(&rr.fields, zone),
        RecordType::SOA => read_soa(&rr.fields, zone),
        _ => read_other(&rr.fields),
    }
}

/// The fields joined by spaces, a missing one as empty text: the text of non-canonical data.
fn composed(fields: &[Option<String>]) -> String {
    fields
        .iter()
        .map(|field| field.as_deref().unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" ")
}

/// A domain name in a listed value, as an absolute name: one with the trailing dot as it is,
/// `@` as the zone itself, one without it as a name relative to `zone` (module documentation,
/// note 1). `None` for an empty name and for one that does not form a name below the zone.
fn listed_name(name: &str, zone: &DomainName) -> Option<String> {
    if name.ends_with('.') {
        return Some(name.to_owned());
    }
    if name == "@" {
        return Some(zone.as_str().to_owned());
    }
    if name.is_empty() {
        return None;
    }
    let absolute = TargetName::from_relative(name, zone).ok()?;
    Some(absolute.as_str().to_owned())
}

/// `fields` as presentation text of `rtype`, parsed strictly. Every field must be present, and
/// the fields at `names` must be domain names [`listed_name`] reads, which are made absolute;
/// otherwise, and when the text does not parse, the fields as listed are non-canonical data.
fn read_fields(
    rtype: RecordType,
    fields: &[Option<String>],
    names: &[usize],
    zone: &DomainName,
) -> RecordData {
    let listed = composed(fields);
    if fields.is_empty() || !fields.iter().all(Option::is_some) {
        return RecordData::non_canonical(&listed);
    }
    let mut parts = Vec::with_capacity(fields.len());
    for (index, field) in fields.iter().enumerate() {
        let field = field.as_deref().unwrap_or_default();
        if names.contains(&index) {
            match listed_name(field, zone) {
                Some(name) => parts.push(name),
                None => return RecordData::non_canonical(&listed),
            }
        } else {
            parts.push(field.to_owned());
        }
    }
    let data = RecordData::from_provider(rtype, &parts.join(" "), None, TXT_READ);
    if data.is_canonical() {
        data
    } else {
        // What the listing stated, not the text with the names completed.
        RecordData::non_canonical(&listed)
    }
}

/// A and AAAA: the address, the text of the type's element.
// Source: Docs 4.6.2 (`<a>IP</a>`), 4.6.3 (`<aaaa>ipv6</aaaa>`).
fn read_address(rtype: RecordType, fields: &[Option<String>], zone: &DomainName) -> RecordData {
    read_fields(rtype, fields, &[], zone)
}

/// CNAME, NS, PTR and DNAME: one name in the element's `name`, absolute or relative to the zone.
// Source: Docs 4.6.4 (`<cname><name>canonical</name></cname>`), 4.6.5 (`<ns><name>`), 4.6.8
// (`<ptr><name>`, "absolute host name (with the dot at the end of the name)"), 4.6.10
// (`<dname><name>`).
fn read_target(rtype: RecordType, fields: &[Option<String>], zone: &DomainName) -> RecordData {
    read_fields(rtype, fields, &[0], zone)
}

/// MX: `preference`, then the name in `exchange/name`.
// Source: Docs 4.6.6 (`<mx><preference>priority</preference><exchange><name>mail-relay</name>
// </exchange></mx>`).
fn read_mx(fields: &[Option<String>], zone: &DomainName) -> RecordData {
    read_fields(RecordType::MX, fields, &[1], zone)
}

/// SRV: `priority`, `weight`, `port`, then the name in `target/name`.
// Source: Docs 4.6.7 (`<srv><priority>`, `<weight>`, `<port>`, `<target><name>`).
fn read_srv(fields: &[Option<String>], zone: &DomainName) -> RecordData {
    read_fields(RecordType::SRV, fields, &[3], zone)
}

/// SOA: `mname/name`, `rname/name`, `serial`, `refresh`, `retry`, `expire`, `minimum`.
// Source: Docs 4.6.1 and the listing example of 4.5.2.
fn read_soa(fields: &[Option<String>], zone: &DomainName) -> RecordData {
    read_fields(RecordType::SOA, fields, &[0, 1], zone)
}

/// HINFO, NAPTR, RP and any other type: the crate has no canonical text for them (design section
/// 4.7), so their fields are carried as non-canonical data.
// Source: Docs 4.6.11 to 4.6.13 for the fields of HINFO, NAPTR and RP.
fn read_other(fields: &[Option<String>]) -> RecordData {
    RecordData::non_canonical(&composed(fields))
}

/// TXT: the `string` elements joined, read with the `Raw` rule.
// Source: Docs 4.6.9 (`<txt>(<string>text</string>)+</txt>`); module documentation, note 3.
fn read_txt(rr: &Rr) -> RecordData {
    match rr.txt.as_deref() {
        Some(text) => RecordData::from_provider(RecordType::TXT, text, None, TXT_READ),
        None => RecordData::non_canonical(""),
    }
}

// ---- Writing -------------------------------------------------------------------------------------

/// The content of a record to stage.
#[derive(Debug)]
pub(super) enum Encoded {
    /// The fields of a type in `api::SHAPES`.
    Fields(&'static Shape, Vec<String>),
    /// The strings of a TXT record.
    Strings(Vec<String>),
}

impl Encoded {
    fn content(&self) -> Content<'_> {
        match self {
            Encoded::Fields(shape, values) => Content::Fields(shape, values),
            Encoded::Strings(strings) => Content::Strings(strings),
        }
    }
}

/// The API's content for a canonical value of `rtype`, or `None` when the client cannot send it
/// (module documentation).
pub(super) fn encode(rtype: RecordType, data: &RecordData) -> Option<Encoded> {
    if !data.is_canonical() {
        return None;
    }
    match rtype {
        RecordType::A | RecordType::AAAA => write_address(rtype, data),
        RecordType::CNAME | RecordType::NS | RecordType::PTR | RecordType::DNAME => {
            write_target(rtype, data)
        }
        RecordType::MX => write_mx(data),
        RecordType::SRV => write_srv(data),
        RecordType::TXT => write_txt(data),
        _ => None,
    }
}

/// The shape of `rtype` with `values`.
fn fields(rtype: RecordType, values: Vec<String>) -> Option<Encoded> {
    let shape = shape(&rtype.to_string())?;
    (shape.len() == values.len()).then_some(Encoded::Fields(shape, values))
}

/// A and AAAA: the canonical address as the element's text.
// Source: Docs 4.6.2 (`<a>192.168.0.1</a>`), 4.6.3 (`<aaaa>222:10:2521:1:210:4bff:fe10:d24</aaaa>`).
fn write_address(rtype: RecordType, data: &RecordData) -> Option<Encoded> {
    fields(rtype, vec![data.as_str().to_owned()])
}

/// CNAME, NS, PTR and DNAME: the absolute name with its trailing dot in the element's `name`.
// Source: Docs 4.6.4, 4.6.5, 4.6.8 and 4.6.10 (examples `test.ru.`, `ns3-l2.nic.ru.`,
// `www.test.ru.`).
fn write_target(rtype: RecordType, data: &RecordData) -> Option<Encoded> {
    let target = TargetName::parse(data.as_str()).ok()?;
    fields(rtype, vec![host(&target)?])
}

/// MX: the preference, then the exchange with its trailing dot.
// Source: Docs 4.6.6 (example `<preference>10</preference>`, `<name>mail.test.ru.</name>`).
fn write_mx(data: &RecordData) -> Option<Encoded> {
    let mx = Mx::from_data(data).ok()?;
    fields(
        RecordType::MX,
        vec![mx.preference.to_string(), host(&mx.exchange)?],
    )
}

/// SRV: priority, weight, port, then the target with its trailing dot.
// Source: Docs 4.6.7 (example `0`, `5`, `5060`, `sipserver.test.ru.`).
fn write_srv(data: &RecordData) -> Option<Encoded> {
    let srv = Srv::from_data(data).ok()?;
    fields(
        RecordType::SRV,
        vec![
            srv.priority.to_string(),
            srv.weight.to_string(),
            srv.port.to_string(),
            host(&srv.target)?,
        ],
    )
}

/// TXT: the value itself, cut into strings (module documentation, note 3).
// Source: Docs 4.6.9.
fn write_txt(data: &RecordData) -> Option<Encoded> {
    let txt = Txt::from_data(data).ok()?;
    Some(Encoded::Strings(txt_strings(&txt)?))
}

/// Whether `c` can be written in a `string` element (module documentation, note 3): not a
/// control character, and an XML 1.0 character.
fn writable_char(c: char) -> bool {
    !c.is_control() && !matches!(c, '\u{FFFE}' | '\u{FFFF}')
}

/// The strings of a TXT value, each the literal text of one character-string: at most
/// [`STRING_MAX`] bytes each, cut between characters where neither side of the cut is a space.
/// `None` for a value outside what is established (module documentation, note 3), or one that
/// cannot be cut so.
pub(super) fn txt_strings(txt: &Txt) -> Option<Vec<String>> {
    // The value itself, in the `Raw` dialect: `None` for octets that are not valid UTF-8.
    let text = TXT_WRITE.write(txt)?;
    if text.is_empty()
        || text.starts_with(' ')
        || text.ends_with(' ')
        || text.contains("  ")
        || !text.chars().all(writable_char)
    {
        return None;
    }
    let mut out = Vec::new();
    let mut rest = text.as_str();
    while rest.len() > STRING_MAX {
        let cut = (1..=STRING_MAX).rev().find(|&at| {
            rest.is_char_boundary(at)
                && rest.as_bytes().get(at - 1) != Some(&b' ')
                && rest.as_bytes().get(at) != Some(&b' ')
        })?;
        out.push(rest.get(..cut)?.to_owned());
        rest = rest.get(cut..)?;
    }
    out.push(rest.to_owned());
    Some(out)
}

/// A domain name as written: absolute with its trailing dot; `None` for a name whose canonical
/// text needs a backslash escape.
fn host(name: &TargetName) -> Option<String> {
    let text = name.as_str();
    (!text.contains('\\')).then(|| text.to_owned())
}

/// Whether `owner`, an owner name relative to the zone, is one the API takes for an SRV record:
/// `_service._protocol` or `name._service._protocol` (module documentation, "SRV owner names").
// Observed against the live API of nic.ru on 2026-12-07 (`live_nicru_assumptions` and a probe
// of plain requests): `_svc._tcp.label` refused with code 4315, whose message names these two
// forms.
fn srv_owner(owner: &str) -> bool {
    let labels: Vec<&str> = owner.split('.').collect();
    let underscored = |label: &&str| label.len() > 1 && label.starts_with('_');
    match labels.as_slice() {
        [service, protocol] => underscored(service) && underscored(protocol),
        [name, service, protocol] => {
            !name.is_empty() && underscored(service) && underscored(protocol)
        }
        _ => false,
    }
}

/// The owner name as written: relative to the zone, `@` for the apex.
fn owner<'n>(name: &'n DomainName, zone: &DomainName) -> Result<&'n str, Error> {
    match name.relative_to(zone) {
        Some("") => Ok("@"),
        Some(relative) => Ok(relative),
        None => Err(Error::name_outside_zone(name.clone(), zone.clone())),
    }
}

/// A record's TTL as listed: `ProviderDefault` for a record without `<ttl>`, which takes the
/// zone's default ("If ttl setting has not been set in the request, TTL default value will be
/// applied", Docs 4.6); `None` for a number outside the model's range.
pub(super) fn read_ttl(secs: Option<u32>) -> Option<RrsetTtl> {
    match secs {
        None => Some(RrsetTtl::ProviderDefault),
        Some(secs) => RrsetTtl::from_secs(secs).ok(),
    }
}

/// The `<ttl>` a staged record carries: the number, or none for the zone's default (and for a
/// TTL the read could not state, which a record added to such a set has always been given).
pub(super) fn api_ttl(ttl: Option<RrsetTtl>) -> Option<u32> {
    ttl.and_then(RrsetTtl::explicit).map(Ttl::as_secs)
}

/// The refusal of a TXT value [`txt_strings`] cannot write, by the TXT value operations.
pub(super) fn unwritable_txt() -> Error {
    Error::InvalidInput {
        detail: Detail::constant(
            "the provider's encoding of this TXT value is not established: it must be valid \
             UTF-8 text without control characters, not empty, with no space at either end and \
             no two spaces in a row",
        ),
        code: None,
        maybe_applied: false,
    }
}

fn not_sendable() -> Error {
    Error::InvalidInput {
        detail: Detail::constant("the provider's encoding of this record data is not established"),
        code: None,
        maybe_applied: false,
    }
}

// ---- One operation -------------------------------------------------------------------------------

/// What the edits of one operation did so far.
#[derive(Clone, Copy, Debug, Default)]
struct Progress {
    /// Edits sent (or about to be sent).
    attempted: usize,
    /// Edits the API answered with success.
    staged: usize,
    /// An edit failed in a way that leaves open whether it was staged.
    unknown: bool,
}

/// One record-level operation: the client, the zone lock once the read has taken it, the zone's
/// service as the read found it, and what its edits did. A reading operation (`get_rrset`) only
/// reads.
pub(super) struct RecordOp<'a> {
    client: &'a Nicru,
    writing: bool,
    zone_guard: Mutex<Option<NameGuard>>,
    service: Mutex<Option<String>>,
    progress: Mutex<Progress>,
}

impl<'a> RecordOp<'a> {
    fn new(client: &'a Nicru, writing: bool) -> RecordOp<'a> {
        RecordOp {
            client,
            writing,
            zone_guard: Mutex::new(None),
            service: Mutex::new(None),
            progress: Mutex::new(Progress::default()),
        }
    }

    /// An operation that only reads.
    pub(super) fn reading(client: &'a Nicru) -> RecordOp<'a> {
        RecordOp::new(client, false)
    }

    /// An operation that writes; [`RecordOp::finish`] completes it.
    pub(super) fn writing(client: &'a Nicru) -> RecordOp<'a> {
        RecordOp::new(client, true)
    }

    /// Takes the zone lock unless this operation holds it already.
    async fn lock_zone(&self, zone: &DomainName) {
        let held = self
            .zone_guard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some();
        if held {
            return;
        }
        let guard = self.client.state().zone_locks.lock(zone).await;
        *self
            .zone_guard
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(guard);
    }

    /// The zone's service, as this operation's read found it.
    fn service(&self) -> Result<String, Error> {
        self.service
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or(Error::Protocol {
                detail: Detail::constant("a write was attempted before the zone was read"),
                maybe_applied: false,
            })
    }

    fn progress(&self) -> Progress {
        *self.progress.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn update_progress(&self, change: impl FnOnce(&mut Progress)) {
        change(&mut self.progress.lock().unwrap_or_else(PoisonError::into_inner));
    }

    /// Sends one edit. The zone is marked for a rollback before the edit is sent (design
    /// section 3.2), so that an operation that fails or is dropped after it is never published
    /// half-applied.
    ///
    /// `edit` builds the request's future, after the mark is set; the future is held once,
    /// where it is awaited, rather than also as an argument of this future. `edit` only builds
    /// the future and sends nothing itself.
    async fn stage<F>(&self, zone: &DomainName, edit: impl FnOnce() -> F) -> Result<(), Error>
    where
        F: Future<Output = Result<(), EditError>>,
    {
        self.client.mark_for(zone, Pending::Rollback);
        self.update_progress(|p| p.attempted += 1);
        match edit().await {
            Ok(()) => {
                self.update_progress(|p| p.staged += 1);
                Ok(())
            }
            Err(failed) => {
                if !failed.refused {
                    self.update_progress(|p| p.unknown = true);
                    // The edit may be applied whatever happens next.
                    keep();
                }
                Err(failed.error)
            }
        }
    }

    /// Ends a writing operation after the record layer returned `result`, still under the zone
    /// lock (module documentation). Every edit staged: commit, and a failed commit is the
    /// result (`Error::Transient`; when a listing right after it still shows staged changes the
    /// zone stays marked for a commit, confirmed, so the next operation publishes this complete
    /// change). An error after edits that may have been staged: they are rolled back; if that
    /// fails, its error is the result and the zone stays marked for a rollback (confirmed or
    /// not, as for the commit). Nothing staged: the result as it is.
    pub(super) async fn finish<T>(
        &self,
        zone: &DomainName,
        result: Result<T, Error>,
    ) -> Result<T, Error> {
        let progress = self.progress();
        if progress.attempted == 0 {
            return result;
        }
        let service = match self.service() {
            Ok(service) => service,
            Err(e) => return Err(e),
        };
        match result {
            Ok(value) => {
                // The layer stages every edit of its plan before it returns success: what is
                // staged now is exactly this operation's complete change.
                self.client.mark_for(zone, Pending::Commit);
                self.client
                    .commit_own(zone, &service, Commit::Write)
                    .await?;
                Ok(value)
            }
            Err(error) if progress.staged == 0 && !progress.unknown => {
                // Every edit sent was refused by its answer: nothing is staged.
                self.client.unmark(zone);
                Err(error)
            }
            Err(error) => {
                self.client.discard_own(zone, &service).await?;
                Err(error)
            }
        }
    }
}

impl RrsetBase for RecordOp<'_> {
    fn provider(&self) -> ProviderId {
        ProviderId::Nicru
    }

    fn capabilities(&self) -> &Capabilities {
        &super::meta::META.capabilities
    }

    fn locks(&self) -> &NameLocks {
        &self.client.locks
    }

    fn can_send(&self, rtype: RecordType, data: &RecordData) -> bool {
        encode(rtype, data).is_some()
    }
}

impl PerRecord for RecordOp<'_> {
    /// The record's identifier.
    type Handle = String;
    /// The service is kept by the operation; the read lists the whole zone and carries what
    /// else is at the name.
    type Context = Neighbors;

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<RecordsRead<String, Neighbors>, Error> {
        self.lock_zone(zone).await;
        let target = self.client.resolve_zone(zone).await?;
        self.client
            .settle_leftovers(zone, &target, !self.writing)
            .await?;
        *self.service.lock().unwrap_or_else(PoisonError::into_inner) = Some(target.service.clone());
        let listing = self.client.api.records(&target.service, zone).await?;
        if listing.has_changes == Some(true) {
            // Staged after the zone lookup: not by this process, which holds the zone lock and
            // has settled its own.
            return Err(rejected(if self.writing {
                FOREIGN_CHANGES
            } else {
                STAGED_READ
            }));
        }
        let (records, others): (Vec<_>, Vec<_>) = listing
            .records
            .into_iter()
            .filter(|rr| rr.owner.as_ref() == Some(name))
            .partition(|rr| rr.rtype.parse::<RecordType>().ok() == Some(rtype));
        // The listing holds every record of the zone, and the API documents no disabled
        // records: the other records of the name are all the data there besides this type.
        let neighbors = Neighbors::of(
            rtype,
            others.iter().map(|rr| rr.rtype.parse::<RecordType>().ok()),
        );
        let records = records
            .into_iter()
            .map(|rr| Stored {
                data: read_record(rtype, &rr, zone),
                // The API documents no disabled records.
                enabled: true,
                ttl: read_ttl(rr.ttl),
                handle: rr.id,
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
        let owner = owner(name, zone)?;
        if rtype == RecordType::SRV && !srv_owner(owner) {
            return Err(Error::InvalidInput {
                detail: Detail::constant(
                    "the provider takes an SRV record only at `_service._protocol` or \
                     `name._service._protocol` below the zone",
                ),
                code: None,
                maybe_applied: false,
            });
        }
        // The provider's default, requested, configured or as read, is sent as no TTL: the
        // zone's default applies (Docs 4.6). So is a TTL the read could not state, as before.
        let ttl = api_ttl(ttl.resolve(self.client.ttl));
        let service = self.service()?;
        let type_name = rtype.to_string();
        self.stage(zone, || {
            self.client
                .api
                .add_record(&service, zone, owner, ttl, &type_name, encoded.content())
        })
        .await
    }

    async fn update(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        context: &Neighbors,
        record: &Stored<String>,
        update: &RecordUpdate<'_>,
    ) -> Result<(), Error> {
        if update.enable || update.data.is_some() {
            // The records read are all enabled, and `updates_in_place` is false: the layer never
            // asks for this.
            return Err(Error::Protocol {
                detail: Detail::constant("the provider has no edit call for this change"),
                maybe_applied: false,
            });
        }
        let Some(ttl) = update.ttl else {
            return Ok(());
        };
        // No edit call: the same value with the new TTL, and the deletion of the old record.
        // Both are staged and published by the operation's one commit. For a singleton type
        // (CNAME, DNAME) the deletion is staged first, so that the zone never holds two staged
        // records of the type at the name (design section 3.4); for other types the new record
        // goes first, as the record layer orders a replacement.
        if encode(rtype, &record.data).is_none() {
            return Err(Error::InvalidInput {
                detail: Detail::constant(
                    "the TTL of a record whose value this client cannot write cannot be changed",
                ),
                code: None,
                maybe_applied: false,
            });
        }
        let renewed = SetTtl::Requested(ttl);
        if singleton(rtype) {
            self.delete(zone, name, rtype, context, record).await?;
            return self
                .create(zone, name, rtype, context, &record.data, renewed)
                .await;
        }
        self.create(zone, name, rtype, context, &record.data, renewed)
            .await?;
        self.delete(zone, name, rtype, context, record).await
    }

    async fn delete(
        &self,
        zone: &DomainName,
        _name: &DomainName,
        _rtype: RecordType,
        _context: &Neighbors,
        record: &Stored<String>,
    ) -> Result<(), Error> {
        let service = self.service()?;
        self.stage(zone, || {
            self.client
                .api
                .delete_record(&service, zone, &record.handle)
        })
        .await
    }

    fn updates_in_place(&self) -> bool {
        false
    }

    fn holds_cname(&self, _rtype: RecordType, context: &Neighbors) -> Option<bool> {
        context.holds_cname()
    }

    fn holds_other_data(&self, _rtype: RecordType, context: &Neighbors) -> Option<bool> {
        context.holds_other_data()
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

/// The types whose records the client can represent: TXT and the types of `api::SHAPES`.
fn shown(rtype: RecordType) -> bool {
    let name = rtype.to_string();
    name == TXT || shape(&name).is_some()
}

impl Nicru {
    /// `list_rrsets`: every record of the zone, grouped by owner name and type, under the zone
    /// lock and only while the zone has no staged changes (module documentation).
    pub(super) async fn list_zone(&self, zone: &DomainName) -> Result<ZoneListing, Error> {
        rrsets::check_list(&RecordOp::reading(self), zone)?;
        let _zone_guard = self.state().zone_locks.lock(zone).await;
        let target = self.resolve_zone(zone).await?;
        self.settle_leftovers(zone, &target, true).await?;
        let listing = self.api.records(&target.service, zone).await?;
        if listing.has_changes == Some(true) {
            return Err(rejected(STAGED_READ));
        }
        let mut groups: BTreeMap<(String, String), Group> = BTreeMap::new();
        for rr in &listing.records {
            let rtype = rr.rtype.parse::<RecordType>().ok();
            // Spellings of one name or type that mean the same land in one group; names that
            // are not valid share one group per type.
            let key = (
                rr.owner
                    .as_ref()
                    .map_or_else(|| "raw:".to_owned(), |n| n.as_str().to_owned()),
                rtype.map_or_else(|| format!("raw:{}", rr.rtype), |t| t.to_string()),
            );
            let ttl = read_ttl(rr.ttl);
            let group = groups.entry(key).or_insert_with(|| Group {
                name: rr.owner.clone(),
                type_name: rr.rtype.clone(),
                rtype,
                ttl: None,
                records: Vec::new(),
            });
            // The smallest TTL of the set (design section 3.6, `TtlSupport::PerRecord`).
            group.ttl = RrsetTtl::of_records([group.ttl, ttl]);
            if let Some(rtype) = rtype.filter(|&t| shown(t)) {
                group.records.push(read_record(rtype, rr, zone));
            }
        }
        let mut out = Listing::new(zone);
        for group in groups.into_values() {
            let type_name = group
                .rtype
                .map_or_else(|| group.type_name.clone(), |rtype| rtype.to_string());
            match group.rtype {
                Some(rtype) if shown(rtype) => {
                    out.push(group.name, &type_name, group.ttl, group.records);
                }
                // A type whose element no source shows, or no record type at all: reported,
                // never dropped. A name that is not valid, or not within the zone, is reported
                // under the zone's name, as `Listing::push` does.
                rtype => match group.name.filter(|n| n.is_within(zone)) {
                    None => out.skip(zone.clone(), &type_name, SkipReason::UnsupportedName),
                    Some(name) => {
                        let reason = match rtype {
                            Some(_) => SkipReason::NotPlainRecords,
                            None => SkipReason::UnknownType,
                        };
                        out.skip(name, &type_name, reason);
                    }
                },
            }
        }
        out.finish(ProviderId::Nicru)
    }
}

#[cfg(test)]
mod tests {
    use super::{EditError, RecordOp};
    use super::{Encoded, encode, read_record, txt_strings};
    use crate::context::{Context, ContextOptions};
    use crate::error::Error;
    use crate::name::DomainName;
    use crate::providers::nicru::api::{Rr, shape};
    use crate::providers::nicru::client::Nicru;
    use crate::providers::nicru::config::{NicruConfig, NicruCredentials};
    use crate::record::{RecordData, RecordType, Txt};
    use crate::redact::Detail;
    use secrecy::SecretString;

    fn rr(rtype: &str, fields: &[Option<&str>], txt: Option<&str>) -> Rr {
        Rr {
            id: "1".into(),
            owner: None,
            rtype: rtype.into(),
            ttl: None,
            txt: txt.map(str::to_owned),
            fields: fields.iter().map(|f| f.map(str::to_owned)).collect(),
        }
    }

    fn data(rtype: RecordType, text: &str) -> RecordData {
        RecordData::parse(rtype, text).unwrap()
    }

    fn zone() -> DomainName {
        DomainName::parse("example.org").unwrap()
    }

    /// A name listed without the trailing dot is a name below the zone: the provider lists
    /// every target inside the zone so (observed on 2026-12-06 for NS, CNAME and MX, on
    /// 2026-12-07 for PTR and DNAME). An empty name inside a value was not observed and stays
    /// non-canonical data.
    #[test]
    fn names_listed_relative_are_names_below_the_zone() {
        for (rtype, fields, canonical) in [
            (
                RecordType::NS,
                vec![Some("ns.label")],
                "ns.label.example.org.",
            ),
            (RecordType::CNAME, vec![Some("www")], "www.example.org."),
            (RecordType::CNAME, vec![Some("WWW")], "www.example.org."),
            (
                RecordType::MX,
                vec![Some("10"), Some("ns.label")],
                "10 ns.label.example.org.",
            ),
            (RecordType::PTR, vec![Some("host")], "host.example.org."),
            (RecordType::DNAME, vec![Some("other")], "other.example.org."),
            (
                RecordType::SRV,
                vec![Some("0"), Some("5"), Some("5060"), Some("sip")],
                "0 5 5060 sip.example.org.",
            ),
            // Without the trailing dot a name is never read as absolute.
            (
                RecordType::MX,
                vec![Some("10"), Some("mail.example.org")],
                "10 mail.example.org.example.org.",
            ),
        ] {
            let got = read_record(rtype, &rr(&rtype.to_string(), &fields, None), &zone());
            assert!(got.is_canonical(), "{rtype} {fields:?}");
            assert_eq!(got.as_str(), canonical, "{rtype}");
            // What is read is what the client writes for that value, so a write of the value
            // read changes nothing.
            assert_eq!(got, data(rtype, canonical), "{rtype}");
        }
        for (rtype, fields, kept) in [
            (RecordType::NS, vec![Some("")], ""),
            (RecordType::MX, vec![Some("10"), Some("")], "10"),
            (RecordType::CNAME, vec![Some("bad name")], "bad name"),
        ] {
            let got = read_record(rtype, &rr(&rtype.to_string(), &fields, None), &zone());
            assert!(!got.is_canonical(), "{rtype} {fields:?}");
            assert_eq!(got.as_str(), kept, "{rtype}");
        }
    }

    /// `stage` holds the edit's future once, where it awaits it: it builds the future from the
    /// closure instead of taking it by value. The edit here holds 4 KiB across an await point.
    /// Measured on aarch64-apple-darwin with rustc 1.100.0 and 1.99.1, debug and release: the
    /// layer adds 32 bytes; taken by value, it added a copy of the edit.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn staging_holds_the_edit_once() {
        /// Most bytes the layer may add: room over what was measured, below one copy.
        const LAYER: usize = 512;
        let credentials = NicruCredentials::new(
            SecretString::from("test-only-password".to_owned()),
            SecretString::from("test-only-id".to_owned()),
            SecretString::from("test-only-secret".to_owned()),
        );
        let ctx = Context::new(ContextOptions::default()).unwrap();
        let client = Nicru::new(
            NicruConfig::new("test-only-user".to_owned()),
            credentials,
            &ctx,
        )
        .unwrap();
        let op = RecordOp::writing(&client);
        let zone = DomainName::parse("example.org").unwrap();
        let edit = || async {
            let buffer = std::hint::black_box([0u8; 4096]);
            tokio::task::yield_now().await;
            if buffer.is_empty() {
                return Err(EditError {
                    error: Error::Transient {
                        detail: Detail::constant("no edit in the test"),
                        maybe_applied: false,
                    },
                    refused: false,
                    stated: false,
                });
            }
            Ok(())
        };
        let alone = size_of_val(&edit());
        let staged = size_of_val(&op.stage(&zone, edit));
        assert!(alone >= 4096, "{alone}");
        assert!(
            staged <= alone + LAYER,
            "{staged} bytes for an edit of {alone}"
        );
    }

    #[test]
    fn each_type_reads_into_canonical_text() {
        for (rtype, fields, canonical) in [
            (RecordType::A, vec![Some("192.0.2.1")], "192.0.2.1"),
            (RecordType::AAAA, vec![Some("2001:DB8:0::1")], "2001:db8::1"),
            (
                RecordType::CNAME,
                vec![Some("Target.example.net.")],
                "target.example.net.",
            ),
            (
                RecordType::NS,
                vec![Some("ns1.example.net.")],
                "ns1.example.net.",
            ),
            (
                RecordType::PTR,
                vec![Some("www.example.org.")],
                "www.example.org.",
            ),
            (
                RecordType::DNAME,
                vec![Some("example.net.")],
                "example.net.",
            ),
            (
                RecordType::MX,
                vec![Some("10"), Some("mail.example.org.")],
                "10 mail.example.org.",
            ),
            (
                RecordType::SRV,
                vec![Some("0"), Some("5"), Some("5060"), Some("sip.example.org.")],
                "0 5 5060 sip.example.org.",
            ),
            (
                RecordType::SOA,
                vec![
                    Some("ns3-l2.nic.ru."),
                    Some("dns.nic.ru."),
                    Some("2011112002"),
                    Some("1440"),
                    Some("3600"),
                    Some("2592000"),
                    Some("600"),
                ],
                "ns3-l2.nic.ru. dns.nic.ru. 2011112002 1440 3600 2592000 600",
            ),
        ] {
            let got = read_record(rtype, &rr(&rtype.to_string(), &fields, None), &zone());
            assert!(got.is_canonical(), "{rtype} {fields:?}");
            assert_eq!(got.as_str(), canonical, "{rtype}");
        }
        let txt = read_record(
            RecordType::TXT,
            &rr("TXT", &[], Some("Location this machine: City")),
            &zone(),
        );
        assert_eq!(txt.as_str(), "\"Location this machine: City\"");
    }

    #[test]
    fn fields_that_do_not_parse_are_non_canonical() {
        for (rtype, fields, kept) in [
            (
                RecordType::A,
                vec![Some("not an address")],
                "not an address",
            ),
            (RecordType::A, vec![None], ""),
            (RecordType::CNAME, vec![Some("")], ""),
            (
                RecordType::MX,
                vec![Some("70000"), Some("mail.example.org.")],
                "70000 mail.example.org.",
            ),
            (
                RecordType::SRV,
                vec![Some("0"), None, Some("5060"), Some("sip.example.org.")],
                "0  5060 sip.example.org.",
            ),
            (
                "HINFO".parse().unwrap(),
                vec![Some("PC-Intel-700mhz"), Some("RUEL 6.0")],
                "PC-Intel-700mhz RUEL 6.0",
            ),
        ] {
            let got = read_record(rtype, &rr(&rtype.to_string(), &fields, None), &zone());
            assert!(!got.is_canonical(), "{rtype} {fields:?}");
            assert_eq!(got.as_str(), kept, "{rtype}");
        }
    }

    #[test]
    fn each_type_writes_the_documented_fields() {
        for (rtype, text, expected) in [
            (RecordType::A, "192.0.2.1", vec!["192.0.2.1"]),
            (RecordType::AAAA, "2001:db8::1", vec!["2001:db8::1"]),
            (
                RecordType::CNAME,
                "target.example.net.",
                vec!["target.example.net."],
            ),
            (RecordType::NS, "ns1.example.net.", vec!["ns1.example.net."]),
            (
                RecordType::PTR,
                "www.example.org.",
                vec!["www.example.org."],
            ),
            (RecordType::DNAME, "example.net.", vec!["example.net."]),
            (
                RecordType::MX,
                "10 mail.example.org.",
                vec!["10", "mail.example.org."],
            ),
            (RecordType::MX, "0 .", vec!["0", "."]),
            (
                RecordType::SRV,
                "1 5 5060 sip.example.org.",
                vec!["1", "5", "5060", "sip.example.org."],
            ),
        ] {
            let Some(Encoded::Fields(got_shape, values)) = encode(rtype, &data(rtype, text)) else {
                panic!("{rtype} {text}");
            };
            assert_eq!(got_shape.rtype, shape(&rtype.to_string()).unwrap().rtype);
            assert_eq!(values, expected, "{rtype}");
            // Read back through the same fields, the value is the same.
            let fields: Vec<Option<&str>> = values.iter().map(|v| Some(v.as_str())).collect();
            let back = read_record(rtype, &rr(&rtype.to_string(), &fields, None), &zone());
            assert_eq!(back, data(rtype, text), "{rtype}");
        }
        let Some(Encoded::Strings(strings)) = encode(
            RecordType::TXT,
            &data(RecordType::TXT, "\"v=spf1 mx -all\""),
        ) else {
            panic!("TXT");
        };
        assert_eq!(strings, ["v=spf1 mx -all"]);
    }

    #[test]
    fn long_txt_values_are_cut_away_from_spaces() {
        let plain = "a".repeat(600);
        let strings = txt_strings(&Txt::new(plain.as_bytes()).unwrap()).unwrap();
        assert_eq!(
            strings.iter().map(String::len).collect::<Vec<_>>(),
            [255, 255, 90]
        );
        assert_eq!(strings.concat(), plain);
        // A space at byte 255 moves the cut back.
        let spaced = format!("{} {}", "b".repeat(255), "c".repeat(10));
        let strings = txt_strings(&Txt::new(spaced.as_bytes()).unwrap()).unwrap();
        assert_eq!(strings.concat(), spaced);
        assert!(
            strings
                .iter()
                .all(|s| s.len() <= 255 && !s.starts_with(' ') && !s.ends_with(' '))
        );
        // No cut possible: a run of spaces over a whole string.
        let blank = format!("x{}x", " ".repeat(300));
        assert!(txt_strings(&Txt::new(blank.as_bytes()).unwrap()).is_none());
    }

    /// Each form observed on 2026-12-07 is written as its literal text, one string, and reads
    /// back as the same value through the same string.
    #[test]
    fn observed_txt_values_are_written_literally() {
        for (text, string) in [
            ("\"plain\"", "plain"),
            ("\"two words\"", "two words"),
            ("\"semi;colon k=v\"", "semi;colon k=v"),
            ("\"a\\\"b\"", "a\"b"),
            ("\"a\\\\b\"", "a\\b"),
            ("\"caf\\195\\169\"", "café"),
            ("\"\\\"quoted words\\\"\"", "\"quoted words\""),
            ("\"a\\\\\\\\b\"", "a\\\\b"),
            ("\"caf\\\\195\\\\169\"", "caf\\195\\169"),
            ("\"<a & 'b'>\"", "<a & 'b'>"),
        ] {
            let value = data(RecordType::TXT, text);
            let Some(Encoded::Strings(strings)) = encode(RecordType::TXT, &value) else {
                panic!("{text}");
            };
            assert_eq!(strings, [string], "{text}");
            let back = read_record(RecordType::TXT, &rr("TXT", &[], Some(string)), &zone());
            assert_eq!(back, value, "{text}");
        }
    }

    /// A long value is cut between characters: never inside a multi-byte character.
    #[test]
    fn long_txt_values_are_cut_between_characters() {
        let text = format!("{}{}", "a".repeat(254), "é".repeat(10));
        let strings = txt_strings(&Txt::new(text.as_bytes()).unwrap()).unwrap();
        assert_eq!(
            strings.iter().map(String::len).collect::<Vec<_>>(),
            [254, 20]
        );
        assert_eq!(strings.concat(), text);
    }

    /// `@` inside a value is the zone itself (observed on 2026-12-07 for CNAME, MX, PTR and
    /// DNAME), and the zone itself is written as its absolute name.
    #[test]
    fn the_zone_itself_as_a_target_reads_back_equal() {
        for (rtype, fields, canonical) in [
            (RecordType::CNAME, vec![Some("@")], "example.org."),
            (RecordType::PTR, vec![Some("@")], "example.org."),
            (RecordType::DNAME, vec![Some("@")], "example.org."),
            (
                RecordType::MX,
                vec![Some("10"), Some("@")],
                "10 example.org.",
            ),
            (
                RecordType::SRV,
                vec![Some("0"), Some("5"), Some("5060"), Some("@")],
                "0 5 5060 example.org.",
            ),
        ] {
            let got = read_record(rtype, &rr(&rtype.to_string(), &fields, None), &zone());
            assert_eq!(got, data(rtype, canonical), "{rtype}");
        }
    }

    #[test]
    fn srv_owner_names_follow_the_providers_two_forms() {
        for ok in ["_sip._tcp", "zw-live-1._sip._tcp", "_svc._udp"] {
            assert!(super::srv_owner(ok), "{ok}");
        }
        for refused in [
            "_svc._tcp.label",
            "@",
            "sip.tcp",
            "a.b._sip._tcp",
            "_._tcp",
            "label",
        ] {
            assert!(!super::srv_owner(refused), "{refused}");
        }
    }

    #[test]
    fn values_without_an_established_encoding_are_not_sent() {
        for (rtype, text) in [
            (RecordType::CNAME, "a\\.b.example.net."),
            (RecordType::TXT, "\" leading\""),
            (RecordType::TXT, "\"trailing \""),
            (RecordType::TXT, "\"\""),
            // Changed by the API: two spaces become one.
            (RecordType::TXT, "\"two  spaces\""),
            // Not valid UTF-8.
            (RecordType::TXT, "\"caf\\233\""),
            // Control characters.
            (RecordType::TXT, "\"tab\\009here\""),
            (RecordType::TXT, "\"line\\010break\""),
            (RecordType::TXT, "\"nul\\000\""),
            (RecordType::TXT, "\"del\\127\""),
            // U+0085, a C1 control character, in UTF-8.
            (RecordType::TXT, "\"c1\\194\\133\""),
            // U+FFFE, not an XML character.
            (RecordType::TXT, "\"x\\239\\191\\190\""),
            (RecordType::SOA, "a.example. b.example. 1 2 3 4 5"),
            (RecordType::CAA, "0 issue \"ca.example.net\""),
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
