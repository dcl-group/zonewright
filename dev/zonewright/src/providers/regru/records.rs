//! Record-level operations: the `PerRecord` shape of the record layer (`crate::rrsets`) over the
//! zone functions of the API, the listing of a zone, and the mapping between the API's content and
//! `RecordData`.
//!
//! The native unit is the individual record without an identifier: a record is created by a
//! per-type add function and removed by its owner name, its type, its content and, for some
//! types, its priority (`zone/remove_record`; documentation 9.18). Hence the per-record shape,
//! `Preconditions::ReadThenWrite` and no `atomic_rrset_write`: replacing an rrset is several
//! requests, creates first and removals last (the record layer decides the order). The record
//! layer does the checks, takes the per-name lock, reads, evaluates the expectation and computes
//! the requests; this file turns them into the API's calls:
//!
//! - read: `zone/get_resource_records`, every record of the zone in one answer (complete or an
//!   error, `api::Api::records`), filtered here by exact name and type. The handle of a record is
//!   its content exactly as the API returned it and, for the types whose removal names it, its
//!   listed `prio`. Records with the same handle at one name and type are one record to this
//!   client, since one removal removes all of them;
//! - create: the add function of the type (table below), sent once, with the name relative to the
//!   zone and the value, and then a read of the zone: the record must be listed with the value
//!   asked for, or the create is an error. The API answers `success` for an add it does not store
//!   (observed for TXT, section "TXT" below), so the answer alone proves nothing. No add function
//!   has a TTL parameter, so the capabilities say that a TTL cannot be set and the record layer
//!   refuses a requested one before any request;
//! - delete: `zone/remove_record` with the type and the content the read returned, and for MX, NS
//!   and SRV the listed `prio` as `priority`, sent once and never without a content (without it
//!   the function removes every record of the type at the name): a plan that would remove a record
//!   whose listed content is blank is refused with `Error::Rejected` before any write
//!   (`check_removable`), and `api::Api::remove_record` refuses a blank content before its request
//!   as a second guard. Each removal is followed by a read of the zone as in `txt.rs`: whatever
//!   the API answered (`success`, or `RR_NOT_FOUND` when it found nothing to remove), a record
//!   with that handle still listed is `Error::Protocol`, and one no longer listed is removed,
//!   by this call or by another writer;
//! - update: not used. The API has no function that changes a record; `zone/update_records`
//!   (documentation 9.12) only sequences add and remove actions in one request, stops at the first
//!   failing action without undoing the earlier ones (so it is not atomic), and is available to
//!   partners only. A TTL change is refused before any request, and a CNAME is replaced by a
//!   removal and a create.
//!
//! # Content per type
//!
//! Sources. A, AAAA and TXT: the documentation, <https://www.reg.ru/reseller/api2doc> (read on
//! 2026-11-14 in a browser; section numbers are its own), confirmed by the live tests of
//! 2026-12-06. CNAME, MX, NS, SRV and CAA: the documentation has their add functions (9.4 to
//! 9.10) but not the listing form; every row below was observed against the live API of reg.ru on
//! 2026-12-06 (a probe of plain calls: one record of each type added, the zone listed, both name
//! servers asked five minutes later, the records removed). `api.rs` records each call with what
//! was sent and what came back.
//!
//! | Type  | Listed (`content`, `prio`)                               | Written with                                                         | Removed with                         |
//! | ----- | -------------------------------------------------------- | -------------------------------------------------------------------- | ------------------------------------ |
//! | A     | the IPv4 address, `prio` 0                               | `zone/add_alias`: `subdomain`, `ipaddr` (9.2)                        | `record_type`, `content`             |
//! | AAAA  | the IPv6 address, `prio` 0                               | `zone/add_aaaa`: `subdomain`, `ipaddr` (9.3)                         | `record_type`, `content`             |
//! | TXT   | the text as written, unquoted, `prio` 0                  | `zone/add_txt`: `subdomain`, `text` (9.9)                            | `record_type`, `content`             |
//! | CNAME | the target, absolute with its dot, `prio` 0              | `zone/add_cname`: `subdomain`, `canonical_name`                      | `record_type`, `content`             |
//! | MX    | the exchange, absolute; the preference in `prio`         | `zone/add_mx`: `subdomain`, `mail_server`, `priority`                | `record_type`, `content`, `priority` |
//! | NS    | the name server, absolute; the record number in `prio`   | `zone/add_ns`: `subdomain`, `dns_server`, `record_number`            | `record_type`, `content`, `priority` |
//! | SRV   | `<weight> <port> <target>`; the priority in `prio`       | `zone/add_srv`: `service`, `priority`, `weight`, `target`, `port`    | `record_type`, `content`, `priority` |
//! | CAA   | `<flags> <tag> "<value>"`, `prio` 0                      | `zone/add_caa`: `subdomain`, `flags`, `tag`, `value`                 | `record_type`, `content`             |
//!
//! Removal. A, AAAA and TXT records were removed by their content without `priority` (live
//! tests). MX, NS and SRV records were not found by their content alone and were removed once
//! `priority` carried the listed `prio` (`api::Api::remove_record`). A CNAME and a CAA record
//! were removed by their listed content without `priority` (`live_regru_assumptions`; the probe
//! had removed them by name and type alone, which this client never sends). The read after a
//! removal reports a record that stayed.
//!
//! Names inside values. A name sent without the trailing dot was stored with it
//! (`target.example.net` as a `canonical_name`, 2026-12-06; `mx.example.net` as a `mail_server`,
//! `dns_server` and SRV `target`, 2026-12-07) or relative to the zone (`host` and `host.<label>`
//! became `host.<zone>.` and `host.<label>.<zone>.` for all four functions, probes `forms` and
//! `targets`, 2026-12-07), and `@` became the zone's name; which names are taken as absolute is
//! not known (perhaps those that end in a top-level domain), so the client sends every name
//! absolute, with the dot. A target inside the zone and the zone
//! itself were stored, listed and served as sent (2026-12-07, probe `forms`). The root name is
//! refused by the API (`zone/add_mx` with `mail_server` `.`: `MAILHOST_INVALID`; `zone/add_srv`
//! with `target` `.`: `TARGET_INVALID`; probe `forms`, 2026-12-07), and the client refuses it
//! after the read and before any write.
//!
//! NS. The record number of `zone/add_ns` is what the listing calls `prio`. The client gives a
//! new record the smallest number from 1 up that no NS record at the name was listed with. The
//! probe sent 1; on 2026-12-07 the numbers 0, 2, 2 again and 5 were accepted and listed as sent
//! (`api::Api::add_ns`). What the number orders at the name servers was not observed; the client
//! needs no order. The NS set at the zone's apex belongs to the provider (it is listed, with the
//! numbers 0 and 1) and the record layer refuses to write it.
//!
//! SRV. `service` is the whole owner name relative to the zone (`_sip._tcp.label`); the function
//! has no `subdomain`. A removal names the same relative name as `subdomain`. An owner name that
//! does not begin with a service and a protocol label is refused by the API (`SERVICE_INVALID`)
//! and by the client before any write ([`srv_owner`]).
//!
//! CAA. Observed: `0 issue "letsencrypt.org"` (probe, 2026-12-06), and through the client
//! (`live_regru_assumptions`, 2026-12-07) `0 issue`, `128 issuewild`, `0 iodef` with a `mailto:`
//! value, and `0 issue "ca.example.net; account=zw-live"` (a space and a `;` in the value): each
//! stored, listed as `<flags> <tag> "<value>"` and served by every name server as written. The
//! client sends any flags and tag, and a value of printable ASCII without `"` and `\` (how the
//! listing would spell either inside its quotes is not known); the read after the create fails
//! the operation when the record is not listed with the value asked for.
//!
//! # TXT
//!
//! Dialect `Auto` on read and `Raw` on write, the rule of the TXT value operations (`txt.rs`,
//! which records the observations): the listing returns the text as it was written, and the
//! client writes values of printable ASCII and of the control characters seen stored, spaces and
//! `"` inside them included, each `\` doubled, without a space or a control character at either
//! end and not with a `"` at both ends ([`sendable_txt`], [`txt_text`]). Content with a `"` at
//! its start and none at its end is the text itself ([`txt_read`]). Listed content with a `\` is
//! read as the name servers serve it, `\\` as `\` and `\` before a letter as the letter
//! (`back\slash` was served as `backslash`); content with a `\` before anything else, or with a
//! `\` and a `"` at both ends, was not observed and is carried as non-canonical data
//! ([`txt_unescape`], [`read_content`]).
//!
//! The API answers `success` and stores nothing for a text that equals a text of the name when
//! the case of letters is ignored (observed, `txt.rs`). Two such values therefore cannot be
//! members of one TXT rrset at reg.ru, and a set cannot be replaced by one that differs only in
//! case in the creates-first order of this layer. A plan with such a create is refused with
//! `Error::Rejected` before any write ([`Regru::check_plan`](PerRecord::check_plan)); the caller
//! deletes the rrset first.
//!
//! # Names
//!
//! Relative to the zone, `@` for the apex and `*` for a wildcard (9.2, 9.3, 9.11). Observed
//! against the live API of reg.ru on 2026-12-06 (probe): an A record at `*.w.<label>` was
//! accepted, listed and served for a name under it, and a `subdomain` sent in upper case was
//! listed and served in lower case. The crate's names are in lower case already.
//!
//! # HTTPS: read, not written
//!
//! Observed against the live API of reg.ru on 2026-12-06 (a second probe of plain calls):
//! `zone/add_https` with `subdomain`, `priority` 1, `target` `.` and `value` `alpn=h2` was
//! accepted and listed as `{"content":". \"alpn=h2\"","prio":1,"rectype":"HTTPS",…}`: the content
//! is `<target> "<value>"`, the value between double quotes, and the priority is `prio`. Its
//! removal was answered `RR_NOT_FOUND` without a content, with the listed content (with and
//! without `priority` 1) and with the content `1 . "alpn=h2"` or `1 . alpn=h2`; it succeeded with
//! the content `. alpn=h2`, the value without the quotes the listing shows, and `priority` 1. What
//! the name servers serve for the record was not asked. `zone/add_svcb` was refused:
//! `INVALID_ZONE_RECORD_TYPE`.
//!
//! A third probe, on 2026-12-07 (`https`): a `target` other than `.` (a host inside the zone) was
//! refused with `HTTPS_TARGET_INVALID`, with and without a `value`; `priority` 2 with `alpn=h3`
//! and `priority` 1 with `alpn=h2,h3 port=8443 ipv4hint=192.0.2.1` were stored, listed as
//! `. "<value>"` and served by both name servers as `2 . alpn="h3"` and
//! `1 . alpn="h2,h3" port=8443 ipv4hint=192.0.2.1`. A removal by the listed content with
//! `priority`, and one by name and type alone, were answered `RR_NOT_FOUND`; on 2026-12-08 (probe
//! `https-remove`) both were removed by the content `. <value>`, the value without the quotes,
//! with `priority` equal to the listed `prio` (2 and 1), the form of 2026-12-06.
//!
//! The client reads an HTTPS record from the listing where the content has the listed form and
//! the result parses (`<prio> <target> <value>`); anything else is non-canonical data. It does not
//! write or remove HTTPS records: the type is in `read_only_types`. The API takes only the target
//! `.` (an alias form is refused), and the one removal that worked (2026-12-06, `. alpn=h2` with
//! `priority` 1) rebuilds the content by a rule seen once; two removals in other forms failed.
//!
//! # Other types
//!
//! Any other type's content is carried as non-canonical data (design section 4.9), never parsed
//! by a guessed rule. An SVCB rrset, which the API was seen to refuse to create, would be reported
//! in `skipped` as `NotPlainRecords`.
//!
//! TTL, disabled records, SOA: no function sets a TTL and the listing states none per record
//! (only the zone's `soa` object, which is not a record and not listed): every TTL is the
//! provider's, and every rrset reads with `RrsetTtl::ProviderDefault`, which a write may also ask
//! for. Observed against the live API of reg.ru on 2026-12-06 (live tests and probe): a set
//! written without a TTL read back with `RrsetTtl::ProviderDefault`, the zone's `soa` object was
//! `{"minimum_ttl":"3h","ttl":"1d"}`, and both name servers served every record of the probe
//! with a TTL of 86400. `state` is documented as obsolete, was `A` for every record observed, and
//! every record is published.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::{DomainName, TargetName};
use crate::provider::{SkipReason, ZoneListing};
use crate::record::{Caa, Mx, RecordData, RecordType, RrsetTtl, Srv, Txt, TxtDialect};
use crate::redact::Detail;
use crate::rrsets::{
    self, Listing, Neighbors, PerRecord, RecordUpdate, RecordsRead, RrsetBase, SetTtl, Step, Stored,
};

use super::api::{A, AAAA, CAA, CNAME, HTTPS, MX, NS, Rr, SRV, TXT, blank_content};
use super::client::Regru;
use super::txt::subdomain;

/// How TXT content is read: quoted text as presentation format, anything else as the value (the
/// TXT value operations' rule, design section 11.2).
const TXT_READ: TxtDialect = TxtDialect::Auto;

/// How the TXT content `content` is read: [`TXT_READ`], except for content with a double quote
/// at one end only, which is the text itself.
// Observed against the live API of reg.ru on 2026-12-07 (probe `txt`): `zone/add_txt` of
// `"open quote` and of `close quote"` was listed with exactly that content and served by both
// name servers as that text, quote included. Read as presentation format, the first would be an
// unterminated string.
pub(super) fn txt_read(content: &str) -> TxtDialect {
    let quoted_at_both_ends = content.len() >= 2 && content.ends_with('"');
    if content.starts_with('"') && !quoted_at_both_ends {
        TxtDialect::Raw
    } else {
        TXT_READ
    }
}

/// How TXT content is written: the value itself (lego regru.go lines 147 and 170 pass the value
/// unquoted).
const TXT_WRITE: TxtDialect = TxtDialect::Raw;

/// The record number of the first NS record the client adds at a name.
// Observed against the live API of reg.ru on 2026-12-06 (probe): `record_number` 1 was accepted.
// The number 0 was not sent.
const FIRST_NS_NUMBER: u32 = 1;

/// The types this client reads and writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    A,
    Aaaa,
    Txt,
    Cname,
    Mx,
    Ns,
    Srv,
    Caa,
    /// Read only (module documentation).
    Https,
}

impl Kind {
    /// The kind of `rtype`; `None` for a type outside `record_types`.
    pub(super) fn of(rtype: RecordType) -> Option<Kind> {
        match rtype {
            RecordType::A => Some(Kind::A),
            RecordType::AAAA => Some(Kind::Aaaa),
            RecordType::TXT => Some(Kind::Txt),
            RecordType::CNAME => Some(Kind::Cname),
            RecordType::MX => Some(Kind::Mx),
            RecordType::NS => Some(Kind::Ns),
            RecordType::SRV => Some(Kind::Srv),
            RecordType::CAA => Some(Kind::Caa),
            RecordType::HTTPS => Some(Kind::Https),
            _ => None,
        }
    }

    /// The type name of `rectype` and `record_type`.
    fn api_name(self) -> &'static str {
        match self {
            Kind::A => A,
            Kind::Aaaa => AAAA,
            Kind::Txt => TXT,
            Kind::Cname => CNAME,
            Kind::Mx => MX,
            Kind::Ns => NS,
            Kind::Srv => SRV,
            Kind::Caa => CAA,
            Kind::Https => HTTPS,
        }
    }

    /// The listed `prio` of a record of this kind is part of what identifies it: a removal has to
    /// name it as `priority` (observed, `api::Api::remove_record`; for HTTPS, which the client
    /// does not remove, the module documentation).
    fn has_priority(self) -> bool {
        matches!(self, Kind::Mx | Kind::Ns | Kind::Srv | Kind::Https)
    }
}

/// What identifies a record at its name and type: the content exactly as the API returned it and,
/// for MX, NS, SRV and HTTPS, the listed `prio`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Handle {
    /// `content` of the listing.
    content: String,
    /// `prio` of the listing for the kinds whose removal names it; `None` for every other kind
    /// and for a record of such a kind that was listed without a readable `prio`.
    prio: Option<u32>,
}

impl Handle {
    /// The handle of a listed record of `kind`.
    fn of(kind: Kind, content: String, prio: Option<u32>) -> Handle {
        Handle {
            content,
            prio: prio.filter(|_| kind.has_priority()),
        }
    }
}

/// What a read of one name and type hands to the writes.
#[derive(Debug)]
pub(crate) struct AtName {
    /// What else is at the name.
    neighbors: Neighbors,
    /// The contents of the listed records of the name and type, copies included: what a new TXT
    /// text is compared with.
    contents: Vec<String>,
    /// The handles of the listed records of the name and type that this operation has not
    /// removed: what has to be listed still after a removal ([`removed_more`]).
    listed: Mutex<Vec<Handle>>,
    /// The record numbers in use by the NS records of the name, the listed ones and those this
    /// operation has given out since.
    ns_numbers: Mutex<BTreeSet<u32>>,
}

impl AtName {
    /// A record number no NS record of the name has, taken into use.
    fn next_ns_number(&self) -> u32 {
        let mut used = self
            .ns_numbers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut number = FIRST_NS_NUMBER;
        while used.contains(&number) {
            number = number.saturating_add(1);
            if number == u32::MAX {
                break;
            }
        }
        used.insert(number);
        number
    }
}

// ---- Reading -------------------------------------------------------------------------------------

/// A value as the API returned it in `content` and `prio`: canonical where it parses,
/// non-canonical otherwise (design section 4.9). The listing forms are those of the module
/// documentation's table.
pub(super) fn read_content(kind: Kind, content: &str, prio: Option<u32>) -> RecordData {
    match kind {
        // Source: the documentation, 9.11 (`content`: "IP address for A", "IPv6 address for
        // AAAA"; the example answer has `"content": "111.222.111.222"` with `"rectype": "A"`).
        // The parser canonicalizes the spelling of an IPv6 address.
        Kind::A => RecordData::from_provider(RecordType::A, content, None, TXT_READ),
        Kind::Aaaa => RecordData::from_provider(RecordType::AAAA, content, None, TXT_READ),
        // The text as written (observed, `txt.rs`), read as the name servers serve it: a
        // backslash escapes the character after it ([`txt_unescape`]); content with a backslash
        // in a form that was not observed is non-canonical data. Content with a quote at its
        // start and none at its end is the text itself (observed, [`txt_read`]); content with a
        // quote at both ends and no backslash, which the API was not seen to list (it strips
        // such quotes), is read as presentation format (design section 4.4).
        Kind::Txt => match txt_unescape(content) {
            Some(text) => RecordData::from_provider(RecordType::TXT, &text, None, txt_read(&text)),
            None => RecordData::non_canonical(content),
        },
        // An absolute name with its trailing dot (observed).
        Kind::Cname => RecordData::from_provider(RecordType::CNAME, content, None, TXT_READ),
        Kind::Ns => RecordData::from_provider(RecordType::NS, content, None, TXT_READ),
        // The preference (MX) or the priority (SRV) is `prio`, the rest of the value `content`
        // (observed): the value is the two joined. Without a readable `prio` the content alone is
        // not the value.
        Kind::Mx | Kind::Srv => {
            let rtype = if kind == Kind::Mx {
                RecordType::MX
            } else {
                RecordType::SRV
            };
            match prio {
                Some(prio) => {
                    let data = RecordData::from_provider(
                        rtype,
                        &format!("{prio} {}", content.trim()),
                        None,
                        TXT_READ,
                    );
                    if data.is_canonical() {
                        data
                    } else {
                        RecordData::non_canonical(content)
                    }
                }
                None => RecordData::non_canonical(content),
            }
        }
        // `<flags> <tag> "<value>"` (observed), which is the presentation format.
        Kind::Caa => RecordData::from_provider(RecordType::CAA, content, None, TXT_READ),
        Kind::Https => read_https(content, prio),
    }
}

/// HTTPS: `<target> "<value>"` with the priority in `prio` (observed for `. "alpn=h2"` with
/// `prio` 1, module documentation), read as `<prio> <target> <value>`. Content in any other form
/// (no value, a value that is not between quotes, a quote or a backslash inside it) and a record
/// without a readable `prio` are non-canonical data: no such record was observed.
fn read_https(content: &str, prio: Option<u32>) -> RecordData {
    let parsed = || {
        let (target, rest) = content.trim().split_once(' ')?;
        let value = rest.strip_prefix('"')?.strip_suffix('"')?;
        if value.is_empty() || value.contains(['"', '\\']) {
            return None;
        }
        let data = RecordData::from_provider(
            RecordType::HTTPS,
            &format!("{} {target} {value}", prio?),
            None,
            TXT_READ,
        );
        data.is_canonical().then_some(data)
    };
    parsed().unwrap_or_else(|| RecordData::non_canonical(content))
}

/// What a listing does with an rrset of the API type `type_name`.
#[derive(Debug, PartialEq, Eq)]
enum Listed {
    /// A type this client reads.
    Read(Kind),
    /// A type whose content form is neither documented nor observed: carried as non-canonical
    /// data.
    Opaque,
    /// A type whose value may include a priority the listing keeps apart from `content`, in a
    /// form that was not observed: skipped.
    Skip,
}

/// How a listing treats `type_name` (see the module documentation).
// Source: the documentation, 9.11 (`prio` next to `content` in the listing); for SVCB, the form
// HTTPS was observed to have, which a record of its sister type would share.
fn listed(type_name: &str) -> Listed {
    match type_name.parse::<RecordType>() {
        Ok(rtype) => match Kind::of(rtype) {
            Some(kind) => Listed::Read(kind),
            None if rtype == RecordType::SVCB => Listed::Skip,
            None => Listed::Opaque,
        },
        // `Listing::push` reports an unknown type name in `skipped`.
        Err(_) => Listed::Opaque,
    }
}

/// Whether `rr` is a record of `kind` at `name`, compared as names (`@` is the zone itself). The
/// TXT value operations (`txt.rs`) read through this function too, so both levels place a record
/// at the same name.
pub(super) fn is_at(rr: &Rr, zone: &DomainName, name: &DomainName, kind: Kind) -> bool {
    rr.rectype
        .as_deref()
        .is_some_and(|rtype| rtype.eq_ignore_ascii_case(kind.api_name()))
        && owner_is(rr, zone, name)
}

/// Whether `rr`, of any type, is at `name`, compared as [`is_at`] compares.
///
/// White space around `subname` is ignored. Neither the documentation nor an observation says
/// that the API pads a name; the trim only keeps a padded spelling from hiding a record at its
/// name. A removal never sends the listed spelling: it names the client's own relative name
/// (`txt::subdomain`), and the read after it reports a record the API kept as a removal that did
/// not happen.
fn owner_is(rr: &Rr, zone: &DomainName, name: &DomainName) -> bool {
    rr.subname
        .as_deref()
        .and_then(|sub| DomainName::from_relative(sub.trim(), zone).ok())
        .as_ref()
        == Some(name)
}

// ---- Writing -------------------------------------------------------------------------------------

/// A value in the fields of its add function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Encoded {
    /// `ipaddr` of `zone/add_alias` (A) or `zone/add_aaaa` (AAAA).
    Address(Kind, String),
    /// `text` of `zone/add_txt`.
    Txt(String),
    /// `canonical_name` of `zone/add_cname`.
    Cname(String),
    /// `mail_server` and `priority` of `zone/add_mx`.
    Mx { priority: u16, mail_server: String },
    /// `dns_server` of `zone/add_ns`; the record number is chosen when the record is created.
    Ns(String),
    /// `priority`, `weight`, `port` and `target` of `zone/add_srv`.
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    /// `flags`, `tag` and `value` of `zone/add_caa`.
    Caa {
        flags: u8,
        tag: String,
        value: String,
    },
}

/// The fields of a create of a canonical value of `rtype`, or `None` when the client cannot send
/// it.
pub(super) fn encode(rtype: RecordType, data: &RecordData) -> Option<Encoded> {
    if !data.is_canonical() {
        return None;
    }
    match Kind::of(rtype)? {
        // The canonical address (four decimal octets, or RFC 5952) as `ipaddr`.
        // Source: the documentation, 9.2 (`zone/add_alias`: `subdomain`, `ipaddr`; example
        // `111.111.111.111`) and 9.3 (`zone/add_aaaa`; example `aa11::a111:11aa:aaa1:aa1a`, a
        // compressed lowercase form).
        kind @ (Kind::A | Kind::Aaaa) => Some(Encoded::Address(kind, data.as_str().to_owned())),
        Kind::Txt => write_txt(data).map(Encoded::Txt),
        Kind::Cname => host(&TargetName::parse(data.as_str()).ok()?).map(Encoded::Cname),
        Kind::Ns => host(&TargetName::parse(data.as_str()).ok()?).map(Encoded::Ns),
        Kind::Mx => {
            let mx = Mx::from_data(data).ok()?;
            Some(Encoded::Mx {
                priority: mx.preference,
                mail_server: host(&mx.exchange)?,
            })
        }
        Kind::Srv => {
            let srv = Srv::from_data(data).ok()?;
            Some(Encoded::Srv {
                priority: srv.priority,
                weight: srv.weight,
                port: srv.port,
                target: host(&srv.target)?,
            })
        }
        // Read only: one form was observed, and what the name servers serve was not (module
        // documentation).
        Kind::Https => None,
        Kind::Caa => {
            let caa = Caa::from_data(data).ok()?;
            // Observed against the live API of reg.ru on 2026-12-07 (probe `caa`): the tags
            // `issuemail` and `contactemail` were refused (`TAG_INVALID`), the flags 1, 64 and 255
            // (`FLAGS_INVALID`); `issue`, `issuewild`, `iodef` with flags 0 and 128 were stored.
            if !matches!(caa.tag.as_str(), "issue" | "issuewild" | "iodef")
                || !matches!(caa.flags, 0 | 128)
            {
                return None;
            }
            // The listing puts the value between quotes; how it would spell a quote or a
            // backslash there was not observed, and neither was an empty value.
            let plain = !caa.value.is_empty()
                && caa
                    .value
                    .iter()
                    .all(|&b| (0x20..=0x7e).contains(&b) && !matches!(b, b'"' | b'\\'));
            if !plain {
                return None;
            }
            Some(Encoded::Caa {
                flags: caa.flags,
                tag: caa.tag,
                value: String::from_utf8(caa.value).ok()?,
            })
        }
    }
}

/// A host name as the add functions take it: absolute with its trailing dot (observed, module
/// documentation). `None` for the root, which the API refuses, and for a name whose canonical
/// text needs a backslash escape.
fn host(name: &TargetName) -> Option<String> {
    let text = name.as_str();
    (!name.is_root() && !text.contains('\\')).then(|| text.to_owned())
}

/// Whether the client sends `value` as the `text` of `zone/add_txt`: at least one octet, every
/// octet printable ASCII (0x20 to 0x7E) or one of [`STORED_CONTROLS`], no space and no control
/// character at either end, and not a `"` at both ends. A `"` inside the text or at one end is
/// sent. The rule of both levels; `txt.rs` records the observations it rests on.
pub(super) fn sendable_txt(value: &Txt) -> bool {
    let bytes = value.as_bytes();
    let at_an_end =
        |f: fn(&u8) -> bool| bytes.first().is_some_and(f) || bytes.last().is_some_and(f);
    let at_both_ends = |b: u8| bytes.first() == Some(&b) && bytes.last() == Some(&b);
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|&b| (0x20..=0x7e).contains(&b) || STORED_CONTROLS.contains(&b))
        && !at_an_end(|&b| b == b' ')
        && !at_an_end(u8::is_ascii_control)
        && !at_both_ends(b'"')
}

/// The control characters `zone/add_txt` was seen to store and the name servers to serve as
/// sent. Observed against the live API of reg.ru on 2026-12-07 (probes `txt` and `txt2`): 0x01,
/// 0x02, 0x0D (carriage return), 0x1F and 0x7F were listed and served as sent; a tab and a line
/// feed were dropped from the text, so they are not sent. The others were not tried. Each was
/// seen only inside a text (`ctrl<0x01>char` and the like, `txt.rs`), so none is sent at either
/// end: whether the API keeps one there was not observed (it drops a space there), and the
/// removal guard takes a content of nothing but white space, a carriage return included, as
/// blank and refuses to remove it (`check_removable`).
const STORED_CONTROLS: [u8; 5] = [0x01, 0x02, 0x0d, 0x1f, 0x7f];

/// TXT: a value the client sends, itself, as `text`.
// Source: the documentation, 9.9 (`zone/add_txt`: `subdomain`, `text`); lego regru.go lines 147
// and 170 (the value unquoted).
fn write_txt(data: &RecordData) -> Option<String> {
    let txt = Txt::from_data(data).ok()?;
    txt_text(&txt)
}

/// The `text` of `zone/add_txt` for `value`, or `None` when the client does not send it: the
/// value itself, each `\` doubled. The API stores the text as sent and its name servers read it
/// as a zone file does, a backslash escaping the character after it. Observed against the live
/// API of reg.ru on 2026-12-07 (probe `publish`): `two\\back` was stored and listed as sent and
/// served as `two\back`, and `back\qslash` was served as `backqslash`.
pub(super) fn txt_text(value: &Txt) -> Option<String> {
    if !sendable_txt(value) {
        return None;
    }
    TXT_WRITE
        .write(value)
        .map(|text| text.replace('\\', "\\\\"))
}

/// The text a listed TXT content stands for, read as the name servers serve it: `\\` is `\`
/// and `\` before an ASCII letter is the letter (observed, [`txt_text`]); `None` for content
/// with a backslash before anything else, which was not observed, and for content with a
/// backslash and a `"` at both ends. The result of such content would be read again as
/// presentation format ([`txt_read`]), which decodes its backslashes a second time: `"a\\b"`
/// would become `ab`, while a zone file reading of the content gives `a\b`. The API was not
/// seen to list content with a `"` at both ends (it strips such quotes), so what its name
/// servers serve for one with a backslash is not known.
pub(super) fn txt_unescape(content: &str) -> Option<String> {
    let quoted_at_both_ends =
        content.len() >= 2 && content.starts_with('"') && content.ends_with('"');
    if quoted_at_both_ends && content.contains('\\') {
        return None;
    }
    let mut out = String::with_capacity(content.len());
    let mut chars = content.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some(next) if next == '\\' || next.is_ascii_alphabetic() => out.push(next),
            _ => return None,
        }
    }
    Some(out)
}

/// Whether `held`, a TXT content the name holds, keeps the API from storing `text`: the two are
/// equal when the case of ASCII letters is ignored (observed, `txt.rs`).
pub(super) fn shadows(held: &str, text: &str) -> bool {
    held.eq_ignore_ascii_case(text)
}

/// The error of a TXT text the API does not store next to one that differs only in case.
pub(super) fn case_twin() -> Error {
    Error::Rejected {
        reason: None,
        status: None,
        detail: Detail::constant(
            "the provider does not store a TXT value that differs from a value of the same name \
             only in the case of letters; the other value has to be removed first",
        ),
        code: None,
        maybe_applied: false,
    }
}

/// The error of a removal after which a record that was listed before it, and was not the one
/// named, is no longer listed.
///
/// How `zone/remove_record` matches a content was observed for one case: a content that is the
/// beginning of another's does not match the other (`api::Api::remove_record`). Whether it
/// matches more loosely in a case nobody tried (letter case, white space) is not known, so after
/// every removal the records read before it are looked for again, and a missing one is not
/// passed over as success. The check reports a loss; it cannot prevent one and it cannot
/// attribute one: another writer that removes its own record at that moment causes the same
/// error. The repeat of the operation then starts from the zone as it is.
pub(super) fn removed_more() -> Error {
    Error::Protocol {
        detail: Detail::constant(
            "after the removal another record of the same name and type is gone as well: the \
             provider removed more than the record named, or another writer removed it at the \
             same moment",
        ),
        maybe_applied: true,
    }
}

/// The error of an add the API answered `success` that the listing does not show.
pub(super) fn not_stored() -> Error {
    Error::Protocol {
        detail: Detail::constant(
            "the provider reported the record as added, but it is not in the zone",
        ),
        maybe_applied: false,
    }
}

/// Refuses the removal of a record whose content, its handle, is blank (`api::blank_content`:
/// nothing but white space and double quotes, which the API might take as no content), before
/// any write.
///
/// `api::Api::remove_record` refuses such a content before its request, because without a content
/// `zone/remove_record` removes every record of the type at the name (documentation 9.18;
/// observed on 2026-12-06 for TXT, A, CNAME and CAA records). That refusal comes only when the
/// removal's turn arrives, after the creates of a replacement or the earlier removals of a delete
/// were applied. This guard runs on the whole plan first, so such a record ends the operation
/// with nothing written. Whether the API ever lists a record without a content is not known; the
/// guard is local and asks nothing of the API.
pub(super) fn check_removable(handle: &str) -> Result<(), Error> {
    if blank_content(handle) {
        return Err(Error::Rejected {
            reason: None,
            status: None,
            detail: Detail::constant(
                "the provider listed a record without a content, which its API cannot remove on \
                 its own; the record has to be removed at the provider",
            ),
            code: None,
            maybe_applied: false,
        });
    }
    Ok(())
}

/// Whether `name` can own an SRV record the API takes: its first two labels are a service and a
/// protocol label, each `_` and at least one more character.
// Observed against the live API of reg.ru on 2026-12-07 (`live_regru_assumptions`): `zone/add_srv`
// with the `service` `srv-plain.<label>` was answered `SERVICE_INVALID` ("Service not found or
// have incorrect data", in the domain's entry, status 200) and stored nothing, while
// `_svc._tcp.<label>` and `_apex._tcp.<label>` were stored, and `_sip._tcp.<label>` on
// 2026-12-06. On 2026-12-07 (probe `srv`): `_a._udp`, `_a._b`, `_x-y._tcp`, `_UP._TCP` (listed
// in lower case) and `_a._b._c` were stored, `_a.b` and `a._tcp` refused with `SERVICE_INVALID`:
// the first two labels must begin with `_`, which is this rule.
pub(super) fn srv_owner(name: &DomainName) -> bool {
    let mut labels = name.as_str().split('.');
    let mut underscored = || {
        labels
            .next()
            .is_some_and(|l| l.len() > 1 && l.starts_with('_'))
    };
    underscored() && underscored()
}

/// Refuses, before any write, the removal of an MX, NS or SRV record that was listed without a
/// readable `prio`: the removal has to name it (`api::Api::remove_record`).
fn check_priority(kind: Kind, handle: &Handle) -> Result<(), Error> {
    if kind.has_priority() && handle.prio.is_none() {
        return Err(Error::Rejected {
            reason: None,
            status: None,
            detail: Detail::constant(
                "the provider listed a record without its priority, which a removal has to name; \
                 the record has to be removed at the provider",
            ),
            code: None,
            maybe_applied: false,
        });
    }
    Ok(())
}

fn not_sendable() -> Error {
    Error::InvalidInput {
        detail: Detail::constant("the provider's encoding of this record data is not established"),
        code: None,
        maybe_applied: false,
    }
}

/// The kind of `rtype`; the layer has refused every other type already.
fn kind_of(rtype: RecordType) -> Result<Kind, Error> {
    Kind::of(rtype).ok_or_else(|| Error::unsupported_record_type(ProviderId::Regru, rtype))
}

// ---- The record layer ----------------------------------------------------------------------------

impl RrsetBase for Regru {
    fn provider(&self) -> ProviderId {
        ProviderId::Regru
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

impl PerRecord for Regru {
    /// The record's content exactly as the API returned it, and its `prio` where a removal names
    /// it.
    type Handle = Handle;
    /// The domain's name is the key of every call, so no identifier is carried; the read lists
    /// the whole zone and carries what else is at the name and what the creates need to know
    /// about the records of the type.
    type Context = AtName;

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<RecordsRead<Handle, AtName>, Error> {
        let kind = kind_of(rtype)?;
        let mut records: Vec<Stored<Handle>> = Vec::new();
        let mut contents = Vec::new();
        let mut ns_numbers = BTreeSet::new();
        // The listing holds every record of the zone, all published (`state` is obsolete): the
        // types of the other records at the name are all the data there besides this type.
        let mut others: Vec<Option<RecordType>> = Vec::new();
        for rr in self.api.records(zone).await? {
            if !is_at(&rr, zone, name, kind) {
                if owner_is(&rr, zone, name) {
                    others.push(rr.rectype.as_deref().and_then(|t| t.parse().ok()));
                }
                continue;
            }
            let content = rr.content.unwrap_or_default();
            contents.push(content.clone());
            if kind == Kind::Ns
                && let Some(number) = rr.prio
            {
                ns_numbers.insert(number);
            }
            let data = read_content(kind, &content, rr.prio);
            let handle = Handle::of(kind, content, rr.prio);
            // One removal by this handle removes every copy, so copies are one record.
            if records.iter().any(|r| r.handle == handle) {
                continue;
            }
            records.push(Stored {
                data,
                // `state` is obsolete (documentation 9.11): every record is published.
                enabled: true,
                // No TTL is stated or settable: the provider's (module documentation).
                ttl: Some(RrsetTtl::ProviderDefault),
                handle,
            });
        }
        Ok(RecordsRead {
            context: AtName {
                neighbors: Neighbors::of(rtype, others),
                contents,
                listed: Mutex::new(records.iter().map(|r| r.handle.clone()).collect()),
                ns_numbers: Mutex::new(ns_numbers),
            },
            records,
        })
    }

    async fn create(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        context: &AtName,
        data: &RecordData,
        // No add function takes a TTL (documentation 9.2, 9.3, 9.9; observed for the others); the
        // record layer refuses a requested one before any request, and the others leave the
        // zone's settings in charge.
        _ttl: SetTtl,
    ) -> Result<(), Error> {
        let encoded = encode(rtype, data).ok_or_else(not_sendable)?;
        let sub = subdomain(zone, name)?;
        let added = self.add(zone, sub, &encoded, context).await;
        // An add whose answer was lost (a timeout, a dropped connection) may have been applied:
        // the zone is read, and the record listed now with the value asked for is the add done
        // (observed: `txt.rs`, the create of the TXT value operations).
        if let Err(e) = added {
            if e.maybe_applied()
                && let Ok(now) = PerRecord::read(self, zone, name, rtype).await
                && now.records.iter().any(|r| r.data == *data)
            {
                return Ok(());
            }
            return Err(e);
        }
        // A `success` does not prove that the record is stored (module documentation): the zone
        // is read again, and the record has to be listed with the value asked for.
        let now = PerRecord::read(self, zone, name, rtype).await?;
        if now.records.iter().any(|r| r.data == *data) {
            return Ok(());
        }
        if let Encoded::Txt(text) = &encoded
            && now.context.contents.iter().any(|held| shadows(held, text))
        {
            return Err(case_twin());
        }
        Err(not_stored())
    }

    async fn update(
        &self,
        _zone: &DomainName,
        _name: &DomainName,
        _rtype: RecordType,
        _context: &AtName,
        _record: &Stored<Handle>,
        update: &RecordUpdate<'_>,
    ) -> Result<(), Error> {
        if update.enable || update.data.is_some() {
            // The API has no disabled records and `updates_in_place` is false: the layer never
            // asks for either.
            return Err(Error::Protocol {
                detail: Detail::constant(
                    "the client was asked for a record update the provider's API does not offer",
                ),
                maybe_applied: false,
            });
        }
        // A TTL change: the TTL cannot be set at all (the capabilities say so, and the layer
        // refuses a requested TTL before any request).
        Err(Error::InvalidInput {
            detail: Detail::constant("the provider's API cannot set the TTL of a record"),
            code: None,
            maybe_applied: false,
        })
    }

    async fn delete(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        context: &AtName,
        record: &Stored<Handle>,
    ) -> Result<(), Error> {
        let kind = kind_of(rtype)?;
        let sub = subdomain(zone, name)?;
        check_priority(kind, &record.handle)?;
        // Whatever the answer, `success` or "nothing found", the read below decides.
        self.api
            .remove_record(
                zone,
                sub,
                kind.api_name(),
                &record.handle.content,
                record.handle.prio,
            )
            .await?;
        let now = PerRecord::read(self, zone, name, rtype).await?;
        // The other records of the name and type that were listed before the removal have to be
        // listed after it ([`removed_more`]). The loss is looked for first, so that a removal
        // that took another record and left the named one is reported as the loss it is.
        let lost = {
            let mut listed = context
                .listed
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            listed.retain(|handle| *handle != record.handle);
            let lost = listed
                .iter()
                .any(|handle| !now.records.iter().any(|r| r.handle == *handle));
            listed.retain(|handle| now.records.iter().any(|r| r.handle == *handle));
            lost
        };
        if lost {
            return Err(removed_more());
        }
        // A record with the handle just named that is still listed was not removed, whether the
        // API said `success` or found nothing to remove; one that is gone is removed, by this
        // call or by another writer's. The comparison is by handle: a record with the same value
        // in another spelling is a record of its own, removed by its own call.
        if now.records.iter().any(|r| r.handle == record.handle) {
            return Err(Error::Protocol {
                detail: Detail::constant(
                    "the provider did not remove the record: it is still in the zone",
                ),
                maybe_applied: false,
            });
        }
        Ok(())
    }

    fn updates_in_place(&self) -> bool {
        false
    }

    /// Refused before any write: an SRV record created at a name without a service and a
    /// protocol label ([`srv_owner`]), a plan that would remove a record without a content
    /// ([`check_removable`]) or an MX, NS or SRV record without its priority, and a plan that
    /// would create a TXT text the API does not store, because it differs only in the case of
    /// letters from a text the name holds or from another text of the plan (module
    /// documentation, "TXT").
    fn check_plan(
        &self,
        _zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        context: &AtName,
        steps: &[Step<'_, Handle>],
    ) -> Result<(), Error> {
        let kind = kind_of(rtype)?;
        if kind == Kind::Srv
            && !srv_owner(name)
            && steps.iter().any(|step| matches!(step, Step::Create { .. }))
        {
            return Err(Error::InvalidInput {
                detail: Detail::constant(
                    "the provider takes an SRV record only at a name that begins with a service \
                     and a protocol label, such as _sip._tcp",
                ),
                code: None,
                maybe_applied: false,
            });
        }
        let mut texts: Vec<String> = Vec::new();
        for step in steps {
            match step {
                Step::Delete(record) => {
                    check_removable(&record.handle.content)?;
                    check_priority(kind, &record.handle)?;
                }
                Step::Create { data, .. } => {
                    if let Some(Encoded::Txt(text)) = encode(rtype, data) {
                        let held = context.contents.iter().chain(texts.iter());
                        if held.into_iter().any(|held| shadows(held, &text)) {
                            return Err(case_twin());
                        }
                        texts.push(text);
                    }
                }
                Step::Update { .. } => {}
            }
        }
        Ok(())
    }

    fn holds_cname(&self, _rtype: RecordType, context: &AtName) -> Option<bool> {
        context.neighbors.holds_cname()
    }

    fn holds_other_data(&self, _rtype: RecordType, context: &AtName) -> Option<bool> {
        context.neighbors.holds_other_data()
    }
}

impl Regru {
    /// The add function of `encoded`, sent once.
    async fn add(
        &self,
        zone: &DomainName,
        sub: &str,
        encoded: &Encoded,
        context: &AtName,
    ) -> Result<(), Error> {
        match encoded {
            Encoded::Address(kind, ipaddr) => {
                self.api
                    .add_address(zone, sub, kind.api_name(), ipaddr)
                    .await?;
            }
            Encoded::Txt(text) => self.api.add_txt(zone, sub, text).await?,
            Encoded::Cname(target) => self.api.add_cname(zone, sub, target).await?,
            Encoded::Mx {
                priority,
                mail_server,
            } => {
                self.api.add_mx(zone, sub, mail_server, *priority).await?;
            }
            Encoded::Ns(server) => {
                let number = context.next_ns_number();
                self.api.add_ns(zone, sub, server, number).await?;
            }
            Encoded::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                self.api
                    .add_srv(zone, sub, *priority, *weight, *port, target)
                    .await?;
            }
            Encoded::Caa { flags, tag, value } => {
                self.api.add_caa(zone, sub, *flags, tag, value).await?;
            }
        }
        Ok(())
    }
}

/// The records of one owner name and type, as the listing gathers them.
struct Group {
    name: Option<DomainName>,
    type_name: String,
    records: Vec<RecordData>,
}

impl Regru {
    /// `list_rrsets`: every record of the zone in one answer, grouped by owner name and type.
    pub(super) async fn list_zone(&self, zone: &DomainName) -> Result<ZoneListing, Error> {
        rrsets::check_list(self, zone)?;
        let rrs = self.api.records(zone).await?;
        // Spellings of one name that mean the same land in one group; the type name is compared
        // without regard to case.
        let mut groups: BTreeMap<(String, String), Group> = BTreeMap::new();
        for rr in &rrs {
            // `Api::records` has refused an answer with a record without a name or a type.
            let sub = rr.subname.as_deref().unwrap_or_default();
            let type_name = rr
                .rectype
                .as_deref()
                .unwrap_or_default()
                .to_ascii_uppercase();
            let name = DomainName::from_relative(sub.trim(), zone).ok();
            let key = name
                .as_ref()
                .map_or_else(|| format!("raw:{sub}"), |n| n.as_str().to_owned());
            let content = rr.content.as_deref().unwrap_or_default();
            let group = groups
                .entry((key, type_name.clone()))
                .or_insert_with(|| Group {
                    name,
                    type_name,
                    records: Vec::new(),
                });
            let data = match listed(&group.type_name) {
                Listed::Read(kind) => read_content(kind, content, rr.prio),
                Listed::Opaque | Listed::Skip => RecordData::non_canonical(content),
            };
            group.records.push(data);
        }
        let mut listing = Listing::new(zone);
        for group in groups.into_values() {
            match (listed(&group.type_name), group.name) {
                (Listed::Skip, Some(name)) if name.is_within(zone) => {
                    listing.skip(name, &group.type_name, SkipReason::NotPlainRecords);
                }
                (_, name) => listing.push(
                    name,
                    &group.type_name,
                    Some(RrsetTtl::ProviderDefault),
                    group.records,
                ),
            }
        }
        listing.finish(ProviderId::Regru)
    }
}

#[cfg(test)]
mod tests {
    use super::{Encoded, Kind, Listed, encode, listed, read_content, sendable_txt, shadows};
    use crate::record::{RecordData, RecordType, Txt};

    fn data(rtype: RecordType, text: &str) -> RecordData {
        RecordData::parse(rtype, text).unwrap()
    }

    /// The listing forms observed on 2026-12-06 read into the values the name servers served.
    #[test]
    fn each_type_reads_into_canonical_text() {
        for (kind, content, prio, canonical) in [
            (Kind::A, "192.0.2.1", Some(0), "192.0.2.1"),
            (Kind::A, " 192.0.2.1 ", None, "192.0.2.1"),
            (Kind::Aaaa, "2001:DB8:0::1", Some(0), "2001:db8::1"),
            (Kind::Txt, "abc", Some(0), "\"abc\""),
            (Kind::Txt, "\"abc\"", Some(0), "\"abc\""),
            (Kind::Txt, "two words", Some(0), "\"two words\""),
            // A backslash escapes the character after it, as the name servers serve it.
            (Kind::Txt, "back\\slash", Some(0), "\"backslash\""),
            (Kind::Txt, "two\\\\back", Some(0), "\"two\\\\back\""),
            (Kind::Txt, "quo\"te", Some(0), "\"quo\\\"te\""),
            // A quote at one end only is the text itself (observed 2026-12-07).
            (Kind::Txt, "\"open", Some(0), "\"\\\"open\""),
            (Kind::Txt, "close\"", Some(0), "\"close\\\"\""),
            (Kind::Https, ". \"alpn=h2\"", Some(1), "1 . alpn=\"h2\""),
            (
                Kind::Cname,
                "target.example.net.",
                Some(0),
                "target.example.net.",
            ),
            (Kind::Mx, "mx.example.net.", Some(10), "10 mx.example.net."),
            (Kind::Ns, "ns.example.net.", Some(1), "ns.example.net."),
            (
                Kind::Srv,
                "20 5060 sip.example.net.",
                Some(10),
                "10 20 5060 sip.example.net.",
            ),
            (
                Kind::Caa,
                "0 issue \"letsencrypt.org\"",
                Some(0),
                "0 issue \"letsencrypt.org\"",
            ),
        ] {
            let got = read_content(kind, content, prio);
            assert!(got.is_canonical(), "{kind:?} {content}");
            assert_eq!(got.as_str(), canonical, "{kind:?} {content}");
        }
        // A text of 300 characters reads as one value, which the canonical text splits as the
        // name servers did: 255 and 45.
        let long = "a".repeat(300);
        let got = read_content(Kind::Txt, &long, Some(0));
        assert_eq!(
            got.as_str(),
            format!("\"{}\" \"{}\"", "a".repeat(255), "a".repeat(45))
        );
    }

    #[test]
    fn unparseable_content_is_non_canonical() {
        for (kind, content, prio) in [
            (Kind::A, "not an address", Some(0)),
            (Kind::A, "192.0.2.01", Some(0)),
            (Kind::Aaaa, "192.0.2.1", Some(0)),
            // Without a readable `prio` the content of an MX or an SRV record is not the value.
            (Kind::Mx, "mx.example.net.", None),
            (Kind::Srv, "20 5060 sip.example.net.", None),
            (Kind::Mx, "mx.example.net.", Some(70_000)),
            (Kind::Srv, "sip.example.net.", Some(10)),
            (Kind::Caa, "issue letsencrypt.org", Some(0)),
            // A backslash before anything but a backslash or a letter: not observed.
            (Kind::Txt, "back\\1slash", Some(0)),
            // A backslash in content with a quote at both ends: not observed, and decoding it
            // and then reading the result as presentation format would decode it twice
            // (`"a\\b"` would read as `ab`, where a zone file reads `a\b`).
            (Kind::Txt, "\"a\\\\b\"", Some(0)),
            (Kind::Txt, "\"back\\slash\"", Some(0)),
            // HTTPS in any form but the observed `<target> "<value>"` with a `prio`.
            (Kind::Https, ". \"alpn=h2\"", None),
            (Kind::Https, ". alpn=h2", Some(1)),
            (Kind::Https, ".", Some(1)),
            (Kind::Https, ". \"\"", Some(1)),
            (Kind::Https, ". \"alpn=\\\"h2\\\"\"", Some(1)),
            (Kind::Https, "1 . \"alpn=h2\"", Some(1)),
        ] {
            let got = read_content(kind, content, prio);
            assert!(!got.is_canonical(), "{kind:?} {content}");
            assert_eq!(got.as_str(), content, "{kind:?}");
        }
    }

    #[test]
    fn each_type_writes_the_observed_fields() {
        let address = |kind, text: &str| Encoded::Address(kind, text.to_owned());
        for (rtype, text, expected, content, prio) in [
            (
                RecordType::A,
                "192.0.2.1",
                address(Kind::A, "192.0.2.1"),
                "192.0.2.1",
                0,
            ),
            (
                RecordType::AAAA,
                "2001:db8::1",
                address(Kind::Aaaa, "2001:db8::1"),
                "2001:db8::1",
                0,
            ),
            (
                RecordType::TXT,
                "\"abc-def_ghi\"",
                Encoded::Txt("abc-def_ghi".to_owned()),
                "abc-def_ghi",
                0,
            ),
            (
                RecordType::TXT,
                "\"v=spf1 include:_spf.example.net ~all\"",
                Encoded::Txt("v=spf1 include:_spf.example.net ~all".to_owned()),
                "v=spf1 include:_spf.example.net ~all",
                0,
            ),
            (
                RecordType::CNAME,
                "target.example.net.",
                Encoded::Cname("target.example.net.".to_owned()),
                "target.example.net.",
                0,
            ),
            (
                RecordType::MX,
                "10 mx.example.net.",
                Encoded::Mx {
                    priority: 10,
                    mail_server: "mx.example.net.".to_owned(),
                },
                "mx.example.net.",
                10,
            ),
            (
                RecordType::NS,
                "ns.example.net.",
                Encoded::Ns("ns.example.net.".to_owned()),
                "ns.example.net.",
                1,
            ),
            (
                RecordType::SRV,
                "10 20 5060 sip.example.net.",
                Encoded::Srv {
                    priority: 10,
                    weight: 20,
                    port: 5060,
                    target: "sip.example.net.".to_owned(),
                },
                "20 5060 sip.example.net.",
                10,
            ),
            (
                RecordType::CAA,
                "0 issue \"letsencrypt.org\"",
                Encoded::Caa {
                    flags: 0,
                    tag: "issue".to_owned(),
                    value: "letsencrypt.org".to_owned(),
                },
                "0 issue \"letsencrypt.org\"",
                0,
            ),
        ] {
            let value = data(rtype, text);
            assert_eq!(encode(rtype, &value), Some(expected), "{rtype}");
            // The listing form observed for what was sent reads back as the same value.
            let kind = Kind::of(rtype).unwrap();
            assert_eq!(read_content(kind, content, Some(prio)), value, "{rtype}");
        }
    }

    #[test]
    fn values_without_an_established_encoding_are_not_sent() {
        for (rtype, text) in [
            // The API strips quotes around a text and drops a tab.
            (RecordType::TXT, "\"\\\"quoted\\\"\""),
            (RecordType::TXT, "\"\""),
            (RecordType::TXT, "\" leading\""),
            (RecordType::TXT, "\"trailing \""),
            (RecordType::TXT, "\"tab\\009\""),
            (RecordType::TXT, "\"\\209\\142\""),
            // The root as a target, which the API refuses.
            (RecordType::MX, "0 ."),
            (RecordType::SRV, "0 0 0 ."),
            (RecordType::CAA, "0 issue \"\""),
            // Refused by the API (`TAG_INVALID`, `FLAGS_INVALID`; probe of 2026-12-07).
            (RecordType::CAA, "0 issuemail \"ca.example.net\""),
            (RecordType::CAA, "1 issue \"ca.example.net\""),
            (RecordType::CAA, "255 issue \"ca.example.net\""),
            (RecordType::CAA, "0 issue \"quo\\\"te\""),
            // Read only: one form observed.
            (RecordType::HTTPS, "1 . alpn=\"h2\""),
            (RecordType::TLSA, "3 1 1 00"),
        ] {
            assert!(
                encode(rtype, &data(rtype, text)).is_none(),
                "{rtype} {text}"
            );
        }
        assert!(encode(RecordType::A, &RecordData::non_canonical("x")).is_none());
    }

    /// The texts `zone/add_txt` was observed to accept are sent, each as it is; the refusals are
    /// the client's own.
    #[test]
    fn txt_alphabet() {
        let txt = |text: &str| Txt::new(text.as_bytes()).unwrap();
        for text in [
            "abc-def_ghi",
            "wJalrXUtnFEMI_K7MDENG-bPxRfiCYEXAMPLEKEYab01",
            "two words",
            "v=spf1 include:_spf.example.net ~all",
            "semi;colon",
            "quo\"te",
            "\"open",
            "close\"",
            "two  spaces",
            "back\\slash",
            "c\u{1}\u{2}\r\u{1f}\u{7f}d",
            &"a".repeat(300),
        ] {
            assert!(sendable_txt(&txt(text)), "{text}");
        }
        for text in [
            "\"quoted\"",
            "\"",
            "\"\"",
            " a",
            "a ",
            "a\tb",
            "a\nb",
            "a\u{3}b",
            "юникод",
            // A control character at either end: each was seen only inside a text.
            "\r",
            "\u{1}",
            "abc\r",
            "\u{7f}abc",
            "\u{1f}abc\u{2}",
        ] {
            assert!(!sendable_txt(&txt(text)), "{text}");
        }
        assert!(!sendable_txt(&Txt::new(b"").unwrap()));
    }

    /// A backslash goes out doubled, and the listed content reads back as the value.
    #[test]
    fn a_backslash_is_sent_doubled_and_read_back() {
        let value = Txt::new("two\\back".as_bytes()).unwrap();
        let text = super::txt_text(&value).unwrap();
        assert_eq!(text, "two\\\\back");
        let read = read_content(Kind::Txt, &text, Some(0));
        assert_eq!(read, value.to_data().unwrap());
        assert_eq!(
            super::txt_unescape("back\\qslash").as_deref(),
            Some("backqslash")
        );
        assert_eq!(super::txt_unescape("a\\1"), None);
        assert_eq!(super::txt_unescape("\"a\\\\b\""), None);
        assert_eq!(super::txt_unescape("\"ab\"").as_deref(), Some("\"ab\""));
        assert_eq!(super::txt_unescape("a\\"), None);
    }

    #[test]
    fn a_text_shadows_its_case_twins() {
        assert!(shadows("zwprobeab", "ZWPROBEAB"));
        assert!(shadows("zwprobeab", "zwprobeab"));
        assert!(!shadows("zwprobeab", "zwprobeabcd"));
        assert!(!shadows("zwprobeabcd", "zwprobeab"));
    }

    #[test]
    fn listing_treatment_per_type() {
        for (name, kind) in [
            ("A", Kind::A),
            ("AAAA", Kind::Aaaa),
            ("TXT", Kind::Txt),
            ("CNAME", Kind::Cname),
            ("MX", Kind::Mx),
            ("NS", Kind::Ns),
            ("SRV", Kind::Srv),
            ("CAA", Kind::Caa),
            ("HTTPS", Kind::Https),
        ] {
            assert_eq!(listed(name), Listed::Read(kind), "{name}");
        }
        assert_eq!(listed("SVCB"), Listed::Skip);
        for t in ["TLSA", "DS", "NOT A TYPE"] {
            assert_eq!(listed(t), Listed::Opaque, "{t}");
        }
    }
}
