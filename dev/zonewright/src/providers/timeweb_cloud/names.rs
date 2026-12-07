//! Where a listed record is: the owner name of each record of the listings a read or a zone
//! listing gathered (`api::Api::zone_listings`), decided the same way for both, so that what
//! `list_rrsets` shows at a name is exactly what `get_rrset` and the TXT value operations find
//! there.
//!
//! # The forms the live API was observed to state
//!
//! Observed against the live API of Timeweb Cloud on 2026-12-06 (plain `GET`s of the listings of
//! a zone and of names below it, `api.rs`): a TXT record in the zone's listing states
//! `data.subdomain` relative to the zone (`null` at the zone itself) and `fqdn`, the zone; a
//! record of another type in the listing of a name below the zone states no `data.subdomain`
//! and `fqdn`, the name that was asked. An SRV record is listed at the name its service belongs
//! to and, with the same identifier, at its owner name (see "SRV records" below). The rules of
//! this file place these forms without a guess; the rest of them is for the forms the
//! description allows and the live API was not seen to state, which are refused or reported
//! rather than read on trust.
//!
//! A record that states `data.subdomain` beside an `fqdn` that is the zone is at that name
//! relative to the zone, whatever the name looks like: this is the form of every TXT record the
//! zone's listing was observed to state, and the `v2` record schema of the description
//! (`dns-record-v2`, as read on 2026-12-06) describes `data.subdomain` as "the record's name
//! relative to `fqdn`, for example `sub` for `sub.example.com` or `mail._domainkey`; absent for
//! the records of `fqdn` itself". Such a record proves the relative form of its listing like a
//! name that reads one way only, so a listing that also proves the full form is still
//! `Error::Protocol`. The two-way reading described next is left for a record that states
//! `data.subdomain` without that `fqdn`.
//!
//! # The two forms of a stated name
//!
//! A record states its owner in `data.subdomain`, and the description gives that field two
//! forms: the listing's record schema (`dns-record`) describes it as the subdomain with the
//! example `sub.somedomain.ru`, a full name; the `v2` record schema (`dns-record-v2`) as a name
//! relative to the record's `fqdn` (see "Relative to what"). A name without a trailing dot that ends with the zone's name reads both ways:
//! `www.example.org` in `example.org` is `www.example.org.` as a full name and
//! `www.example.org.example.org.` relative to the zone; `example.org` is the zone itself or
//! `example.org.example.org.`. Taking either reading on trust would let a record of one name be
//! read, replaced or deleted as a record of the other.
//!
//! So each listing's form is decided from what it states, never guessed per record:
//!
//! - a stated name whose full reading is not a name within the zone (`www`,
//!   `_acme-challenge`) can only be relative: the listing states names relative to the zone;
//! - in the listing of a subdomain, a reading that is not at or below that subdomain is
//!   excluded, since the listing holds the records of that subdomain ("all user DNS records of a
//!   domain or subdomain", `getDomainDNSRecords`). When one reading is left, it proves its form
//!   (`www.example.org` in the listing of `www.example.org.` is the full name);
//! - a listing that proves both forms, or that holds a record with no reading at or below the
//!   subdomain it is the listing of, is `Error::Protocol`;
//! - a listing that proves neither form takes the form the other listings of the same operation
//!   prove (assumption, not documented: one endpoint states names in one form in every listing
//!   of one domain; listings that prove different forms are `Error::Protocol`). When no listing
//!   proves a form, every name that reads both ways stays ambiguous: a read of either of its
//!   names fails with `Error::Protocol` instead of guessing (when the record has the operation's
//!   type; a record of another type then counts as data of an unknown type), and a zone listing
//!   reports it, and every rrset it may belong to, in `skipped`.
//!
//! A record with an absent, empty or `@` name is at the full name the record states in its own
//! `fqdn` field, when it states one: observed against the live API of Timeweb Cloud on
//! 2026-12-06, the listing of a subdomain stated that subdomain's record with `fqdn`, the
//! subdomain's full name, and without `data.subdomain` (the description's listing schema has no
//! `fqdn`; its `v2` create answer has one, "the main domain", beside a relative
//! `data.subdomain`). That name must be within the zone and, in the listing of a subdomain, at
//! or below it; anything else is `Error::Protocol`, which also covers a record that would state
//! the main domain there. Without `fqdn` such a record is the zone itself in the zone's listing;
//! in the listing of a subdomain it could be that subdomain or the zone, so it is
//! `Error::Protocol`. A record that states `data.subdomain` is read from that field: the `fqdn`
//! observed beside it, in the zone's listing and in the answer to a create, is the zone and not
//! the record's name (it settles that the name is relative, see above). A name with a trailing
//! dot is a full name in either form.
//!
//! # SRV records
//!
//! Observed against the live API of Timeweb Cloud on 2026-12-06 (a plain `POST` of an SRV record
//! with the service `_sip` and the protocol `_tcp` through the path of `label.<zone>`, then
//! `GET`s of two listings and queries of the zone's name servers): the listing of
//! `label.<zone>` stated the record with `"fqdn": "label.<zone>"`, `data.service` `_sip` and
//! `data.protocol` `_TCP`; the listing of `_sip._tcp.label.<zone>` stated the same identifier
//! with `"fqdn": "_sip._tcp.label.<zone>"`; and the name servers served the record at
//! `_sip._tcp.label.<zone>`. So the name an SRV record is stated at is not always its owner:
//! the owner is `<service>.<protocol>.<stated name>`, unless the stated name already begins
//! with these two labels (compared without regard to case), in which case it is the owner. Both
//! listings therefore place the record at one name, and it is taken once. An SRV record that
//! states no service and protocol is placed like a record of any other type.
//!
//! # SRV records in the zone's listing
//!
//! Observed against the live API of Timeweb Cloud on 2026-12-06 (`live_timeweb_cloud_assumptions`
//! failed on it, and plain `GET`s of the listings afterwards, while an SRV record of the owner
//! `_sip._tcp.label.<zone>` existed): the zone's own listing also stated the record, as
//! `{"data": {"host": …, "port": 5060, "priority": 10, "protocol": "_TCP", "service": "_sip"},
//! "id": <the same identifier>, "ttl": 300, "type": "SRV", "fqdn": "<zone>"}`: no
//! `data.subdomain`, and the zone in `fqdn`. The same identifier was in the listing of
//! `label.<zone>` and in the listing of `_sip._tcp.label.<zone>`, each with its own name in
//! `fqdn`. So the zone's listing holds SRV records of names below the zone and does not say
//! which name: an SRV record of `_sip._tcp.label.<zone>` and one of `_sip._tcp.<zone>` look
//! the same there. (An earlier version of this file read such an entry by the rule above, as
//! `_sip._tcp.<zone>`, and then found one record at two names.)
//!
//! Such an entry therefore does not place the record. Within one read:
//!
//! - when another listing shows the same identifier (the listing of the name the service belongs
//!   to, or of the owner name), that listing places the record and the zone's entry is the same
//!   record once more, provided its contents agree (`Error::Protocol` otherwise);
//! - when no other listing shows it, or the entry has no identifier, the record is
//!   `Owner::Unplaced`: it is at no name of an operation, so it is never read, replaced or
//!   deleted as a record of some name, and a zone listing reports it in `skipped`.
//!
//! Two kinds of record are shown by the zone's listing alone: an SRV record at the zone itself
//! (`_sip._tcp.<zone>`, whose other listing is that of its owner name, which is no subdomain),
//! and one whose service belongs to a name that is no subdomain (`_xmpp._tcp._tls.<zone>`).
//! A read of one name finds either, because it asks the listing of that very name, which shows
//! the identifier. For the listing of a zone the client asks one listing more per distinct
//! service and protocol left over, that of `<service>.<protocol>.<zone>`
//! ([`srv_owners_to_ask`]): the one owner the zone's entry would be right about. This was
//! chosen over leaving all of them unplaced because an SRV record at the zone itself is the
//! ordinary case and `list_rrsets` would otherwise never show one. It is not a guess: the
//! record is placed only when that listing states its identifier. What is still unplaced after
//! it (a service of a name that is no subdomain) is reported in `skipped`
//! (`SkipReason::UnsupportedName`, under the zone's name), since nothing the API offers names
//! its owner; `get_rrset` of its name finds it.
//!
//! The rule cannot tell an SRV record of the owner `_sip._tcp.<name>` from one of the owner
//! `_sip._tcp._sip._tcp.<name>` in the listing of `_sip._tcp.<name>` (both would be stated
//! there with that `fqdn`, service and protocol): it reads the first. A service that repeats
//! itself this way is not something the client can write, and was not observed.
//!
//! A record shown by several listings (the zone's and a subdomain's, or the two listings that
//! show an SRV record) is one record, taken once by its identifier when every listing shows it
//! with the same type, value, priority, TTL and SRV fields at the same name. One identifier at two names, or with different contents, is `Error::Protocol`:
//! the description does not say whether identifiers are unique across types, and taking two
//! different records for one would hide one of them from every read.
//!
//! # Relative to what
//!
//! The description, as read on 2026-12-07 (<https://timeweb.cloud/api-docs-data/bundle.json>,
//! OpenAPI `1.0.0`; an earlier wording that this file quoted, "only the subdomain without the
//! main domain", is no longer there), makes a stated name relative to the record's own `fqdn`:
//! `dns-record-v2` `data.subdomain`, "Имя записи относительно `fqdn`, например `sub` для
//! `sub.example.com` или `mail._domainkey`. Для записей самого `fqdn` это поле отсутствует в
//! ответе" ("the record's name relative to `fqdn`, for example `sub` for `sub.example.com` or
//! `mail._domainkey`; for the records of `fqdn` itself the field is absent from the answer");
//! `fqdn`, "Домен, относительно которого указано `data.subdomain`" ("the domain relative to
//! which `data.subdomain` is stated"); and the operation `GET /api/v2/domains/{fqdn}/dns-records`
//! says that the main domain's listing holds the records of the whole zone with `fqdn` the main
//! domain and `data.subdomain` the subdomain's name, and a subdomain's listing only that
//! subdomain's records, without nested subdomains, with `fqdn` the subdomain and no
//! `data.subdomain`. (The client reads the `v1` listings, whose answers were observed in exactly
//! these two shapes.)
//!
//! Observed against the live API of Timeweb Cloud on 2026-12-06 (the probes' raw listings and the
//! live tests of that day), for names two and three labels below the zone: the zone's listing
//! stated the TXT records of `v6.label`, `a.label`, `c.label` and `*.w.label` with
//! `data.subdomain` that name relative to the zone and `fqdn` the zone, both where `label` was a
//! subdomain of its own (`a.label`, `c.label`, `*.w.label` beside `w.label`) and where it was not
//! (`v6.label`, `ttl-min.label` and `ttl-max.label` of `live_timeweb_cloud_probes`); the listing
//! of each such name stated its records without `data.subdomain` and with `fqdn` that name, and
//! not the records of the names below it. Both shapes give one owner whether a name is read
//! relative to the zone or relative to `fqdn`, since there `fqdn` is the zone, or the name is
//! taken from `fqdn` itself; the client places them so.
//!
//! The two readings differ only for a record that states `data.subdomain` beside an `fqdn` other
//! than the zone, a shape the live API was not seen to give: by the description `x.www` beside
//! `www.example.org` is `x.www.www.example.org`, relative to the zone it would be
//! `x.www.example.org`. Such a record is `Error::Protocol`, so neither reading places it. A
//! record that states a name without `fqdn` in the listing of a subdomain is read relative to the
//! zone, and every sign that the listing means its own subdomain instead is `Error::Protocol`
//! above: a record at the listed subdomain itself stated without a name, a record below it named
//! as something that is not at or below the subdomain in the zone's reading (`x` in the listing
//! of `www.example.org`), and a record that the zone's listing also shows placed at two names
//! (design section 13.4, item 28).

use std::collections::HashMap;

use crate::error::Error;
use crate::name::DomainName;
use crate::redact::Detail;

use super::api::{Listed, Record};

/// Where a listed record is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Owner {
    /// At this name.
    At(DomainName),
    /// At one of these two names (relative reading first); the listings do not say which.
    Ambiguous(DomainName, DomainName),
    /// At no name the client can hold: the stated name does not parse, or lies outside the
    /// zone. Never the name of an operation; a zone listing reports it in `skipped`.
    Unplaced,
}

impl Owner {
    /// Whether the record may be at `name` without the listings saying so.
    pub(super) fn may_be(&self, name: &DomainName) -> bool {
        matches!(self, Owner::Ambiguous(a, b) if a == name || b == name)
    }
}

/// A listed record and where it is.
#[derive(Debug)]
pub(super) struct Placed<'a> {
    /// The owner name.
    pub(super) owner: Owner,
    /// The record as listed.
    pub(super) record: &'a Record,
}

/// The form in which a listing states names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    Relative,
    Full,
}

/// What one stated name can mean in one listing.
#[derive(Debug)]
enum Reading {
    /// One name in either form: the zone itself, or a name with a trailing dot.
    Fixed(DomainName),
    /// Only the relative reading is left.
    Relative(DomainName),
    /// Only the full reading is left.
    Full(DomainName),
    /// Both readings are left.
    Both {
        relative: DomainName,
        full: DomainName,
    },
    /// No reading is a name the client can hold within the zone.
    None,
}

fn protocol(text: &'static str) -> Error {
    Error::Protocol {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

/// Whether `name` can be in the listing of `of`: anywhere in the zone's listing and in a listing
/// whose name the client cannot hold, at or below the subdomain otherwise.
fn fits(name: &DomainName, of: Option<&DomainName>, zone: &DomainName) -> bool {
    name.is_within(zone) && of.is_none_or(|of| of == zone || name.is_within(of))
}

/// The type name of an SRV record, as the API spells it.
const SRV: &str = "SRV";

/// The owner of `record` when the listing states it at `stated`: that name, or for an SRV record
/// the name of its service and protocol below it (module documentation, "SRV records"). `None`
/// when that longer name is not one the client can hold.
fn owner_of(record: &Record, stated: DomainName) -> Option<DomainName> {
    if !record.rtype.eq_ignore_ascii_case(SRV) {
        return Some(stated);
    }
    let Some((service, protocol)) = record.service() else {
        return Some(stated);
    };
    let begins = {
        let mut labels = stated.labels();
        labels
            .next()
            .is_some_and(|label| label.eq_ignore_ascii_case(service))
            && labels
                .next()
                .is_some_and(|label| label.eq_ignore_ascii_case(protocol))
    };
    if begins {
        return Some(stated);
    }
    DomainName::from_relative(&format!("{service}.{protocol}"), &stated).ok()
}

/// The readings of one record's owner name in the listing of `of` (`None`: a stated subdomain
/// whose name the client cannot hold): the readings of the name it states, each taken to the
/// record's owner.
fn reading(record: &Record, of: Option<&DomainName>, zone: &DomainName) -> Result<Reading, Error> {
    let owner = |name: DomainName| owner_of(record, name);
    Ok(match stated(record, of, zone)? {
        Reading::Fixed(name) => owner(name).map_or(Reading::None, Reading::Fixed),
        Reading::Relative(name) => owner(name).map_or(Reading::None, Reading::Relative),
        Reading::Full(name) => owner(name).map_or(Reading::None, Reading::Full),
        Reading::Both { relative, full } => match (owner(relative), owner(full)) {
            (Some(relative), Some(full)) => Reading::Both { relative, full },
            (Some(relative), None) => Reading::Relative(relative),
            (None, Some(full)) => Reading::Full(full),
            (None, None) => Reading::None,
        },
        Reading::None => Reading::None,
    })
}

/// The readings of the name one record states in the listing of `of`.
fn stated(record: &Record, of: Option<&DomainName>, zone: &DomainName) -> Result<Reading, Error> {
    let of_zone = of == Some(zone);
    let text = record.subdomain().map_or("", str::trim);
    if text.is_empty() || text == "@" {
        if let Some(stated) = record.fqdn().map(str::trim).filter(|s| !s.is_empty()) {
            return DomainName::parse(stated)
                .ok()
                .filter(|name| fits(name, of, zone))
                .map(Reading::Fixed)
                .ok_or_else(|| {
                    protocol(
                        "the provider's listing states a record without a name whose own full \
                         name is not a name of that listing",
                    )
                });
        }
        return if of_zone {
            Ok(Reading::Fixed(zone.clone()))
        } else {
            Err(protocol(
                "the provider's listing of a subdomain states a record without its name",
            ))
        };
    }
    let fixed = text.ends_with('.');
    let own = record
        .fqdn()
        .map(str::trim)
        .filter(|stated| !stated.is_empty())
        .map(DomainName::parse);
    // A name beside an `fqdn` other than the zone's: the description reads it relative to that
    // `fqdn`, the client's reading relative to the zone, and the live API was not seen to state
    // it (module documentation, "Relative to what"). Neither is taken.
    if !fixed && own.as_ref().is_some_and(|own| own.as_ref() != Ok(zone)) {
        return Err(protocol(
            "the provider's listing states a record's name beside a domain other than the zone, \
             a form the client does not read",
        ));
    }
    // A record that states the zone in its own `fqdn` states its name relative to it (module
    // documentation, "The forms the live API was observed to state"): the full reading is not a
    // reading of such a name.
    let beside_zone = !fixed && own.is_some();
    let full = DomainName::parse(text)
        .ok()
        .filter(|name| !beside_zone && fits(name, of, zone));
    let relative = if fixed {
        None
    } else {
        DomainName::from_relative(text, zone)
            .ok()
            .filter(|name| fits(name, of, zone))
    };
    let found = match (full, relative) {
        (Some(full), _) if fixed => Reading::Fixed(full),
        (Some(full), Some(relative)) => Reading::Both { relative, full },
        (Some(full), None) => Reading::Full(full),
        (None, Some(relative)) => Reading::Relative(relative),
        (None, None) => Reading::None,
    };
    if matches!(found, Reading::None) && !of_zone && of.is_some() {
        return Err(protocol(
            "the provider's listing of a subdomain holds a record that is not at or below it",
        ));
    }
    Ok(found)
}

/// The form `readings` prove, `None` when they prove none.
fn proven(readings: &[Reading]) -> Result<Option<Form>, Error> {
    let relative = readings.iter().any(|r| matches!(r, Reading::Relative(_)));
    let full = readings.iter().any(|r| matches!(r, Reading::Full(_)));
    match (relative, full) {
        (true, true) => Err(two_forms()),
        (true, false) => Ok(Some(Form::Relative)),
        (false, true) => Ok(Some(Form::Full)),
        (false, false) => Ok(None),
    }
}

fn two_forms() -> Error {
    protocol("the provider states record names both relative to the zone and as full names")
}

/// Whether two listed records with one identifier state the same record: the same type, value,
/// priority, TTL and SRV fields (the owner names are compared as placed).
fn same_contents(a: &Record, b: &Record) -> bool {
    let service = |record: &Record| {
        record.service().map(|(service, protocol)| {
            (service.to_ascii_lowercase(), protocol.to_ascii_lowercase())
        })
    };
    a.rtype == b.rtype
        && a.value() == b.value()
        && a.priority_text() == b.priority_text()
        && a.ttl() == b.ttl()
        && a.host() == b.host()
        && a.port_text() == b.port_text()
        && service(a) == service(b)
}

/// Whether `record`, in the listing of `of`, is an SRV record the zone's own listing states
/// without a name: the zone in `fqdn` (or no `fqdn`), no `data.subdomain`, and a service and a
/// protocol. Such an entry does not say where the record is (module documentation, "SRV
/// records in the zone's listing").
fn nameless_srv(record: &Record, of: Option<&DomainName>, zone: &DomainName) -> bool {
    let unnamed = matches!(record.subdomain().map(str::trim), None | Some("" | "@"));
    let at_zone = record.fqdn().map(str::trim).is_none_or(|stated| {
        stated.is_empty() || DomainName::parse(stated).is_ok_and(|name| name == *zone)
    });
    of == Some(zone)
        && record.rtype.eq_ignore_ascii_case(SRV)
        && record.service().is_some()
        && unnamed
        && at_zone
}

/// Every record of `listings` once, with its owner (see the module documentation). An SRV
/// record that only the zone's listing shows, without a name, is `Owner::Unplaced`.
pub(super) fn place<'a>(
    zone: &DomainName,
    listings: &'a [Listed],
) -> Result<Vec<Placed<'a>>, Error> {
    let (mut placed, nameless) = sort(zone, listings)?;
    placed.extend(nameless.into_iter().map(|record| Placed {
        owner: Owner::Unplaced,
        record,
    }));
    Ok(placed)
}

/// The names whose listings would settle the SRV records that `listings` leave without an
/// owner: for each such record `<service>.<protocol>.<zone>`, the one owner name for which
/// the zone's listing would be the listing of the name the service belongs to. Names that
/// `listings` already hold are left out. The caller lists them and places again: a listing
/// that shows the record's identifier places it; without one the record stays unplaced.
pub(super) fn srv_owners_to_ask(
    zone: &DomainName,
    listings: &[Listed],
) -> Result<Vec<DomainName>, Error> {
    let (_, nameless) = sort(zone, listings)?;
    let mut names: Vec<DomainName> = Vec::new();
    for record in nameless {
        let Some((service, protocol)) = record.service() else {
            continue;
        };
        let Ok(name) = DomainName::from_relative(&format!("{service}.{protocol}"), zone) else {
            continue;
        };
        let listed = listings.iter().any(|l| l.of.as_ref() == Some(&name));
        if !listed && !names.contains(&name) {
            names.push(name);
        }
    }
    Ok(names)
}

/// The records of `listings` that have an owner, each once, and the SRV records that only the
/// zone's listing shows, without a name.
fn sort<'a>(
    zone: &DomainName,
    listings: &'a [Listed],
) -> Result<(Vec<Placed<'a>>, Vec<&'a Record>), Error> {
    let mut read = Vec::with_capacity(listings.len());
    let mut proven_forms = Vec::new();
    for listed in listings {
        let readings = listed
            .records
            .iter()
            .map(|record| {
                if nameless_srv(record, listed.of.as_ref(), zone) {
                    // Decided below, by the other listings.
                    return Ok(Reading::None);
                }
                reading(record, listed.of.as_ref(), zone)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let form = proven(&readings)?;
        proven_forms.extend(form);
        read.push((listed, readings, form));
    }
    let common = match (
        proven_forms.contains(&Form::Relative),
        proven_forms.contains(&Form::Full),
    ) {
        (true, true) => return Err(two_forms()),
        (true, false) => Some(Form::Relative),
        (false, true) => Some(Form::Full),
        (false, false) => None,
    };

    let mut placed = Vec::new();
    let mut nameless = Vec::new();
    let mut seen: HashMap<u64, (Owner, &Record)> = HashMap::new();
    for (listed, readings, form) in read {
        for (record, reading) in listed.records.iter().zip(readings) {
            if nameless_srv(record, listed.of.as_ref(), zone) {
                nameless.push(record);
                continue;
            }
            let owner = match (reading, form.or(common)) {
                (Reading::Fixed(name), _) => Owner::At(name),
                (Reading::Both { relative, .. }, Some(Form::Relative))
                | (Reading::Relative(relative), Some(Form::Relative)) => Owner::At(relative),
                (Reading::Both { full, .. }, Some(Form::Full))
                | (Reading::Full(full), Some(Form::Full)) => Owner::At(full),
                (Reading::Both { relative, full }, None) => Owner::Ambiguous(relative, full),
                // A single reading decides its listing's form, so it never meets the other one.
                (Reading::Relative(_) | Reading::Full(_), _) => return Err(two_forms()),
                (Reading::None, _) => Owner::Unplaced,
            };
            if let Some(id) = record.id() {
                match seen.get(&id) {
                    Some((earlier, _)) if *earlier != owner => {
                        return Err(protocol(
                            "the provider's listings show one record at two different names",
                        ));
                    }
                    Some((_, first)) if same_contents(first, record) => continue,
                    Some(_) => {
                        return Err(protocol(
                            "the provider's listings show one record identifier for two \
                             different records",
                        ));
                    }
                    None => {
                        seen.insert(id, (owner.clone(), record));
                    }
                }
            }
            placed.push(Placed { owner, record });
        }
    }
    // The zone's entry of an SRV record another listing places is that record once more; one
    // no other listing shows (or that has no identifier to know it by) has no owner.
    let mut unplaced = Vec::new();
    for record in nameless {
        match record.id().and_then(|id| seen.get(&id)) {
            Some((_, first)) if same_contents(first, record) => {}
            Some(_) => {
                return Err(protocol(
                    "the provider's listings show one record identifier for two different \
                     records",
                ));
            }
            None => unplaced.push(record),
        }
    }
    Ok((placed, unplaced))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Owner, place};
    use crate::error::ErrorKind;
    use crate::name::DomainName;
    use crate::providers::timeweb_cloud::api::{Listed, Record};

    fn dn(s: &str) -> DomainName {
        DomainName::parse(s).unwrap()
    }

    fn record(id: u64, subdomain: serde_json::Value) -> Record {
        serde_json::from_value(json!({
            "id": id, "type": "A", "ttl": 60,
            "data": {"subdomain": subdomain, "value": "192.0.2.1"}
        }))
        .unwrap()
    }

    fn listed(of: Option<&str>, records: &[(u64, serde_json::Value)]) -> Listed {
        Listed {
            of: of.map(dn),
            records: records
                .iter()
                .map(|(id, s)| record(*id, s.clone()))
                .collect(),
        }
    }

    fn owners(listings: &[Listed]) -> Result<Vec<Owner>, ErrorKind> {
        place(&dn("example.org"), listings)
            .map(|placed| placed.into_iter().map(|p| p.owner).collect())
            .map_err(|e| e.kind())
    }

    fn at(name: &str) -> Owner {
        Owner::At(dn(name))
    }

    fn stated(id: u64, fqdn: &str) -> Record {
        serde_json::from_value(json!({
            "id": id, "type": "A", "ttl": 600, "fqdn": fqdn,
            "data": {"value": "192.0.2.1"}
        }))
        .unwrap()
    }

    fn listing(of: &str, records: Vec<Record>) -> Listed {
        Listed {
            of: Some(dn(of)),
            records,
        }
    }

    // The shape observed against the live API on 2026-12-06.
    #[test]
    fn a_record_without_a_name_is_at_the_full_name_it_states() {
        let zone = listing("example.org", vec![]);
        let sub = listing("ver.example.org", vec![stated(1, "ver.example.org")]);
        assert_eq!(owners(&[zone, sub]), Ok(vec![at("ver.example.org")]));
        // Also below the subdomain, and anywhere in the zone's own listing.
        let sub = listing("ver.example.org", vec![stated(1, "a.ver.example.org")]);
        assert_eq!(owners(&[sub]), Ok(vec![at("a.ver.example.org")]));
        let zone = listing(
            "example.org",
            vec![stated(1, "example.org"), stated(2, "www.example.org")],
        );
        assert_eq!(
            owners(&[zone]),
            Ok(vec![at("example.org"), at("www.example.org")])
        );
    }

    #[test]
    fn a_stated_full_name_outside_its_listing_is_refused() {
        // The main domain, as the description's create answer states `fqdn`.
        let sub = listing("ver.example.org", vec![stated(1, "example.org")]);
        assert_eq!(owners(&[sub]), Err(ErrorKind::Protocol));
        let sub = listing("ver.example.org", vec![stated(1, "www.example.org")]);
        assert_eq!(owners(&[sub]), Err(ErrorKind::Protocol));
        let zone = listing("example.org", vec![stated(1, "example.net")]);
        assert_eq!(owners(&[zone]), Err(ErrorKind::Protocol));
        let zone = listing("example.org", vec![stated(1, "not a name")]);
        assert_eq!(owners(&[zone]), Err(ErrorKind::Protocol));
    }

    #[test]
    fn a_relative_name_proves_the_relative_form() {
        let zone = listed(
            Some("example.org"),
            &[
                (1, json!(null)),
                (2, json!("www")),
                (3, json!("example.org")),
            ],
        );
        assert_eq!(
            owners(&[zone]),
            Ok(vec![
                at("example.org"),
                at("www.example.org"),
                at("example.org.example.org")
            ])
        );
    }

    #[test]
    fn a_subdomain_listing_proves_its_form() {
        // Full: the relative reading of the stated name is not below the listed name.
        let zone = listed(
            Some("example.org"),
            &[(1, json!("example.org")), (2, json!("www.example.org"))],
        );
        let www = listed(Some("www.example.org"), &[(2, json!("www.example.org"))]);
        assert_eq!(
            owners(&[zone, www]),
            Ok(vec![at("example.org"), at("www.example.org")])
        );
        // Relative: the lookalike's own listing states it relative to the zone.
        let zone = listed(
            Some("example.org"),
            &[(1, json!(null)), (2, json!("example.org"))],
        );
        let odd = listed(
            Some("example.org.example.org"),
            &[(2, json!("example.org"))],
        );
        assert_eq!(
            owners(&[zone, odd]),
            Ok(vec![at("example.org"), at("example.org.example.org")])
        );
    }

    #[test]
    fn names_stay_ambiguous_when_nothing_decides() {
        let zone = listed(
            Some("example.org"),
            &[(1, json!(null)), (2, json!("example.org"))],
        );
        assert_eq!(
            owners(&[zone]),
            Ok(vec![
                at("example.org"),
                Owner::Ambiguous(dn("example.org.example.org"), dn("example.org"))
            ])
        );
        let owner = Owner::Ambiguous(dn("example.org.example.org"), dn("example.org"));
        assert!(owner.may_be(&dn("example.org")));
        assert!(owner.may_be(&dn("example.org.example.org")));
        assert!(!owner.may_be(&dn("www.example.org")));
        assert!(!at("example.org").may_be(&dn("example.org")));
    }

    #[test]
    fn inconsistent_listings_are_protocol() {
        // Both forms in one listing.
        let www = listed(
            Some("www.example.org"),
            &[(1, json!("www")), (2, json!("x.www.example.org"))],
        );
        assert_eq!(owners(&[www]), Err(ErrorKind::Protocol));
        // Each form in a listing of its own.
        let zone = listed(Some("example.org"), &[(1, json!("www"))]);
        let www = listed(Some("www.example.org"), &[(1, json!("www.example.org"))]);
        assert_eq!(owners(&[zone, www]), Err(ErrorKind::Protocol));
        // A record without a name in the listing of a subdomain.
        let sub = listed(Some("www.example.org"), &[(1, json!("@"))]);
        assert_eq!(owners(&[sub]), Err(ErrorKind::Protocol));
        // A record that is not below the listed subdomain in any reading.
        let sub = listed(Some("www.example.org"), &[(1, json!("mail"))]);
        assert_eq!(owners(&[sub]), Err(ErrorKind::Protocol));
        // One record at two names.
        let a = listed(Some("example.org"), &[(1, json!("a")), (1, json!("b"))]);
        assert_eq!(owners(&[a]), Err(ErrorKind::Protocol));
    }

    fn full_record(
        id: u64,
        rtype: &str,
        subdomain: &str,
        value: &str,
        priority: Option<u64>,
        ttl: u64,
    ) -> Record {
        serde_json::from_value(json!({
            "id": id, "type": rtype, "ttl": ttl,
            "data": {"subdomain": subdomain, "value": value, "priority": priority}
        }))
        .unwrap()
    }

    #[test]
    fn a_repeated_identifier_is_one_record_only_when_everything_matches() {
        let zone = dn("example.org");
        let kinds = |records: Vec<Record>| {
            let listings = [Listed {
                of: Some(zone.clone()),
                records,
            }];
            place(&zone, &listings)
                .map(|placed| placed.len())
                .map_err(|e| e.kind())
        };
        let mx = |id, value, priority, ttl| full_record(id, "MX", "www", value, priority, ttl);
        // The same record twice is taken once.
        assert_eq!(
            kinds(vec![
                mx(7, "mx.example.net", Some(10), 60),
                mx(7, "mx.example.net", Some(10), 60),
            ]),
            Ok(1)
        );
        // One identifier, two records: another type, value, priority or TTL.
        for second in [
            full_record(7, "TXT", "www", "mx.example.net", Some(10), 60),
            mx(7, "other.example.net", Some(10), 60),
            mx(7, "mx.example.net", Some(20), 60),
            mx(7, "mx.example.net", None, 60),
            mx(7, "mx.example.net", Some(10), 300),
        ] {
            let first = mx(7, "mx.example.net", Some(10), 60);
            assert_eq!(
                kinds(vec![first, second]),
                Err(ErrorKind::Protocol),
                "one identifier for two records"
            );
        }
        // An A and a TXT record at `www`, both with the identifier 7.
        assert_eq!(
            kinds(vec![
                full_record(7, "A", "www", "192.0.2.1", None, 60),
                full_record(7, "TXT", "www", "v1", None, 60),
            ]),
            Err(ErrorKind::Protocol)
        );
        // Records without an identifier are never compared.
        let a: Record = serde_json::from_value(json!({
            "type": "A", "data": {"subdomain": "www", "value": "192.0.2.1"}
        }))
        .unwrap();
        let b: Record = serde_json::from_value(json!({
            "type": "TXT", "data": {"subdomain": "www", "value": "v1"}
        }))
        .unwrap();
        assert_eq!(kinds(vec![a, b]), Ok(2));
    }

    /// Names in a subdomain's listing are relative to the zone (module documentation, "Relative
    /// to what"); every listing that shows evidence of names relative to the listed subdomain
    /// instead is refused.
    #[test]
    fn names_relative_to_the_listed_subdomain_are_never_placed() {
        // The client's reading: `www` in the listing of `www.example.org` is that name.
        let www = listed(Some("www.example.org"), &[(1, json!("www"))]);
        assert_eq!(owners(&[www]), Ok(vec![at("www.example.org")]));
        // Evidence of the other reading: the record at the subdomain itself without a name, a
        // record below it named relative to it, and a record the zone's listing places at the
        // name that the other reading gives.
        let nameless = listed(Some("www.example.org"), &[(1, json!(null))]);
        assert_eq!(owners(&[nameless]), Err(ErrorKind::Protocol));
        let below = listed(Some("www.example.org"), &[(1, json!("x"))]);
        assert_eq!(owners(&[below]), Err(ErrorKind::Protocol));
        let zone = listed(Some("example.org"), &[(1, json!("www.www"))]);
        let www = listed(Some("www.example.org"), &[(1, json!("www"))]);
        assert_eq!(owners(&[zone, www]), Err(ErrorKind::Protocol));
    }

    #[test]
    fn names_outside_the_zone_or_unparsable_are_unplaced() {
        let zone = listed(
            Some("example.org"),
            &[
                (1, json!("bad name")),
                (2, json!("other.net.")),
                (3, json!("www")),
                (3, json!("www")),
            ],
        );
        assert_eq!(
            owners(&[zone]),
            Ok(vec![
                Owner::Unplaced,
                Owner::Unplaced,
                at("www.example.org")
            ])
        );
        // A listing of a subdomain the client cannot name excludes nothing.
        let raw = listed(None, &[(4, json!("x"))]);
        assert_eq!(owners(&[raw]), Ok(vec![at("x.example.org")]));
    }

    /// The two listings of the live API as observed on 2026-12-06 (invented names and
    /// identifiers): the zone's listing with the TXT records of every name, `data.subdomain`
    /// relative and `fqdn` the zone; the listing of a name with its other records, without
    /// `data.subdomain` and with `fqdn` the name.
    #[test]
    fn the_observed_listings_place_txt_and_other_records_at_one_name() {
        let txt = |id: u64, subdomain: serde_json::Value, value: &str| -> Record {
            serde_json::from_value(json!({
                "data": {"subdomain": subdomain, "value": value},
                "id": id, "ttl": 600, "type": "TXT", "fqdn": "example.org"
            }))
            .unwrap()
        };
        let zone = listing(
            "example.org",
            vec![
                txt(1, json!(null), "apex"),
                txt(2, json!("www"), "at-www"),
                txt(3, json!("_acme-challenge.www"), "token"),
                txt(4, json!("a.www"), "deep"),
            ],
        );
        let www = listing("www.example.org", vec![stated(5, "www.example.org")]);
        let deep = listing("a.www.example.org", vec![stated(6, "a.www.example.org")]);
        assert_eq!(
            owners(&[zone, www, deep]),
            Ok(vec![
                at("example.org"),
                at("www.example.org"),
                at("_acme-challenge.www.example.org"),
                at("a.www.example.org"),
                at("www.example.org"),
                at("a.www.example.org"),
            ])
        );
    }

    fn srv(id: u64, fqdn: &str, protocol: &str) -> Record {
        serde_json::from_value(json!({
            "data": {"host": "sip.example.net", "port": 5060, "priority": 10,
                     "protocol": protocol, "service": "_sip"},
            "id": id, "ttl": 600, "type": "SRV", "fqdn": fqdn
        }))
        .unwrap()
    }

    /// The shape observed against the live API on 2026-12-06: the listing of the name the
    /// service belongs to and the listing of the owner name show one identifier.
    #[test]
    fn an_srv_record_is_at_its_service_and_protocol_below_the_stated_name() {
        let owner = "_sip._tcp.voice.example.org";
        let voice = listing(
            "voice.example.org",
            vec![srv(9, "voice.example.org", "_TCP")],
        );
        assert_eq!(owners(&[voice]), Ok(vec![at(owner)]));
        let own = listing(owner, vec![srv(9, owner, "_TCP")]);
        assert_eq!(owners(&[own]), Ok(vec![at(owner)]));
        // Both listings in one read: one record, taken once.
        let voice = listing(
            "voice.example.org",
            vec![
                srv(9, "voice.example.org", "_TCP"),
                stated(8, "voice.example.org"),
            ],
        );
        let own = listing(owner, vec![srv(9, owner, "_TCP")]);
        assert_eq!(
            owners(&[voice, own]),
            Ok(vec![at(owner), at("voice.example.org")])
        );
        // The zone's own listing states the record too, without a name (observed against the
        // live API on 2026-12-06): with either of the other listings it is the same record.
        for other in ["voice.example.org", owner] {
            let zone = listing("example.org", vec![srv(9, "example.org", "_TCP")]);
            let named = listing(other, vec![srv(9, other, "_TCP")]);
            assert_eq!(owners(&[zone, named]), Ok(vec![at(owner)]), "{other}");
        }
        // Alone, it has no owner; the listing to ask is that of the service at the zone.
        let alone = [listing(
            "example.org",
            vec![
                srv(9, "example.org", "_TCP"),
                srv(10, "example.org", "_TCP"),
            ],
        )];
        assert_eq!(owners(&alone), Ok(vec![Owner::Unplaced, Owner::Unplaced]));
        assert_eq!(
            super::srv_owners_to_ask(&dn("example.org"), &alone).map_err(|e| e.kind()),
            Ok(vec![dn("_sip._tcp.example.org")])
        );
        // That listing places the one that is at the zone; the other stays unplaced.
        let both = [
            listing(
                "example.org",
                vec![
                    srv(9, "example.org", "_TCP"),
                    srv(10, "example.org", "_TCP"),
                ],
            ),
            listing(
                "_sip._tcp.example.org",
                vec![srv(9, "_sip._tcp.example.org", "_TCP")],
            ),
        ];
        assert_eq!(
            owners(&both),
            Ok(vec![at("_sip._tcp.example.org"), Owner::Unplaced])
        );
        assert_eq!(
            super::srv_owners_to_ask(&dn("example.org"), &both).map_err(|e| e.kind()),
            Ok(vec![])
        );
        // The zone's entry with other contents than the placed record is two records.
        let zone = listing("example.org", vec![srv(9, "example.org", "_UDP")]);
        let named = listing(owner, vec![srv(9, owner, "_TCP")]);
        assert_eq!(owners(&[zone, named]), Err(ErrorKind::Protocol));
        // The same identifier with other SRV fields is two records.
        let voice = listing(
            "voice.example.org",
            vec![srv(9, "voice.example.org", "_TCP")],
        );
        let other = listing(owner, vec![srv(9, owner, "_UDP")]);
        assert_eq!(owners(&[voice, other]), Err(ErrorKind::Protocol));
        // An SRV record without service and protocol stays where it is stated.
        let bare: Record = serde_json::from_value(json!({
            "data": {"value": "sip.example.net", "priority": 10},
            "id": 9, "ttl": 600, "type": "SRV", "fqdn": "voice.example.org"
        }))
        .unwrap();
        let voice = listing("voice.example.org", vec![bare]);
        assert_eq!(owners(&[voice]), Ok(vec![at("voice.example.org")]));
        // With a relative `data.subdomain`, as the answer to a create states it.
        let relative: Record = serde_json::from_value(json!({
            "data": {"subdomain": "voice", "host": "sip.example.net", "port": 5060,
                     "priority": 10, "protocol": "_TCP", "service": "_sip"},
            "id": 9, "ttl": 600, "type": "SRV", "fqdn": "example.org"
        }))
        .unwrap();
        let zone = listing("example.org", vec![relative]);
        assert_eq!(owners(&[zone]), Ok(vec![at(owner)]));
    }

    /// A name that ends with the zone's name reads two ways on its own; beside an `fqdn` that
    /// is the zone, as the zone's listing was observed to state its TXT records on 2026-12-06,
    /// it is relative to the zone.
    #[test]
    fn a_name_beside_the_zone_in_fqdn_is_relative_to_the_zone() {
        let beside = |id: u64, subdomain: &str, fqdn: &str| -> Record {
            serde_json::from_value(json!({
                "data": {"subdomain": subdomain, "value": "v"},
                "id": id, "ttl": 600, "type": "TXT", "fqdn": fqdn
            }))
            .unwrap()
        };
        let zone = listing(
            "example.org",
            vec![
                beside(1, "a.example.org", "example.org"),
                beside(2, "example.org", "example.org."),
            ],
        );
        assert_eq!(
            owners(&[zone]),
            Ok(vec![
                at("a.example.org.example.org"),
                at("example.org.example.org")
            ])
        );
        // It proves the form of its listing: the name beside it that states no `fqdn` follows.
        let zone = Listed {
            of: Some(dn("example.org")),
            records: vec![
                beside(1, "a.example.org", "example.org"),
                record(2, json!("b.example.org")),
            ],
        };
        assert_eq!(
            owners(&[zone]),
            Ok(vec![
                at("a.example.org.example.org"),
                at("b.example.org.example.org")
            ])
        );
        // Another listing that proves the full form contradicts it.
        let zone = listing(
            "example.org",
            vec![beside(1, "a.example.org", "example.org")],
        );
        let www = listed(Some("www.example.org"), &[(3, json!("www.example.org"))]);
        assert_eq!(owners(&[zone, www]), Err(ErrorKind::Protocol));
        // A name beside an `fqdn` that is not the zone: the description (read on 2026-12-07)
        // makes it relative to that `fqdn`, the client's reading to the zone; not observed, so
        // neither is taken. `x.www` in the listing of `www.example.org` would otherwise be
        // placed at `x.www.example.org`, where the description says `x.www.www.example.org`.
        for (of, subdomain, fqdn) in [
            ("example.org", "a.example.org", "a.example.org"),
            ("www.example.org", "x.www", "www.example.org"),
            ("www.example.org", "x", "www.example.org"),
            ("example.org", "a", "not a name"),
        ] {
            let listed = listing(of, vec![beside(1, subdomain, fqdn)]);
            assert_eq!(
                owners(&[listed]),
                Err(ErrorKind::Protocol),
                "{subdomain} beside {fqdn}"
            );
        }
        // A full name with its trailing dot is the same name in every reading.
        let www = listing(
            "www.example.org",
            vec![beside(1, "x.www.example.org.", "www.example.org")],
        );
        assert_eq!(owners(&[www]), Ok(vec![at("x.www.example.org")]));
    }
}
