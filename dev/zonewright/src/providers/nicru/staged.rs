//! The staged state of a zone and its resolution on behalf of the application: the client's
//! side of [`Provider::staged_state`](crate::Provider::staged_state) and
//! [`Provider::settle_staged`](crate::Provider::settle_staged) (design section 11.3).
//!
//! # Published and staged
//!
//! A conditional commit ([`Resolution::CommitIf`](crate::Resolution::CommitIf)) compares the
//! staged zone with the published one. The staged zone is what the record listing shows
//! (observed on 2026-12-06, `records.rs`: the listing holds staged records, with identifiers of
//! their own). The published zone is read from the zone's versions: Docs 4.3.1 calls the commit
//! "fixing zone version and zone upload to DNS servers", 4.3.2 lists the versions with a number
//! each, and 4.3.3 returns the zone file of one version; the latest version is the published
//! zone. Observed against the live API of nic.ru on 2026-12-08 (a probe of plain requests and
//! `live_nicru_recovery`): staging a TXT record made no new version, and the latest version's zone
//! file did not hold the staged record while the record listing and `has-changes` showed it; a
//! rollback made no version either; a commit made the next version (the latest number went up by
//! one), whose zone file held the committed record. A version number above the latest was answered
//! `409`, code 4037, `"Revision '<n>' not found"`. The current zone file of Docs 4.1.1
//! (`GET …/zones/<zone>`), which the documentation calls "the current version", held the staged
//! record: it shows the staged state, not the published one, so the client does not read it.
//! Where the client cannot read either view, or a value in it, the comparison fails closed: the
//! commit is not sent.
//!
//! The comparison is by rrset: owner name and type, the records as canonical data (or, for data
//! the record model has no canonical form for, as the text each view states, which rarely
//! agrees and then refuses), and the TTL in effect (a record without a TTL of its own has the
//! zone's `$TTL`). The SOA record is not compared: the provider maintains it.

use std::collections::BTreeMap;

use crate::name::DomainName;
use crate::record::{RecordData, RecordType, RrsetTtl};
use crate::staged::{ChangeKind, StagedChange};

use super::api::{RecordListing, parse_ttl};
use super::records::read_record;

/// One rrset of a view: its records (sorted by text) and the TTL in effect of each record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ViewSet {
    records: Vec<RecordData>,
    ttls: Vec<Option<u32>>,
}

impl ViewSet {
    fn push(&mut self, data: RecordData, ttl: Option<u32>) {
        self.records.push(data);
        self.ttls.push(ttl);
    }

    fn finish(&mut self) {
        self.records.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        self.records.dedup();
        self.ttls.sort_unstable();
        self.ttls.dedup();
    }

    /// The one TTL in effect of the set; `None` when its records disagree or it has none.
    fn ttl(&self) -> Option<u32> {
        match self.ttls.as_slice() {
            [one] => *one,
            _ => None,
        }
    }
}

/// A zone as a map from (owner name, type) to its rrset. The owner name is the absolute name's
/// text, the type its mnemonic.
pub(super) type View = BTreeMap<(String, String), ViewSet>;

fn key(name: &DomainName, rtype: &str) -> (String, String) {
    (
        name.as_str().to_ascii_lowercase(),
        rtype.to_ascii_uppercase(),
    )
}

/// The staged view: the record listing. A record without a TTL of its own has `default_ttl`,
/// the `$TTL` of the published zone file (Docs 4.6: "If ttl setting has not been set in the
/// request, TTL default value will be applied"). `None` when a record's owner name cannot be
/// read.
pub(super) fn staged_view(
    listing: &RecordListing,
    zone: &DomainName,
    default_ttl: Option<u32>,
) -> Option<View> {
    let mut view = View::new();
    for rr in &listing.records {
        let owner = rr.owner.as_ref()?;
        let type_name = rr.rtype.to_ascii_uppercase();
        if type_name == "SOA" {
            continue;
        }
        let data = match type_name.parse::<RecordType>() {
            Ok(rtype) => read_record(rtype, rr, zone),
            Err(_) => return None,
        };
        view.entry(key(owner, &type_name))
            .or_default()
            .push(data, rr.ttl.or(default_ttl));
    }
    view.values_mut().for_each(ViewSet::finish);
    Some(view)
}

/// The published view: a zone file in the form of Docs 4.1.1 and 4.3.3, with its `$TTL`.
/// `None` for a line the client cannot read.
pub(super) fn zone_file_view(text: &str, zone: &DomainName) -> Option<(View, Option<u32>)> {
    let mut view = View::new();
    let mut origin = zone.clone();
    let mut default_ttl = None;
    let mut owner: Option<DomainName> = None;
    for line in logical_lines(text) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut words = trimmed.split_whitespace();
        if let Some(directive) = trimmed.strip_prefix('$') {
            let mut parts = directive.split_whitespace();
            match parts.next().map(str::to_ascii_uppercase).as_deref() {
                Some("ORIGIN") => {
                    origin = DomainName::from_relative(parts.next()?, &origin).ok()?;
                }
                Some("TTL") => default_ttl = Some(parse_ttl(parts.next()?)?),
                _ => return None,
            }
            continue;
        }
        // The words read so far: the RDATA is the text after the type word, found by its
        // position and not by its spelling, so that an owner named like a type (`mx IN MX …`)
        // is not taken for the type (the review of 2026-12-08, N5).
        let mut read = 0_usize;
        // A line that starts with white space continues the previous owner name.
        if !line.starts_with(char::is_whitespace) {
            let name = words.next()?;
            read += 1;
            owner = Some(DomainName::from_relative(name, &origin).ok()?);
        }
        let name = owner.clone()?;
        let mut ttl = None;
        let rtype = loop {
            let word = words.next()?;
            read += 1;
            if word.eq_ignore_ascii_case("IN") {
                continue;
            }
            if ttl.is_none()
                && let Some(seconds) = parse_ttl(word)
            {
                ttl = Some(seconds);
                continue;
            }
            break word.parse::<RecordType>().ok()?;
        };
        let type_name = rtype.to_string();
        if type_name == "SOA" {
            continue;
        }
        let rdata = rest_after(trimmed, read)?;
        let data = RecordData::parse_relative(rtype, rdata, &origin)
            .unwrap_or_else(|_| RecordData::non_canonical(rdata));
        view.entry(key(&name, &type_name))
            .or_default()
            .push(data, ttl.or(default_ttl));
    }
    view.values_mut().for_each(ViewSet::finish);
    Some((view, default_ttl))
}

/// The text of `line` after its first `words` words.
fn rest_after(line: &str, words: usize) -> Option<&str> {
    let mut at = 0;
    for word in line.split_whitespace().take(words) {
        let start = at + line.get(at..)?.find(word)?;
        at = start + word.len();
    }
    Some(line.get(at..)?.trim())
}

/// The lines of a zone file with comments removed and parentheses joined (RFC 1035 section
/// 5.1): a `;` outside quotes starts a comment, and a line break inside parentheses continues
/// the line.
fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut depth = 0_u32;
    for line in text.lines() {
        let mut quoted = false;
        let mut escaped = false;
        for c in line.chars() {
            if escaped {
                current.push(c);
                escaped = false;
                continue;
            }
            match c {
                '\\' => {
                    escaped = true;
                    current.push(c);
                }
                '"' => {
                    quoted = !quoted;
                    current.push(c);
                }
                ';' if !quoted => break,
                '(' if !quoted => {
                    depth += 1;
                    current.push(' ');
                }
                ')' if !quoted => {
                    depth = depth.saturating_sub(1);
                    current.push(' ');
                }
                _ => current.push(c),
            }
        }
        if depth == 0 {
            out.push(std::mem::take(&mut current));
        } else {
            current.push(' ');
        }
    }
    if !current.trim().is_empty() {
        out.push(current);
    }
    out
}

/// Whether `staged` differs from `published` by exactly `changes`: every rrset named there
/// is as the change says, and every other rrset is the same in both views.
pub(super) fn differs_by_exactly(
    published: &View,
    staged: &View,
    changes: &[StagedChange],
) -> bool {
    let mut named: BTreeMap<(String, String), &StagedChange> = BTreeMap::new();
    for change in changes {
        if named
            .insert(key(change.name(), &change.rtype().to_string()), change)
            .is_some()
        {
            // Two changes of one rrset: not a description the comparison can hold to.
            return false;
        }
    }
    let empty = ViewSet::default();
    let keys: std::collections::BTreeSet<&(String, String)> = published
        .keys()
        .chain(staged.keys())
        .chain(named.keys())
        .collect();
    keys.into_iter().all(|k| {
        let before = published.get(k).unwrap_or(&empty);
        let after = staged.get(k).unwrap_or(&empty);
        match named.get(k) {
            None => before == after,
            Some(change) => holds(change.kind(), before, after),
        }
    })
}

/// Whether the rrset `after` is `before` changed as `kind` says.
fn holds(kind: &ChangeKind, before: &ViewSet, after: &ViewSet) -> bool {
    let sorted = |mut records: Vec<RecordData>| {
        records.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        records.dedup();
        records
    };
    match kind {
        ChangeKind::Becomes { records, ttl } => {
            let ttl_holds = match ttl {
                Some(RrsetTtl::Explicit(ttl)) => after.ttl() == Some(ttl.as_secs()),
                _ => true,
            };
            !after.records.is_empty() && after.records == sorted(records.clone()) && ttl_holds
        }
        ChangeKind::Absent => after.records.is_empty(),
        ChangeKind::AddsValue(value) => {
            let mut expected = before.records.clone();
            expected.push(value.clone());
            after.records == sorted(expected)
                && (before.records.is_empty() || after.ttls == before.ttls)
        }
        ChangeKind::RemovesValue(value) => {
            let expected: Vec<RecordData> = before
                .records
                .iter()
                .filter(|r| *r != value)
                .cloned()
                .collect();
            after.records == expected && (after.records.is_empty() || after.ttls == before.ttls)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{View, differs_by_exactly, zone_file_view};
    use crate::name::DomainName;
    use crate::record::{RecordData, RecordType, RrSet, Txt};
    use crate::staged::StagedChange;

    fn zone() -> DomainName {
        DomainName::parse("example.org").unwrap()
    }

    /// The zone file of the documentation's example (Docs 4.3.3), shortened: `$TTL`,
    /// `$ORIGIN`, a multi-line SOA, absolute and relative owner names.
    const FILE: &str = "$TTL 3600\n$ORIGIN example.org.\n\nexample.org.  3600 IN SOA ns3-l2.nic.ru. \
                        admin.example.org. (\n  65012710 ; serial\n  7200 ; refresh\n  3600\n  \
                        2592000\n  600 ; minimum\n  )\nexample.org.   IN NS ns4-l2.nic.ru.\n\
                        www   IN CNAME example.org.\n_acme  60 IN TXT \"one value\" ; c\n";

    #[test]
    fn a_zone_file_reads_as_rrsets() {
        let (view, default_ttl) = zone_file_view(FILE, &zone()).unwrap();
        assert_eq!(default_ttl, Some(3600));
        assert_eq!(view.len(), 3, "{view:?}");
        let txt = &view[&("_acme.example.org.".to_owned(), "TXT".to_owned())];
        assert_eq!(
            txt.records,
            [RecordData::parse(RecordType::TXT, "\"one value\"").unwrap()]
        );
        assert_eq!(txt.ttl(), Some(60));
        let www = &view[&("www.example.org.".to_owned(), "CNAME".to_owned())];
        assert_eq!(www.ttl(), Some(3600));
    }

    #[test]
    fn only_the_named_changes_may_differ() {
        let (published, _) = zone_file_view(FILE, &zone()).unwrap();
        let mut staged: View = published.clone();
        let name = DomainName::parse("_acme.example.org").unwrap();
        let added = Txt::new("second").unwrap();
        let entry = staged
            .get_mut(&("_acme.example.org.".to_owned(), "TXT".to_owned()))
            .unwrap();
        entry.push(added.to_data().unwrap(), Some(60));
        entry.finish();
        let add = StagedChange::add_txt_value(name.clone(), &added).unwrap();
        assert!(differs_by_exactly(
            &published,
            &staged,
            std::slice::from_ref(&add)
        ));
        // Nothing named: the difference is foreign.
        assert!(!differs_by_exactly(&published, &staged, &[]));
        // Another difference besides the named one.
        let mut foreign = staged.clone();
        foreign
            .entry(("x.example.org.".to_owned(), "A".to_owned()))
            .or_default()
            .push(
                RecordData::parse(RecordType::A, "192.0.2.1").unwrap(),
                Some(3600),
            );
        assert!(!differs_by_exactly(
            &published,
            &foreign,
            std::slice::from_ref(&add)
        ));
        // A set replaced as named, and a deletion.
        let set = RrSet::new(
            name.clone(),
            RecordType::TXT,
            None,
            [RecordData::parse(RecordType::TXT, "\"only\"").unwrap()],
        )
        .unwrap();
        let mut replaced = published.clone();
        let entry = replaced
            .get_mut(&("_acme.example.org.".to_owned(), "TXT".to_owned()))
            .unwrap();
        *entry = Default::default();
        entry.push(
            RecordData::parse(RecordType::TXT, "\"only\"").unwrap(),
            Some(60),
        );
        entry.finish();
        assert!(differs_by_exactly(
            &published,
            &replaced,
            &[StagedChange::set(&set)]
        ));
        let mut deleted = published.clone();
        deleted.remove(&("_acme.example.org.".to_owned(), "TXT".to_owned()));
        assert!(differs_by_exactly(
            &published,
            &deleted,
            &[StagedChange::delete(name, RecordType::TXT)]
        ));
    }

    /// An owner named like a type is not taken for the type: the RDATA is what follows the
    /// type word (the review of 2026-12-08, N5).
    #[test]
    fn an_owner_named_like_its_type_reads_its_rdata() {
        let file =
            "$TTL 3600\nmx IN MX 10 mail.example.org.\ntxt 60 IN TXT \"v\"\n  IN TXT \"w\"\n";
        let (view, _) = zone_file_view(file, &zone()).unwrap();
        let mx = &view[&("mx.example.org.".to_owned(), "MX".to_owned())];
        assert_eq!(
            mx.records,
            [RecordData::parse(RecordType::MX, "10 mail.example.org.").unwrap()]
        );
        let txt = &view[&("txt.example.org.".to_owned(), "TXT".to_owned())];
        assert_eq!(
            txt.records,
            [
                RecordData::parse(RecordType::TXT, "\"v\"").unwrap(),
                RecordData::parse(RecordType::TXT, "\"w\"").unwrap()
            ]
        );
    }

    #[test]
    fn an_unreadable_zone_file_fails_closed() {
        assert!(zone_file_view("$INCLUDE other\n", &zone()).is_none());
        assert!(zone_file_view("www IN NOTATYPE x\n", &zone()).is_none());
    }
}
