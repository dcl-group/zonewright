//! Subdomains: a create at a name the provider wants as a subdomain first, and the TXT record
//! the provider itself puts at a new subdomain.
//!
//! # When a subdomain is needed
//!
//! The description of the `v2` create says that a record below the domain is created at a
//! subdomain, "created beforehand" with `POST /v1/domains/{fqdn}/subdomains/{subdomain}`
//! (`api.rs`). Observed against the live API of Timeweb Cloud on 2026-12-06 (plain `POST`s of two
//! probes, and `live_timeweb_cloud_add_and_remove`, `live_timeweb_cloud_record_round_trip` and
//! `live_timeweb_cloud_probes` the same day): a create at a name that is not a subdomain was
//! `404` `domain_not_found` when the name's leftmost label does not begin with an underscore
//! (TXT and A at `label`, A at `a.label` while `label` was a subdomain, CNAME at `c.label`, AAAA
//! at `v6.label`), and `201` when it does (A at `_u-label`, TXT at `_acme-challenge.label`);
//! the names of the second kind did not appear among the domain's subdomains afterwards. A
//! wildcard name needs its own subdomain like any other (`*.w.label` beside `w.label`), added
//! with the same call.
//!
//! An underscore name cannot be made a subdomain at all: `POST
//! /v1/domains/{zone}/subdomains/_s-label` was `400` `bad_subdomain_name`, and a create at that
//! name was `201` without one (a later probe of the same day).
//!
//! The client sends the create, and only a `404` makes it look further: the domain does not
//! exist (`Error::ZoneNotFound`), or the name is not a subdomain yet. In the second case it adds
//! the subdomain and sends the create once more, unless the name's leftmost label begins with
//! an underscore: such a name cannot become a subdomain, so the provider's refusal of the
//! create is the operation's error as it is. A subdomain the client added stays when its last
//! record is deleted; this client never deletes one. Deleting one deletes its records with it:
//! after `DELETE /v1/domains/{zone}/subdomains/d.label` (`204`) the listing of `d.label` was
//! `404`, its TXT record was gone from the zone's listing, and a create there was `404`
//! again. So a DNS-01
//! challenge name, which begins with `_acme-challenge`, costs no subdomain, and the first
//! record at an ordinary new name costs the requests below.
//!
//! # The provider's TXT record at a new subdomain
//!
//! Observed against the live API of Timeweb Cloud on 2026-12-06 (the same probe; the zone's
//! listing after `POST /v1/domains/{zone}/subdomains/label`, and queries of the zone's four name
//! servers): the zone's listing showed a TXT record `v=spf1 include:_spf.timeweb.ru ~all` at
//! `label` that no request had created, with an identifier of its own, lower than the identifier
//! of the record created next; the same listing showed one at each of the four subdomains the
//! live tests had added earlier that day; and the name servers served it at `label` beside the
//! TXT records created there.
//!
//! Decided by the maintainer on 2026-12-06: the client deletes that record right after it added
//! the subdomain, so that a write of one record at a new name leaves that record there and
//! nothing else. Only the record the provider just made is deleted:
//!
//! 1. before adding the subdomain, the client reads the zone's listing and notes the identifiers
//!    of the TXT records at the name;
//! 2. it adds the subdomain. `409` says that the subdomain exists by now, added by someone else
//!    in the meantime: the client did not add it and deletes nothing;
//! 3. after a `201` it reads the zone's listing again and deletes each TXT record at the name
//!    whose identifier was not there before and whose value begins with `v=spf1 `;
//! 4. it sends the create again.
//!
//! What this cannot exclude: a writer outside this operation (another process, a person in the
//! panel, or an operation of this process on that name, which takes the lock of another name
//! when the record being created is an SRV record below it) that adds its own TXT record
//! beginning with `v=spf1 ` at the same name between the two reads of steps 1 and 3. That record
//! is new by its identifier and is deleted with the provider's. A TXT record that was at the
//! name before step 1, or that does not begin with `v=spf1 `, is never deleted here. The read of
//! step 3 sees the provider's record: observed against the live API of Timeweb Cloud on
//! 2026-12-06 (a second probe: `POST /v1/domains/{zone}/subdomains/label` answered `201`, then
//! at once a `GET` of the zone's listing), the record was in the listing asked for right after
//! the answer, within the same second.
//!
//! An error in step 3 (the listing cannot be read or placed, a delete is refused) ends the
//! operation with that error and the record the caller asked for is not created: the subdomain
//! is added by then, so `Error::maybe_applied` answers true, like for every error after a
//! request of the call that changed something, and a `tracing` warning says that the provider's
//! record may be left. The same holds one step earlier, when the call of step 2 itself ends
//! without a usable answer (no answer, a `5xx`): the subdomain may or may not have been added,
//! the operation ends with that error, and the warning is emitted. A repeat of the operation
//! then finds the subdomain in place, creates the record and does not look for the provider's
//! record again: the client did not see the subdomain being added, so identifiers no longer
//! tell the provider's record from one somebody wanted, and nothing is deleted on a guess. An
//! application that minds looks at the TXT records of the name after such an error and removes
//! the SPF text with `remove_txt_value` (or `delete_rrset`, when nothing else is there).
//!
//! One more case deletes nothing: when the listing of step 1 holds a TXT record whose stated
//! name may be the name or another one (a form the description allows and the live API was not
//! seen to state, `names.rs`), a record that was there before could count as new once a later
//! listing settles its name. The subdomain is added and the record created, the provider's
//! record is left, and the warning says so.
//!
//! # What the name servers add on their own
//!
//! Also observed that day, and nothing the client can change through the API: for a name that
//! has no TXT record of its own the provider's name servers answered a TXT query with that same
//! SPF text although the API listed no such record there (in the probe, the slowest name server
//! still answered so for the zone itself after a TXT record had been created there, while the
//! zone's listing held that one record only). The maintainer noted after the probe's cleanup
//! that, once the TXT record at the zone itself was deleted again, the name servers served no
//! TXT at the zone any more: the text did not come back. An application that waits for a TXT
//! set to be exactly what it wrote, or to be absent, has to expect this text where it wrote
//! nothing.

use std::collections::HashSet;

use crate::error::{Error, ErrorKind};
use crate::name::DomainName;

use super::api::{Created, Deleted, Listed, NewRecord, Subdomain, TXT};
use super::client::TimewebCloud;
use super::names::{self, Owner};

/// How the value of the TXT record the provider puts at a new subdomain begins (module
/// documentation: the whole value observed was `v=spf1 include:_spf.timeweb.ru ~all`).
const SPF_PREFIX: &str = "v=spf1 ";

impl TimewebCloud {
    /// Creates `record` through the path of `at`, a name of `zone`, adding `at` as a subdomain
    /// first when the provider asks for it (module documentation).
    ///
    /// A `404` to the create wrote nothing: either the domain does not exist (any more), which
    /// is `Error::ZoneNotFound`, or the name is not a subdomain of it yet; only a lookup tells
    /// them apart.
    pub(super) async fn create_at(
        &self,
        zone: &DomainName,
        at: &DomainName,
        record: &NewRecord<'_>,
    ) -> Result<(), Error> {
        let refusal = match self.api.create_record(at, record).await? {
            Created::Done => return Ok(()),
            Created::NotFound(refusal) => refusal,
        };
        if !self.api.zone_exists(zone).await? {
            return Err(Error::zone_not_found(zone.clone()));
        }
        let Some(relative) = at.relative_to(zone).filter(|r| !r.is_empty()) else {
            return Err(refusal);
        };
        // A name that begins with an underscore cannot be made a subdomain and was never seen
        // to need one (module documentation): the provider's refusal of the create stands.
        if relative.starts_with('_') {
            return Err(refusal);
        }
        let before = self.txt_at(zone, at).await?;
        let added = match self.api.add_subdomain(zone, relative).await {
            Ok(added) => added,
            Err(error) => {
                // An answer that is not the provider's refusal leaves open whether the
                // subdomain, and with it the provider's TXT record, was made.
                if matches!(error.kind(), ErrorKind::Transient | ErrorKind::Protocol) {
                    warn(
                        "the call that adds a subdomain ended without a usable answer; if the \
                         subdomain was added, the TXT record the provider puts at a new \
                         subdomain is left at the name",
                    );
                }
                return Err(error);
            }
        };
        if added == Subdomain::Added {
            if before.uncertain {
                // A TXT record that may have been at the name before cannot be told from a
                // new one after the listing settles its name: nothing is deleted.
                warn(
                    "a subdomain was added and the TXT record the provider puts at a new \
                     subdomain was not looked for, because a TXT record that may be at the \
                     name was there before; the provider's record is left at the name",
                );
            } else if let Err(error) = self.delete_new_spf(zone, at, &before).await {
                warn(
                    "a subdomain was added and the TXT record the provider puts at a new \
                     subdomain could not be looked for or deleted; it may be left at the name",
                );
                return Err(error);
            }
        }
        match self.api.create_record(at, record).await? {
            Created::Done => Ok(()),
            Created::NotFound(refusal) => Err(refusal),
        }
    }

    /// The TXT records the zone's listing shows at `name` ([`txt_records_at`]).
    async fn txt_at(&self, zone: &DomainName, name: &DomainName) -> Result<TxtAt, Error> {
        let listings = [self.api.zone_listing(zone).await?];
        txt_records_at(zone, name, &listings)
    }

    /// Deletes the TXT records at `name` that were not there `before` and whose value begins
    /// with [`SPF_PREFIX`]: what the provider put at the subdomain this call just added.
    async fn delete_new_spf(
        &self,
        zone: &DomainName,
        name: &DomainName,
        before: &TxtAt,
    ) -> Result<(), Error> {
        let after = self.txt_at(zone, name).await?;
        for id in new_spf(before, &after) {
            // "Not found" is the state the delete was for.
            let (Deleted::Done | Deleted::NotFound) = self.api.delete_record(name, id).await?;
        }
        Ok(())
    }
}

/// A `tracing` warning of this module. An explicit target, like every other event of the crate:
/// without one the target is the path of this private module.
fn warn(message: &'static str) {
    tracing::warn!(
        target: "zonewright::timeweb_cloud",
        provider = "timeweb_cloud",
        "{message}"
    );
}

/// The TXT records a listing of the zone shows at one name.
#[derive(Debug, Default, PartialEq, Eq)]
struct TxtAt {
    /// Identifier and value, as stated, of each TXT record at exactly the name. A record
    /// without an identifier is left out: it can be neither known again nor deleted.
    records: Vec<(u64, String)>,
    /// The listing holds a TXT record whose stated name may be the name or another one.
    uncertain: bool,
}

/// The TXT records `listings` show at exactly `name`, and whether one more may be there.
fn txt_records_at(
    zone: &DomainName,
    name: &DomainName,
    listings: &[Listed],
) -> Result<TxtAt, Error> {
    let mut found = TxtAt::default();
    for placed in names::place(zone, listings)? {
        if placed.record.rtype != TXT {
            continue;
        }
        if placed.owner.may_be(name) {
            found.uncertain = true;
        } else if placed.owner == Owner::At(name.clone())
            && let Some(id) = placed.record.id()
        {
            found
                .records
                .push((id, placed.record.value().unwrap_or_default().to_owned()));
        }
    }
    Ok(found)
}

/// The identifiers to delete after a subdomain was added: the TXT records of `after` that
/// `before` does not have and whose value begins with [`SPF_PREFIX`]. None when either listing
/// held a TXT record that may or may not be at the name: a record that was there before could
/// then count as new.
fn new_spf(before: &TxtAt, after: &TxtAt) -> Vec<u64> {
    if before.uncertain || after.uncertain {
        return Vec::new();
    }
    let known: HashSet<u64> = before.records.iter().map(|(id, _)| *id).collect();
    after
        .records
        .iter()
        .filter(|(id, value)| !known.contains(id) && value.starts_with(SPF_PREFIX))
        .map(|(id, _)| *id)
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{TxtAt, new_spf, txt_records_at};
    use crate::name::DomainName;
    use crate::providers::timeweb_cloud::api::{Listed, Record};

    fn dn(s: &str) -> DomainName {
        DomainName::parse(s).unwrap()
    }

    fn zone_listing(records: serde_json::Value) -> [Listed; 1] {
        let records: Vec<Record> = serde_json::from_value(records).unwrap();
        [Listed {
            of: Some(dn("example.org")),
            records,
        }]
    }

    const SPF: &str = "v=spf1 include:_spf.timeweb.ru ~all";

    /// The zone's listing as the live API was observed to state it on 2026-12-06: the provider's
    /// record is new by its identifier and is the one to delete.
    #[test]
    fn only_the_new_spf_record_is_to_delete() {
        let zone = dn("example.org");
        let www = dn("www.example.org");
        let txt = |id: u64, subdomain: &str, value: &str| {
            json!({"data": {"subdomain": subdomain, "value": value}, "id": id, "ttl": 600,
                   "type": "TXT", "fqdn": "example.org"})
        };
        let before = txt_records_at(
            &zone,
            &www,
            &zone_listing(json!([
                txt(1, "www", "v=spf1 mx -all"),
                txt(2, "other", SPF)
            ])),
        )
        .unwrap();
        assert_eq!(
            before,
            TxtAt {
                records: vec![(1, "v=spf1 mx -all".to_owned())],
                uncertain: false
            }
        );
        let after = txt_records_at(
            &zone,
            &www,
            &zone_listing(json!([
                txt(1, "www", "v=spf1 mx -all"),
                txt(2, "other", SPF),
                txt(3, "www", SPF),
                txt(4, "www", "foreign"),
            ])),
        )
        .unwrap();
        assert_eq!(new_spf(&before, &after), [3]);
    }

    /// A listing form the live API was not seen to state: names without `fqdn` that read two
    /// ways. A TXT record that may have been at the name before the subdomain was added must
    /// not count as new once a later listing settles its name, so nothing is deleted.
    #[test]
    fn nothing_is_deleted_when_a_record_may_have_been_at_the_name_before() {
        let zone = dn("example.org");
        let odd = dn("a.example.org.example.org");
        let bare = |id: u64, subdomain: &str, value: &str| {
            json!({"data": {"subdomain": subdomain, "value": value}, "id": id, "ttl": 600,
                   "type": "TXT"})
        };
        // Before: the stated name reads as `a.example.org.` or `a.example.org.example.org.`.
        let before = txt_records_at(
            &zone,
            &odd,
            &zone_listing(json!([bare(1, "a.example.org", "v=spf1 mx -all")])),
        )
        .unwrap();
        assert_eq!(
            before,
            TxtAt {
                records: vec![],
                uncertain: true
            }
        );
        // After: another record proves the relative form, and both are placed at the name.
        let after = txt_records_at(
            &zone,
            &odd,
            &zone_listing(json!([
                bare(1, "a.example.org", "v=spf1 mx -all"),
                bare(2, "a.example.org", SPF),
                bare(3, "www", "x"),
            ])),
        )
        .unwrap();
        assert_eq!(after.records.len(), 2);
        assert!(!after.uncertain);
        assert!(new_spf(&before, &after).is_empty());
        // The other way round as well.
        assert!(new_spf(&TxtAt::default(), &before).is_empty());
    }
}
