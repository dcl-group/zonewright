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
//! `label` that no request had created, with an identifier of its own; the same listing showed
//! one at each of the four subdomains the live tests had added earlier that day; and the name
//! servers served it at `label` beside the TXT records created there. The record was in the
//! zone's listing asked for right after the `201` of the call, within the same second.
//!
//! Decided by the maintainer on 2026-12-07 (design section 13.3, decision 129): the client deletes
//! nothing it did not write, the provider's record included. A create at a name that needs a new
//! subdomain therefore leaves that TXT record at the name, beside the record asked for; the
//! client emits a `tracing` event (level `INFO`, target `zonewright::timeweb_cloud`) when it has
//! added a subdomain, saying so. An application that wants the TXT rrset of that name to hold
//! only its own values removes the provider's value with `remove_txt_value`, or replaces the
//! rrset with `set_rrset`, which writes the whole rrset as asked and so deletes it as part of
//! the caller's own replacement. A DNS-01 challenge name begins with an underscore, needs no
//! subdomain and gets no such record, and neither does a name that already is a subdomain.
//!
//! A CNAME at a name that needs a new subdomain is created as asked (decided by the maintainer on
//! 2026-12-07): the provider's TXT record arrives with the subdomain, before the CNAME, and stays
//! next to it. Observed against the live API of Timeweb Cloud on 2026-12-06 (a probe of plain
//! requests): a CNAME was created (`201`) and then changed (`200`) at a subdomain that held the
//! provider's record. The client refuses a later write of that CNAME set after its read and
//! before any write (a CNAME next to other data, RFC 1034 section 3.6.2) until the TXT record is
//! gone; the application removes it with `delete_rrset` of the TXT rrset at that name, or
//! `remove_txt_value`.
//!
//! When the call that adds the subdomain ends without a usable answer (no answer, a `5xx`, a
//! redirect, which the client does not follow), the operation ends with that error, which says
//! that it may have been applied (`Error::maybe_applied`); the record asked for is not created. A
//! repeat finds the subdomain in place (`409`, or a create that is no longer refused) and
//! creates the record: nothing is left behind that a repeat does not settle, apart from the
//! provider's record, which a completed call leaves as well.
//!
//! Under a [`Stoppable`](crate::Stoppable), the addition of the subdomain and the second create
//! are one settling section (design section 3.9): a stop fired after the lookup of the domain
//! does not come between the subdomain and the record it was added for. The lookup and the first
//! create are outside it, and the stop is observed once more right before the section. Only the
//! grace period of the stop ([`StopSignal::with_grace`](crate::StopSignal::with_grace)) ends the
//! section: no request of it starts after the grace period has passed, one in flight is not
//! abandoned. A subdomain left without its record then is the state of a failed second create,
//! which a repeat settles.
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
//! nothing. Below the zone the live run of `live_timeweb_cloud_add_and_remove` of 2026-12-06
//! (10:59) saw all four name servers answer NXDOMAIN for a name whose TXT values were removed,
//! with no SPF text.

use crate::error::Error;
use crate::name::DomainName;
use crate::stop;

use super::api::{Created, NewRecord, Subdomain};
use super::client::TimewebCloud;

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
        // The last safe point before the section (design section 3.9): the subdomain exists to
        // hold the record, so a stop does not come between the two.
        stop::point(stop::at::STEP)?;
        stop::settling(|| async {
            if self.api.add_subdomain(zone, relative).await? == Subdomain::Added {
                tracing::info!(
                    target: "zonewright::timeweb_cloud",
                    provider = "timeweb_cloud",
                    "a subdomain was added for a create; the provider puts a TXT record with its \
                     SPF text at a new subdomain, and the client leaves it there"
                );
            }
            match self.api.create_record(at, record).await? {
                Created::Done => Ok(()),
                Created::NotFound(refusal) => Err(refusal),
            }
        })
        .await
    }
}
