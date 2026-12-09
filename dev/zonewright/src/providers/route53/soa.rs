//! The SOA of a hosted zone: the SOA layer (`crate::soa`) over the SOA record set at the zone's
//! name, read with `ListResourceRecordSets`, for `get_soa`.
//!
//! # Sources
//!
//! Developer Guide, "NS and SOA records that Amazon Route 53 creates for a public hosted zone"
//! (<https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/SOA-NSrecords.html>, read on
//! 2026-12-08 and 2026-12-09): Route 53 creates the SOA record with the hosted zone; its fields
//! are the host that created it ("The Route 53 name server that created the SOA record"), the
//! e-mail address of the administrator, a serial number ("that you can add to whenever you
//! update a record in the hosted zone. Route 53 doesn't change the number on its own"), the
//! refresh, retry and expire times and the minimum TTL. "Supported DNS record types" gives its
//! `Value` as two names and five numbers.
//!
//! # What is offered
//!
//! `get_soa` reports all seven fields and the TTL of the record set.
//!
//! `update_soa` is not offered (design section 13.4, item 48). The same page says "one option is
//! to change the TTL for the SOA record, the minimum TTL in the SOA record (this value), or
//! both" and points to "Editing records", which describes the console only. No AWS document
//! names the API action that changes the SOA, and "Deleting records"
//! (<https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resource-record-sets-deleting.html>,
//! read on 2026-12-09) says "You can't delete the records that have a value of **NS** or
//! **SOA** for **Type**", which speaks against the conditional batch of a `DELETE` as read and
//! a `CREATE` that every other rrset is written with. The provider's Terraform resource
//! (`aws_route53_record`, `allow_overwrite`) changes the SOA and the apex NS rrset with an
//! `UPSERT`, which is not conditional: an update would then hold against another writer only
//! within this process, which `Preconditions::Atomic` does not say. A live run decides which of
//! the two the service takes.

use crate::error::{Error, Operation};
use crate::id::ProviderId;
use crate::name::DomainName;
use crate::record::{RecordType, RrsetTtl, Soa, SoaFields};
use crate::redact::Detail;
use crate::soa::SoaBackend;

use super::api::{self, Lookup, Rrset};
use super::client::Route53;
use super::content;

fn protocol(text: &'static str) -> Error {
    Error::Protocol {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

/// The SOA of the record set as read: one value the strict parser reads.
fn soa_of(rrset: &Rrset) -> Result<Soa, Error> {
    let [value] = rrset.values.as_slice() else {
        return Err(protocol(
            "the provider returned an SOA record set without exactly one record",
        ));
    };
    Soa::from_data(&content::read(RecordType::SOA, value))
        .map_err(|_| protocol("the provider returned an SOA record the client cannot read"))
}

impl SoaBackend for Route53 {
    /// Nothing: no write follows a read here.
    type SoaContext = ();

    async fn read_soa(&self, zone: &DomainName) -> Result<(SoaFields, ()), Error> {
        let (_, lookup) = self
            .zones
            .read_zone(
                zone,
                || self.resolve_zone(zone),
                |id| async move { self.api.rrset_at(&id.id, zone, "SOA").await },
            )
            .await?;
        let rrset = match lookup {
            Lookup::Plain(rrset) => rrset,
            Lookup::Absent => {
                return Err(protocol(
                    "the provider returned no SOA record set for the zone",
                ));
            }
            Lookup::NotPlain => return Err(api::not_plain()),
        };
        let soa = soa_of(&rrset)?;
        let ttl = u32::try_from(rrset.ttl)
            .ok()
            .and_then(|secs| RrsetTtl::from_secs(secs).ok());
        Ok((SoaFields::of(&soa, ttl), ()))
    }

    /// Never called: `update_soa` is not offered, and the SOA layer refuses it before any
    /// request.
    async fn write_soa(
        &self,
        _zone: &DomainName,
        _context: &(),
        _current: &SoaFields,
        _target: &SoaFields,
        _update: &SoaFields,
    ) -> Result<(), Error> {
        Err(Error::unsupported(
            ProviderId::Route53,
            Operation::UpdateSoa,
        ))
    }
}
