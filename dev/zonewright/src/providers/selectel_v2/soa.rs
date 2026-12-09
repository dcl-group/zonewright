//! The SOA of a zone, read only: the read of the SOA layer (`crate::soa`) over the SOA rrset at
//! the zone's name, which the API lists like any other rrset.
//!
//! The SOA is created with the zone and "cannot be edited or deleted"
//! (<https://docs.selectel.ru/en/networks-services/dns/records/add-record/>), so `update_soa` is
//! not offered (design section 3.6); reading it needs no write. Its content was seen in the
//! presentation format the strict parser reads: observed against the live API of Selectel on
//! 2026-12-08 (the listing of the test zone), the SOA rrset of the zone holds one record of two
//! absolute names and five numbers (`tests/selectel_v2.rs` keeps that form, with the names
//! replaced). The serial changes when the zone changes: the create-zone page
//! (<https://docs.selectel.ru/en/dns-hosting/zones/create-zone/>) says the SOA "includes a zone
//! serial number that changes when the zone is updated" (`SoaSerial::Provider`).
//!
//! A zone created without activation has its SOA disabled (the same page); the record is read
//! as stored whether it is disabled or not, since `get_soa` reports the fields the provider
//! holds.

use crate::error::{Error, Operation};
use crate::id::ProviderId;
use crate::name::DomainName;
use crate::record::{RecordType, RrsetTtl, Soa, SoaFields};
use crate::redact::Detail;
use crate::soa::SoaBackend;

use super::client::SelectelV2;
use super::records::read_content;

fn protocol(text: &'static str) -> Error {
    Error::Protocol {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

impl SoaBackend for SelectelV2 {
    /// Nothing: no write follows a read.
    type SoaContext = ();

    async fn read_soa(&self, zone: &DomainName) -> Result<(SoaFields, ()), Error> {
        let (_, rrset) = self.read_rrset(zone, zone, "SOA").await?;
        let Some(rrset) = rrset else {
            return Err(protocol("the provider returned no SOA rrset for the zone"));
        };
        let [record] = rrset.records.as_slice() else {
            return Err(protocol(
                "the provider returned an SOA rrset without exactly one record",
            ));
        };
        let soa = Soa::from_data(&read_content(zone, RecordType::SOA, &record.content))
            .map_err(|_| protocol("the provider returned an SOA record the client cannot read"))?;
        Ok((SoaFields::of(&soa, RrsetTtl::from_secs(rrset.ttl).ok()), ()))
    }

    /// Never called: `update_soa` is not offered, and the layer refuses it before any request.
    async fn write_soa(
        &self,
        _zone: &DomainName,
        _context: &(),
        _current: &SoaFields,
        _target: &SoaFields,
        _update: &SoaFields,
    ) -> Result<(), Error> {
        Err(Error::unsupported(
            ProviderId::SelectelV2,
            Operation::UpdateSoa,
        ))
    }
}
