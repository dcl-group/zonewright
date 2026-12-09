//! The SOA read from its rrset: the SOA layer's backend (`crate::soa::SoaBackend`) for
//! `get_soa`.
//!
//! The SOA is an ordinary rrset of the zone, `@` of type `SOA`, with one record
//! `<mname> <rname> <serial> <refresh> <retry> <expire> <minimum>` (the reference, Zone RRSets,
//! whose `type` enumeration holds `SOA`; the provider's Terraform provider, `zone_rrset.md`,
//! example `hydrogen.ns.hetzner.com. dns.hetzner.com. 0 86400 10800 3600000 3600`). The
//! reference says who creates it ("A default `SOA` and three `NS` resource records with the
//! assigned Hetzner nameservers are created automatically", `POST /zones`) and who moves the
//! serial ("For zones in primary mode, Hetzner automatically increases the `SOA` record serial
//! number", tag Zones, section "SOA Serial"); no source says that a write of other fields is
//! taken, so `update_soa` is not offered and SOA stays a read-only type.
//!
//! `get_soa` reads the rrset with the request `get_rrset` makes (`GET
//! /zones/{id}/rrsets/@/SOA`, under the zone-ID cache) and reports every field of the record and
//! the rrset's TTL, `RrsetTtl::ProviderDefault` where the rrset's `ttl` is `null` (the zone's
//! default applies).

use crate::error::{Error, Operation};
use crate::id::ProviderId;
use crate::name::DomainName;
use crate::record::{RecordData, RecordType, Soa, SoaFields, TxtDialect};
use crate::redact::Detail;
use crate::soa::SoaBackend;

use super::client::Hetzner;
use super::rrset::rrset_ttl;

fn protocol(text: &'static str) -> Error {
    Error::Protocol {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

impl SoaBackend for Hetzner {
    /// Nothing: no write follows a read here.
    type SoaContext = ();

    async fn read_soa(&self, zone: &DomainName) -> Result<(SoaFields, ()), Error> {
        let (_, rrset) = self.read_rrset(zone, "@", "SOA").await?;
        let Some(rrset) = rrset else {
            return Err(protocol("the provider's zone has no SOA rrset"));
        };
        let [record] = rrset.records.as_slice() else {
            return Err(protocol(
                "the provider's SOA rrset does not hold exactly one record",
            ));
        };
        let data =
            RecordData::from_provider(RecordType::SOA, &record.value, Some(zone), TxtDialect::Auto);
        let soa = Soa::from_data(&data)
            .map_err(|_| protocol("the provider's SOA record is not in the expected form"))?;
        Ok((SoaFields::of(&soa, rrset_ttl(&rrset)?), ()))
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
            ProviderId::Hetzner,
            Operation::UpdateSoa,
        ))
    }
}
