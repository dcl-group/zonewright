//! The SOA read from the zone listing: the SOA layer's backend (`crate::soa::SoaBackend`) for
//! `get_soa`.
//!
//! The listing of a zone (`GET …/zones/{zone}/records`, documentation 4.5.1 and the example of
//! 4.5.2) holds the zone's SOA record in the form of 4.6.1: `<soa>` with `mname/name`,
//! `rname/name`, `serial`, `refresh`, `retry`, `expire` and `minimum`. The record layer already
//! reads it as a read-only type (`records.rs`); `get_soa` reads it with the same request and
//! reports every field of the record and its TTL (`RrsetTtl::ProviderDefault` where the record
//! has no `ttl` of its own, as for any record here).
//!
//! The documentation shows the `<soa>` element as a request form only and documents no write of
//! it (design section 3.6), so `update_soa` is not offered. No source says who moves the serial.

use crate::error::{Error, Operation};
use crate::id::ProviderId;
use crate::name::DomainName;
use crate::record::{RecordType, Soa, SoaFields};
use crate::redact::Detail;
use crate::rrsets::PerRecord;
use crate::soa::SoaBackend;

use super::records::RecordOp;

fn protocol(text: &'static str) -> Error {
    Error::Protocol {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

impl SoaBackend for RecordOp<'_> {
    /// Nothing: no write follows a read here.
    type SoaContext = ();

    async fn read_soa(&self, zone: &DomainName) -> Result<(SoaFields, ()), Error> {
        // The client's own read of the zone listing (the request `get_rrset` makes), not the
        // record layer's operation.
        let read = PerRecord::read(self, zone, zone, RecordType::SOA).await?;
        let [record] = read.records.as_slice() else {
            return Err(protocol(
                "the provider's zone listing does not hold exactly one SOA record",
            ));
        };
        let soa = Soa::from_data(&record.data)
            .map_err(|_| protocol("the provider's SOA record is not in the expected form"))?;
        Ok((SoaFields::of(&soa, record.ttl), ()))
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
        Err(Error::unsupported(ProviderId::Nicru, Operation::UpdateSoa))
    }
}
