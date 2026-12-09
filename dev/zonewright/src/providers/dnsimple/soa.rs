//! `get_soa`: the SOA layer (`crate::soa`) over the zone's SOA record, a system record of the
//! record listing.
//!
//! "DNSimple automatically create[s] and manage[s] the SOA record for every domain you add", "It
//! appears in the record editor as a system record, and cannot be edited or deleted there", and
//! the serial: "DNSimple starts the serial at the zone's creation time, in seconds since 1970, and
//! adds one each time you change a record" (SOA records,
//! <https://support.dnsimple.com/articles/soa-record/>). The API lists it as a record with
//! `system_record` true and `content` in zone-file order (Records, the listing's example:
//! `"ns1.dnsimple-edge.com admin.dnsimple.com 1458642070 86400 7200 604800 300"`, `ttl` 3600).
//! The read is the records of type SOA at the zone's name (`records.rs`); no write is documented,
//! so `update_soa` is not offered (design section 3.6).

use crate::error::{Error, Operation};
use crate::id::ProviderId;
use crate::name::DomainName;
use crate::record::{RecordType, RrsetTtl, Soa, SoaFields};
use crate::redact::Detail;
use crate::soa::SoaBackend;

use super::client::Dnsimple;
use super::records::read_record;

fn protocol(text: &'static str) -> Error {
    Error::Protocol {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

impl SoaBackend for Dnsimple {
    /// Nothing: no write.
    type SoaContext = ();

    async fn read_soa(&self, zone: &DomainName) -> Result<(SoaFields, ()), Error> {
        let records = self.records_at(zone, zone, RecordType::SOA).await?;
        let [record] = records.as_slice() else {
            return Err(protocol(if records.is_empty() {
                "the provider lists no SOA record for the zone"
            } else {
                "the provider lists more than one SOA record for the zone"
            }));
        };
        let soa = Soa::from_data(&read_record(RecordType::SOA, record))
            .map_err(|_| protocol("the provider's SOA record is not in a form the client reads"))?;
        Ok((
            SoaFields::of(&soa, RrsetTtl::from_secs(record.ttl).ok()),
            (),
        ))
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
            ProviderId::Dnsimple,
            Operation::UpdateSoa,
        ))
    }
}
