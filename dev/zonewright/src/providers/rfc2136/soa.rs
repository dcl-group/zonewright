//! `get_soa` and `update_soa`: the SOA layer (`crate::soa`) over a query and DNS UPDATE.
//!
//! - read: a signed QUERY for `zone SOA IN`. The answer must come from an authority for the zone
//!   (the AA bit) and hold exactly one SOA RR owned by the zone's name; its RDATA, compressed
//!   names expanded (RFC 3597 section 4), is the SOA record (RFC 1035 section 3.3.13) and its TTL
//!   the TTL of the SOA rrset (a TTL with the most significant bit set reads as zero, RFC 2181
//!   section 8, as at the record level). No SOA at the name (a name that is not the apex of a zone the
//!   server serves) is `Error::Protocol`; REFUSED is `Error::Forbidden`, NOTAUTH and an answer
//!   without the AA bit `Error::ZoneNotFound`, as at the record level (`records.rs`).
//! - write: one UPDATE with the prerequisite "RRset exists (value dependent)" naming the SOA RR
//!   as read (RFC 2136 section 2.4.2), then "add to an RRset" of the new SOA RR (2.5.1). A server
//!   replaces the zone's SOA with an added SOA RR whose serial is greater, and ignores one whose
//!   serial is not (section 3.4.2.2, serials compared by RFC 1982), so the new RR carries the
//!   serial the update names, or the serial as read plus one when it names none (design section
//!   3.7). The prerequisite makes the server refuse the update when the SOA changed after the
//!   read (NXRRSET, `Error::Conflict`); the layer then runs the update once more from the read
//!   (`Preconditions::Atomic`). The update is sent exactly once (`Transport::send_once`), as
//!   every write of the client.
//!
//! What a server does with the serial afterwards is its own (`SoaSerial::Unknown`): a server that
//! advances the serial of a zone it changes may give the update's SOA another serial than the one
//! sent; the layer's read after the write compares only the fields the update named.

use crate::error::Error;
use crate::name::DomainName;
use crate::record::{RecordData, RecordType, RrsetTtl, Soa, SoaFields};
use crate::redact::Detail;
use crate::soa::SoaBackend;

use super::client::Rfc2136;
use super::records::owned;
use super::txt::rcode_error;
use super::wire::{Builder, TYPE_SOA, rcode};

/// The SOA RR as read: what the write names in its prerequisite.
#[derive(Clone, Debug)]
pub(crate) struct SoaRead {
    /// The RDATA as the server sent it, uncompressed.
    rdata: Vec<u8>,
}

fn protocol(text: &'static str) -> Error {
    Error::Protocol {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

impl SoaBackend for Rfc2136 {
    type SoaContext = SoaRead;

    async fn read_soa(&self, zone: &DomainName) -> Result<(SoaFields, SoaRead), Error> {
        let request = Builder::query(zone, TYPE_SOA).finish()?;
        let answer = self.transport.exchange(&request, "query").await?;
        match answer.rcode() {
            rcode::NOERROR | rcode::NXDOMAIN => {}
            rcode::REFUSED => {
                return Err(Error::Forbidden {
                    detail: Detail::constant(
                        "the server refused the query (REFUSED): the SOA operations need a key \
                         that may query the zone",
                    ),
                    maybe_applied: false,
                });
            }
            rcode::NOTAUTH => return Err(Error::zone_not_found(zone.clone())),
            other => return Err(rcode_error(other)),
        }
        if !answer.response.authoritative() {
            return Err(Error::zone_not_found(zone.clone()));
        }
        let mut records = owned(&answer, &answer.response.answers, zone, TYPE_SOA)?;
        let (rdata, ttl) = match (records.pop(), records.is_empty()) {
            (Some(record), true) => record,
            (None, _) => {
                return Err(protocol(
                    "the server answered no SOA record at the zone's name: it is not the apex of \
                     a zone the server serves",
                ));
            }
            (Some(_), false) => {
                return Err(protocol("the server answered more than one SOA record"));
            }
        };
        let soa = RecordData::from_wire(RecordType::SOA, &rdata)
            .and_then(|data| Soa::from_data(&data))
            .map_err(|_| protocol("the server answered an SOA record that does not parse"))?;
        Ok((
            SoaFields::of(&soa, Some(RrsetTtl::Explicit(ttl))),
            SoaRead { rdata },
        ))
    }

    async fn write_soa(
        &self,
        zone: &DomainName,
        context: &SoaRead,
        current: &SoaFields,
        target: &SoaFields,
        update: &SoaFields,
    ) -> Result<(), Error> {
        // The serial named, else the serial as read plus one: a server ignores an SOA whose
        // serial is not greater (RFC 2136 section 3.4.2.2), and plus one in serial-number
        // arithmetic is always greater (RFC 1982 section 3.1).
        let serial = match update.serial {
            Some(serial) => serial,
            None => current
                .serial
                .ok_or_else(|| protocol("the SOA as read has no serial"))?
                .wrapping_add(1),
        };
        let soa = SoaFields {
            serial: Some(serial),
            ..target.clone()
        }
        .soa()
        .ok_or_else(|| protocol("the SOA as read lacks a field"))?;
        let ttl = match target.ttl.or(current.ttl) {
            Some(RrsetTtl::Explicit(ttl)) => ttl.as_secs(),
            // The read gives the TTL of the RR as a number; the layer refuses an update of the
            // provider's default.
            Some(RrsetTtl::ProviderDefault) | None => {
                return Err(protocol("the SOA as read has no TTL"));
            }
        };
        let rdata = soa
            .to_data()
            .and_then(|data| data.to_wire(RecordType::SOA))
            .map_err(|_| protocol("the SOA record has no wire form"))?;
        let mut message = Builder::update(zone);
        message.prereq_rr(zone, TYPE_SOA, &context.rdata)?;
        message.add(zone, TYPE_SOA, ttl, &rdata)?;
        self.send_update(zone, zone, message, false).await
    }
}
