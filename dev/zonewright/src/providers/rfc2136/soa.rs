//! `get_soa` and `update_soa`: the SOA layer (`crate::soa`) over a query and DNS UPDATE.
//!
//! - read: a signed QUERY for `zone SOA IN`. The answer must come from an authority for the zone
//!   (the AA bit) and hold exactly one SOA RR owned by the zone's name; its RDATA, compressed names
//!   expanded (RFC 3597 section 4), is the SOA record (RFC 1035 section 3.3.13) and its TTL the TTL
//!   of the SOA rrset (a TTL with the most significant bit set reads as zero, RFC 2181 section 8,
//!   as at the record level). No SOA at the name (a name that is not the apex of a zone the server
//!   serves) is `Error::Protocol`; REFUSED is `Error::Forbidden`, NOTAUTH and an answer without the
//!   AA bit `Error::ZoneNotFound`, as at the record level (`records.rs`).
//! - write (every field of the RR; the TTL of the SOA rrset is not offered, `meta.rs`): one
//!   UPDATE with the prerequisite "RRset exists (value dependent)" naming the SOA RR
//!   as read (RFC 2136 section 2.4.2), then "add to an RRset" of the new SOA RR (2.5.1). A server
//!   replaces the zone's SOA with an added SOA RR whose serial is greater, and ignores one whose
//!   serial is not (section 3.4.2.2, serials compared by RFC 1982), so the new RR carries the
//!   serial the update names, or the serial as read plus one when it names none (design section
//!   3.7). The prerequisite makes the server refuse the update when the SOA changed after the
//!   read (NXRRSET, `Error::Conflict`); the layer then runs the update once more from the read
//!   (`Preconditions::Atomic`). The update is sent exactly once (`Transport::send_once`), as
//!   every write of the client, and never without its prerequisite.
//! - a prerequisite the server fails although its SOA did not change. On NXRRSET the write reads
//!   the SOA again. When it differs, another writer changed it: `Error::Conflict`, and the layer
//!   runs the update once more from a new read. When the RDATA and the TTL are those read before,
//!   the server failed a prerequisite that names the SOA it serves: `Error::Conflict` as well,
//!   with a hint naming the likely causes, and nothing is written (the layer's run from a new read
//!   meets the same refusal). Two such servers were observed on 2026-12-09
//!   (`tests/rfc2136_servers.rs`):
//!   - PowerDNS Authoritative Server 4.9.20 (`pdns-backend-sqlite3` 4.9.20) with its default
//!     settings answers NXRRSET to a value prerequisite naming the SOA it serves once an UPDATE
//!     replaced that SOA, until an update of another record advances the serial (its log says
//!     "Failed PreRequisites check (RRs differ)", and the database holds the replaced SOA with
//!     the trailing dots that a zone file loaded by `pdnsutil` and its own serial increase leave
//!     out). RFC 2136 section 3.2.3 has the prerequisite hold: the RRs are equal. So an
//!     `update_soa` right after another one fails there until a record of the zone changes.
//!   - PowerDNS 4.9.20 with the zone metadata `SOA-EDIT` serves an SOA whose serial differs
//!     from the stored one while the stored serial is below what `SOA-EDIT` computes, and checks
//!     the prerequisite against the stored SOA, so `update_soa` fails there until the two agree
//!     (`INCEPTION-INCREMENT`: the zone as loaded with serial 1, served as `2026120301`, refused;
//!     after a record change moved the stored serial to the date form, served as stored, taken).
//!     BIND with inline signing, which serves the signed zone's serial and applies UPDATE to the
//!     raw zone, is expected to fail it as well (inferred, not run).
//!
//!   The update is not sent again without the prerequisite. Such a resend is conditional on the
//!   serial alone (section 3.4.2.2), which does not protect another writer's SOA: at a server
//!   that serves another SOA than it stores, an SOA another writer stored through UPDATE between
//!   the second read and the resend was overwritten by the resend (observed on 2026-12-09 at
//!   PowerDNS 4.9.20 with `SOA-EDIT` `INCEPTION-INCREMENT` and `INCEPTION-EPOCH`, signed and
//!   unsigned, the client's former sequence sent by `nsupdate`; `pdns_soa_edit` in
//!   `tests/rfc2136_servers.rs` repeats it), and a writer
//!   outside UPDATE (an HTTP API, a zone reload) can store an SOA with the same or a lower serial
//!   at any server. Hard rule 2 and `Preconditions::Atomic` hold only with the prerequisite
//!   (design section 11.3, decision 149).
//!
//! Who moves the serial is the server's (`SoaSerial::Unknown`). BIND 9.20.30 and Knot DNS 3.4.6
//! add one, and PowerDNS 4.9.20 moves it to the date form `YYYYMMDDnn` (its default
//! `SOA-EDIT-DNSUPDATE`), with every update that changes the zone and does not replace the SOA;
//! an update that replaces the SOA keeps the serial it carries; an SOA whose serial is equal or
//! lower is ignored with NOERROR (observed on 2026-12-09). Other servers and other settings may
//! differ. The layer's read after the write compares only the fields the update named.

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
        match self.send_update(zone, zone, message, false).await {
            Err(conflict @ Error::Conflict { .. }) => {
                // NXRRSET, or YXRRSET, which no server was seen to answer here: whether the SOA
                // changed (module documentation). Nothing is sent without the prerequisite.
                let (fields, now) = self.read_soa(zone).await?;
                if now.rdata != context.rdata || fields.ttl != current.ttl {
                    return Err(conflict);
                }
                Err(Error::Conflict {
                    detail: Detail::constant(
                        "the server failed the prerequisite on the SOA as read although a new read \
                         finds it unchanged, and the update is not sent without it; nothing was \
                         written. Likely causes: the server serves another SOA than it stores \
                         (PowerDNS with SOA-EDIT, BIND with inline signing), or it does not match \
                         a prerequisite on an SOA an UPDATE wrote (PowerDNS, until another change \
                         of the zone advances the serial; change a record of the zone first)",
                    ),
                    maybe_applied: false,
                })
            }
            result => result,
        }
    }
}
