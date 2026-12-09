//! The SOA of a hosted zone: the SOA layer (`crate::soa`) over the SOA record set at the zone's
//! name, read with `ListResourceRecordSets` and written with the same conditional change batch
//! as every other rrset.
//!
//! # Sources
//!
//! Developer Guide, "NS and SOA records that Amazon Route 53 creates for a public hosted zone"
//! (<https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/SOA-NSrecords.html>, read on
//! 2026-12-08): Route 53 creates the SOA record with the hosted zone; its fields are the host
//! that created it ("The Route 53 name server that created the SOA record"), the e-mail address
//! of the administrator, a serial number ("that you can add to whenever you update a record in
//! the hosted zone. Route 53 doesn't change the number on its own"), the refresh, retry and
//! expire times and the minimum TTL; "one option is to change the TTL for the SOA record, the
//! minimum TTL in the SOA record (this value), or both". The SOA is a record set like any other:
//! `ChangeResourceRecordSets` names no exception for it (API reference), and "Supported DNS
//! record types" gives its `Value` as two names and five numbers.
//!
//! # What is offered
//!
//! `get_soa` reports all seven fields and the TTL of the record set. `update_soa` changes RNAME,
//! the serial, REFRESH, RETRY, EXPIRE, MINIMUM and the TTL; MNAME is "the Route 53 name server
//! that created the SOA record" and is not offered (design section 3.6).
//!
//! # The write
//!
//! One change batch: a `DELETE` of the SOA record set exactly as read (its TTL and its value as
//! the API returned them) and a `CREATE` of the new one, so that the write is conditional on the
//! read (`Preconditions::Atomic`); a batch refused while the record set differs from the read is
//! `Error::Conflict` and the layer runs the update once more from the read. The value carries
//! every field, so the serial is always sent: as read where the update names none. That cannot
//! undo an advance made since the read, because Route 53 never advances it itself (above) and any
//! other writer's change makes the `DELETE` fail. Whether the service accepts a `DELETE` of the
//! SOA inside such a batch is not documented either way (design section 3.7): the documentation
//! names no exception, and the first live run decides.
//!
//! RNAME is written as the canonical text of the name; one whose text needs an escape (a dot or
//! another unusual octet in the local part) is refused before any request, since Route 53 writes
//! a backslash as an octal escape and its encoding of such a name is not established (the
//! module documentation of `content.rs`).

use crate::error::Error;
use crate::name::DomainName;
use crate::record::{RecordType, RrsetTtl, Soa, SoaFields};
use crate::redact::Detail;
use crate::soa::SoaBackend;

use super::api::{self, Action, Change, Lookup, Rrset};
use super::client::Route53;
use super::content;
use super::txt::check_batch;

/// What the read of the SOA hands to the write.
pub(crate) struct SoaRead {
    /// The hosted zone ID the read used.
    zone_id: String,
    /// The SOA record set as read, which the write's `DELETE` repeats.
    rrset: Rrset,
}

fn invalid(text: &'static str) -> Error {
    Error::InvalidInput {
        detail: Detail::constant(text),
        code: None,
        maybe_applied: false,
    }
}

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
    type SoaContext = SoaRead;

    async fn read_soa(&self, zone: &DomainName) -> Result<(SoaFields, SoaRead), Error> {
        let (zone_id, lookup) = self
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
        Ok((
            SoaFields::of(&soa, ttl),
            SoaRead {
                zone_id: zone_id.id,
                rrset,
            },
        ))
    }

    async fn write_soa(
        &self,
        zone: &DomainName,
        context: &SoaRead,
        current: &SoaFields,
        target: &SoaFields,
        _update: &SoaFields,
    ) -> Result<(), Error> {
        // The value carries every field: the serial as read where the update names none (see
        // the module documentation).
        let full = SoaFields {
            serial: target.serial.or(current.serial),
            ..target.clone()
        };
        let soa = full
            .soa()
            .ok_or_else(|| protocol("the SOA as read lacks a field the write must carry"))?;
        let data = soa
            .to_data()
            .map_err(|_| invalid("the SOA fields do not make an SOA record"))?;
        let Some(value) = content::encode_soa(&data) else {
            return Err(invalid(
                "the provider's encoding of this SOA record is not established: a name needs \
                 an escape",
            ));
        };
        let ttl = match full.ttl {
            Some(RrsetTtl::Explicit(ttl)) => u64::from(ttl.as_secs()),
            // The layer refuses the provider's default for the SOA; a TTL the read did not
            // state is kept as read.
            _ => context.rrset.ttl,
        };
        let values = vec![value];
        check_batch(&[&context.rrset.values, &values])?;
        let delete = Change {
            action: Action::Delete,
            name: zone,
            rtype: "SOA",
            ttl: context.rrset.ttl,
            values: &context.rrset.values,
        };
        let create = Change {
            action: Action::Create,
            name: zone,
            rtype: "SOA",
            ttl,
            values: &values,
        };
        let outcome = self.api.change(&context.zone_id, &[delete, create]).await?;
        self.settle_set(
            zone,
            zone,
            RecordType::SOA,
            Some(&context.rrset),
            outcome,
            false,
        )
        .await
    }

    fn check_soa(&self, _zone: &DomainName, update: &SoaFields) -> Result<(), Error> {
        if let Some(rname) = &update.rname
            && rname.as_str().contains('\\')
        {
            return Err(invalid(
                "Route 53 writes a backslash as an octal escape; an RNAME whose text needs an \
                 escape (a dot in the local part) is not sent",
            ));
        }
        Ok(())
    }
}
