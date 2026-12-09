//! The SOA of a managed zone: the SOA layer (`crate::soa`) over the SOA rrset at the zone's
//! name, read with `resourceRecordSets.list` and written with one `changes.create`, like every
//! other rrset (`rrset.rs`).
//!
//! # Sources
//!
//! The supported record types page (<https://docs.cloud.google.com/dns/docs/records-overview>,
//! read on 2026-12-08), SOA: "An `SOA` record is created for you when you create your managed
//! zone. You can modify the record as needed (for example, you can change the serial number to
//! an arbitrary number to support date-based versioning)", with the fields MNAME, RNAME, SERIAL,
//! REFRESH, RETRY, EXPIRE and MINIMUM. The page does not say which fields beyond the serial can
//! be changed, nor who changes the serial when records change (`SoaSerial::Unknown`). The error
//! messages page (<https://docs.cloud.google.com/dns/docs/error-messages>) names
//! `invalidZoneApex`: "a zone must contain exactly one resource record set of a certain type at
//! the apex", which a change that deletes the SOA as read and adds the new one keeps. The
//! provider's own CLI writes the SOA in that very form: `gcloud dns record-sets transaction`
//! adds to every transaction the deletion of the SOA as read and the addition of the SOA with
//! the serial plus one, unless `--skip-soa-update` is given (the review of 0.5.0, N6), which is
//! the strongest source for the write.
//!
//! In a zone the service signs, an rrset may carry `signatureRrdatas`; the SOA is then treated
//! as every such rrset (`rrset.rs`): its read fails with `Error::Rejected` before any write, so
//! `get_soa` and `update_soa` are refused there. Whether the API returns signatures for a zone it
//! signs itself is not documented (an assumption, conservative).
//!
//! # What is offered
//!
//! `get_soa` reports all seven fields and the TTL of the rrset. `update_soa` changes RNAME, the
//! serial, REFRESH, RETRY, EXPIRE, MINIMUM and the TTL (design section 3.6); MNAME is not
//! documented as changeable and is not offered.
//!
//! # The write
//!
//! One change: the SOA rrset exactly as read in `deletions` ("Must match existing data
//! exactly") and the new one in `additions`, applied atomically (`Preconditions::Atomic`); a
//! refusal that a new read explains by a changed rrset is `Error::Conflict`, and the layer runs
//! the update once more from the read (`rrset.rs`, `settle`). The rrdata carries every field, so
//! the serial is always sent: as read where the update names none. A serial the provider moved
//! after the read makes the deletion fail instead of being set back. The rrdata is the canonical
//! text, the presentation format the API's `rrdatas` follow; one that needs an escape (an RNAME
//! with a dot in its local part) is refused before any request, as every value with an escape
//! is (`records.rs`).

use serde_json::Value;

use crate::error::Error;
use crate::name::DomainName;
use crate::record::{RecordType, RrsetTtl, Soa, SoaFields};
use crate::redact::Detail;
use crate::soa::SoaBackend;

use super::client::GoogleCloud;
use super::records::{read_content, write_content};
use super::rrset::{Snapshot, replaced, rrdatas_of, ttl_of};

/// What the read of the SOA hands to the write.
pub(crate) struct SoaRead {
    /// The managed zone identifier the read used.
    zone_id: String,
    /// The SOA rrset as read, which the change's deletion repeats.
    rrset: Snapshot,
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

impl SoaBackend for GoogleCloud {
    type SoaContext = SoaRead;

    async fn read_soa(&self, zone: &DomainName) -> Result<(SoaFields, SoaRead), Error> {
        let (zone_id, set) = self.read_set(zone, zone, "SOA").await?;
        let Some(set) = set else {
            return Err(protocol("the provider returned no SOA rrset for the zone"));
        };
        let soa = {
            let rrdatas = rrdatas_of(&set)?;
            let [text] = rrdatas.as_slice() else {
                return Err(protocol(
                    "the provider returned an SOA rrset without exactly one record",
                ));
            };
            Soa::from_data(&read_content(zone, RecordType::SOA, text)).map_err(|_| {
                protocol("the provider returned an SOA record the client cannot read")
            })?
        };
        let ttl = ttl_of(&set).and_then(|secs| RrsetTtl::from_secs(secs).ok());
        Ok((
            SoaFields::of(&soa, ttl),
            SoaRead {
                zone_id,
                rrset: Snapshot(set),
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
        // The rrdata carries every field: the serial as read where the update names none (see
        // the module documentation).
        let full = SoaFields {
            serial: target.serial.or(current.serial),
            ..target.clone()
        };
        let data = full
            .soa()
            .ok_or_else(|| protocol("the SOA as read lacks a field the write must carry"))?
            .to_data()
            .map_err(|_| invalid("the SOA fields do not make an SOA record"))?;
        let Some(rrdata) = write_content(RecordType::SOA, &data) else {
            return Err(invalid(
                "the provider's encoding of this SOA record is not established: a name needs \
                 an escape",
            ));
        };
        // A TTL the update names; otherwise the rrset's as read (the layer refuses the
        // provider's default for the SOA).
        let ttl = match target.ttl {
            Some(RrsetTtl::Explicit(ttl)) if target.ttl != current.ttl => Some(ttl.as_secs()),
            _ => None,
        };
        let addition = replaced(&context.rrset, vec![Value::String(rrdata)], ttl);
        let written = self
            .api
            .change(
                &context.zone_id,
                std::slice::from_ref(&context.rrset.0),
                std::slice::from_ref(&addition),
            )
            .await?;
        self.settle(
            zone,
            zone,
            "SOA",
            &context.zone_id,
            Some(&context.rrset),
            written,
            false,
        )
        .await
    }

    fn check_soa(&self, _zone: &DomainName, update: &SoaFields) -> Result<(), Error> {
        if let Some(rname) = &update.rname
            && rname.as_str().contains('\\')
        {
            return Err(invalid(
                "no source shows how Cloud DNS stores an escaped value; an RNAME whose text \
                 needs an escape (a dot in the local part) is not sent",
            ));
        }
        Ok(())
    }
}
