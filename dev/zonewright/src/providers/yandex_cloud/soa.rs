//! The SOA of a zone: the SOA layer (`crate::soa`) over the SOA record set at the zone's name,
//! read with `getRecordSet` and written with one strict `updateRecordSets`, like every other
//! record set (`rrset.rs`, `records.rs`).
//!
//! # Sources
//!
//! The Cloud DNS page on resource records (<https://yandex.cloud/en/docs/dns/concepts/resource-record>,
//! SOA): the SOA record is created with the zone, its data the seven fields in the presentation
//! format (two absolute names and five numbers in the page's example), and the service "does not
//! change the `SERIAL` field value"; "increase the value in this field manually". The page does
//! not say which fields can be changed.
//!
//! Observed against the live API of Yandex Cloud on 2026-12-09 (a probe of plain requests in a
//! throwaway zone created for it and never delegated, whose assigned name servers answered it;
//! the zone was deleted afterwards). A new zone holds one SOA record set with the TTL 3600 and
//! one element of the seven fields. Each step was one `updateRecordSets` with the SOA set as read
//! in `deletions` and the set with one field changed in `additions`, answered `200` with the
//! operation done and no error, read back with `getRecordSet` and asked at both servers:
//!
//! - SERIAL 1 to 2, REFRESH, RETRY, EXPIRE and MINIMUM each to another value, RNAME and MNAME
//!   each to a name below the zone, and the TTL of the set 3600 to 7200: each taken, read back
//!   and served at once. MNAME is writable too, which the design expected it not to be.
//! - SERIAL 2 to 1, a smaller serial, was taken and served: the API does not apply serial-number
//!   arithmetic, so the layer's own check (RFC 1982) is the only guard.
//! - An A record set written below the apex left the serial as it was (read and served): the
//!   provider never moves it (`SoaSerial::Application`), as documented.
//! - An addition of a second SOA set without the deletion of the first was refused, `400`, code
//!   9, "Some of added RecordSets already exist: {name: …; type: SOA}", nothing changed.
//!
//! # What is offered
//!
//! `get_soa` reports the seven fields and the TTL of the set. `update_soa` changes every one of
//! them, the eight seen taken, read back and served.
//!
//! # The write
//!
//! One strict `updateRecordSets`: the SOA set exactly as read in `deletions` and the new one in
//! `additions`, applied together (`Preconditions::Atomic`); a refusal that a new read explains
//! by a changed set is `Error::Conflict`, and the layer runs the update once more from the read
//! (`rrset.rs`, `settle`). That the API refuses a stale deletion ("Deleted record is not found";
//! "Found record with matched type and name but different TTL, value, or description", the
//! `updateRecordSets` reference) was observed for other types on 2026-12-06, not for the SOA. The
//! data element carries every field, so the serial is always sent: as read where the update
//! names none (the provider never moves it, and a serial another writer changed after the read
//! makes the deletion fail instead of being set back). The element is the canonical text, the
//! form of the page's example and of the probe; a name that needs an escape (an RNAME with a dot
//! in its local part) is refused before any request, as no escape inside a name was seen taken
//! (`records.rs`). The set's description and name are sent back as read, and its TTL unless the
//! update names one.

use serde_json::Value;

use crate::error::Error;
use crate::name::DomainName;
use crate::record::{RecordType, RrsetTtl, Soa, SoaFields};
use crate::redact::Detail;
use crate::rrsets::SetTtl;
use crate::soa::SoaBackend;

use super::client::YandexCloud;
use super::records::{read_content, replaced};
use super::rrset::{RecordSet, data_of, ttl_of};

/// What the read of the SOA hands to the write.
pub(crate) struct SoaRead {
    /// The zone identifier the read used.
    zone_id: String,
    /// The SOA record set as read, which the write's deletion repeats.
    set: RecordSet,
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

impl SoaBackend for YandexCloud {
    type SoaContext = SoaRead;

    async fn read_soa(&self, zone: &DomainName) -> Result<(SoaFields, SoaRead), Error> {
        let (zone_id, set) = self.read_set(zone, zone, "SOA").await?;
        let Some(set) = set else {
            return Err(protocol(
                "the provider returned no SOA record set for the zone",
            ));
        };
        let soa = {
            let data = data_of(&set)?;
            let [text] = data.as_slice() else {
                return Err(protocol(
                    "the provider returned an SOA record set without exactly one record",
                ));
            };
            Soa::from_data(&read_content(zone, RecordType::SOA, text)).map_err(|_| {
                protocol("the provider returned an SOA record the client cannot read")
            })?
        };
        // A TTL of 0 is left out of an answer (proto3 JSON, observed on 2026-12-07): `ttl_of`
        // reads it as 0, the TTL the set has.
        let ttl = ttl_of(&set).and_then(|secs| RrsetTtl::from_secs(secs).ok());
        Ok((
            SoaFields::of(&soa, ttl),
            SoaRead {
                zone_id,
                set: RecordSet(set),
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
        // The element carries every field: the serial as read where the update names none (see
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
        if data.as_str().contains('\\') {
            return Err(invalid(
                "the provider's encoding of a name with an escape inside an SOA record is not \
                 established",
            ));
        }
        // A TTL the update names; otherwise the set's as read (the layer refuses the
        // provider's default for the SOA).
        let ttl = match target.ttl {
            Some(ttl @ RrsetTtl::Explicit(_)) if target.ttl != current.ttl => {
                SetTtl::Requested(ttl)
            }
            _ => SetTtl::Existing(current.ttl),
        };
        let addition = replaced(
            &context.set,
            vec![Value::String(data.as_str().to_owned())],
            ttl,
        );
        let written = self
            .api
            .update_record_sets(
                &context.zone_id,
                std::slice::from_ref(&context.set.0),
                std::slice::from_ref(&addition),
            )
            .await?;
        self.settle(
            zone,
            zone,
            "SOA",
            &context.zone_id,
            Some(&context.set),
            written,
            false,
        )
        .await
    }

    /// A name that needs an escape is not sent (module documentation).
    fn check_soa(&self, _zone: &DomainName, update: &SoaFields) -> Result<(), Error> {
        let escaped = |name: Option<&crate::name::TargetName>| {
            name.is_some_and(|name| name.as_str().contains('\\'))
        };
        if escaped(update.mname.as_ref()) || escaped(update.rname.as_ref()) {
            return Err(invalid(
                "no source shows how Yandex Cloud stores a name with an escape inside an SOA \
                 record; an MNAME or RNAME whose text needs one (a dot in the local part of an \
                 RNAME) is not sent",
            ));
        }
        Ok(())
    }
}
