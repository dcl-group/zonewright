//! `get_soa` and `update_soa`: the SOA layer (`crate::soa`) over the SOA record set at `@`.
//!
//! Azure DNS keeps the SOA as a record set of the zone: "Record sets of type SOA can be updated
//! but not created (they are created when the DNS zone is created)" (Record Sets - Create Or
//! Update, `recordType`,
//! <https://learn.microsoft.com/en-us/rest/api/dns/record-sets/create-or-update?view=rest-dns-2018-05-01>),
//! with the property `SOARecord` = `{host, email, serialNumber, refreshTime, retryTime,
//! expireTime, minimumTTL}` and the record set's `TTL` (`content.rs`).
//!
//! - read: `GET …/SOA/@` (`rrset.rs`); the object read as SOA data (`content::read`). A zone
//!   without the record set, or a record the client cannot read, is `Error::Protocol`.
//! - write: `PUT …/SOA/@` with `If-Match` the etag read (`rrset.rs`), the record object as read
//!   with the named fields changed, so that a member the client does not know goes back as it
//!   was. The condition makes a change since the read a conflict (`Error::Conflict`; the layer
//!   runs the update once more from the read, `Preconditions::Atomic`), so the serial sent back
//!   when the update names none is the one the record set holds.
//! - fields: "You can modify all properties of the SOA record except for the `host` property"
//!   (DNS zones and records, SOA records,
//!   <https://learn.microsoft.com/en-us/azure/dns/dns-zones-records>): every field but MNAME, and
//!   the TTL. RNAME travels as `email` in the name form the API returns
//!   (`hostmaster.contoso.com`, the reference's example) without the trailing dot; "Azure DNS
//!   doesn't currently support the use of a dot (.) before the '@' in the SOA hostmaster mailbox
//!   entry" (same page), so an RNAME whose first label holds an escaped dot is refused before any
//!   request, and so is one outside the client's rule for names (`content.rs`).
//! - serial: "The zone serial number in the SOA record isn't updated automatically when changes
//!   are made to the records in the zone. It can be updated manually by editing the SOA record"
//!   (same page): `SoaSerial::Application`.

use serde_json::Value;

use crate::error::Error;
use crate::name::DomainName;
use crate::record::{RecordType, RrsetTtl, Soa, SoaFields};
use crate::redact::Detail;
use crate::soa::SoaBackend;

use super::api::RecordSet;
use super::client::AzureDns;
use super::content::{self, protocol};

/// The type and relative name of the SOA record set.
const SOA: &str = "SOA";

impl SoaBackend for AzureDns {
    /// The SOA record set as read: its record object and etag.
    type SoaContext = RecordSet;

    async fn read_soa(&self, zone: &DomainName) -> Result<(SoaFields, RecordSet), Error> {
        let set = self
            .read_record_set(zone, zone, SOA)
            .await?
            .ok_or_else(|| protocol("the provider holds no SOA record set for the zone"))?;
        let records = set.records()?;
        let [item] = records.as_slice() else {
            return Err(protocol(
                "the provider's SOA record set does not hold exactly one record",
            ));
        };
        let soa = Soa::from_data(&content::read(RecordType::SOA, item))
            .map_err(|_| protocol("the provider's SOA record is not in a form the client reads"))?;
        let ttl = set.ttl().and_then(|ttl| RrsetTtl::from_secs(ttl).ok());
        Ok((SoaFields::of(&soa, ttl), set))
    }

    async fn write_soa(
        &self,
        zone: &DomainName,
        context: &RecordSet,
        _current: &SoaFields,
        _target: &SoaFields,
        update: &SoaFields,
    ) -> Result<(), Error> {
        let records = context.records()?;
        let [item] = records.as_slice() else {
            return Err(protocol(
                "the provider's SOA record set does not hold exactly one record",
            ));
        };
        let mut item = item.clone();
        let Value::Object(object) = &mut item else {
            return Err(protocol("the provider's SOA record is not an object"));
        };
        if let Some(rname) = &update.rname {
            let email = content::soa_email(rname.as_str()).ok_or_else(rname_refused)?;
            object.insert("email".to_owned(), Value::from(email));
        }
        for (key, value) in [
            ("serialNumber", update.serial),
            ("refreshTime", update.refresh),
            ("retryTime", update.retry),
            ("expireTime", update.expire),
            ("minimumTTL", update.minimum),
        ] {
            if let Some(value) = value {
                object.insert(key.to_owned(), Value::from(value));
            }
        }
        let ttl = match update.ttl {
            Some(RrsetTtl::Explicit(ttl)) => Some(ttl.as_secs()),
            // The layer refuses the provider's default; any other TTL keeps the one read.
            _ => None,
        };
        self.write_record_set(zone, zone, SOA, Some(context), vec![item], ttl)
            .await
    }

    /// An RNAME the API cannot carry: a dot in the mailbox's local part, or a name outside the
    /// client's rule for names (module documentation).
    fn check_soa(&self, _zone: &DomainName, update: &SoaFields) -> Result<(), Error> {
        match &update.rname {
            Some(rname) if content::soa_email(rname.as_str()).is_none() => Err(rname_refused()),
            _ => Ok(()),
        }
    }
}

fn rname_refused() -> Error {
    Error::InvalidInput {
        detail: Detail::constant(
            "Azure DNS takes the SOA mailbox as a name without escapes and doesn't support a dot \
             before the '@' (an escaped dot in the first label)",
        ),
        code: None,
        maybe_applied: false,
    }
}
