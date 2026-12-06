//! TXT value operations: the `PerRecord` shape of the value layer over the record API.
//!
//! Every TXT value is a record of its own with an identifier, so a request names only our
//! record and a foreign value cannot be part of it (`ValueGuarantee::PerValue`). The value
//! layer takes the per-name lock, reads and decides; this file maps its calls onto the API:
//!
//! - read: `GET …/dns`, every page (the listing has no filter), an exact name and type match
//!   on the client's side, under no cached identifier: the domain's name is the key in every
//!   path. Each stated name is read as relative to the domain (`api::owner`);
//! - create: `POST …/dns`, sent once, with the name relative to the zone, the value and the
//!   TTL the value layer chose (the rrset's as read when the name has TXT records, else the
//!   caller's or the configured one; the API requires a TTL, so the configured one stands in
//!   when the API reported none). A create the API refuses with `400` is followed by a new
//!   read: the API answers a record that exists already exactly as it answers an invalid one,
//!   so the refusal counts as done when the value is at the name (another writer added it
//!   after the read), and is the error otherwise;
//! - delete: `DELETE …/dns/{recordId}`. An answer "not found" says that the record, or the
//!   whole domain with it, is gone; a domain deleted and created again could hold the value
//!   under a new identifier, so it counts as done only after a new read finds no record with
//!   the value.
//!
//! The value is sent as it is, in `text`, as lego sends it (providers/dns/yandex360/yandex360.go
//! lines 127 to 132), and read from the listing's escaped form (`records::read_text`). The
//! value operations accept every value the API was seen to store, list and serve unchanged:
//! spaces inside, semicolons, quotes, backslashes and text outside ASCII among them. A value
//! the API would change, could not state back in its listing, or refuses is refused with
//! `Error::InvalidInput` before any request (`records::unsendable_text` has the list and the
//! observations), for a remove as for an add. A listed text the client cannot decode is a
//! value it does not know: never ours, never removed.
//!
//! The zone's own name is not written by the value operations: lego never writes there
//! (`dns01.ExtractSubDomain`, challenge/dns01/domain.go lines 15 to 17, refuses a name equal to
//! the zone, and providers/dns/yandex360/yandex360.go lines 120 to 123 stop on that error), and
//! no create at the domain itself was observed at the live API, whose listing states the
//! records there as `@`. An add at the apex is refused with `Error::InvalidInput` before any
//! request (design section 3.1, check 4); a value found there can still be removed, by its
//! identifier. (The record level writes the apex as `@`, the spelling of the listing and of the
//! console's help page, see `api::write_name`.)

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::DomainName;
use crate::record::{RrsetTtl, Txt};
use crate::redact::Detail;
use crate::values::{PerRecord, PerRecordRead, TxtBase, TxtRecord, WriteTtl};

use serde_json::Value;

use super::api::{Created, Fields, NewRecord, TXT, Written, is_owner};
use super::client::Yandex360;
use super::records::{read_text, unsendable_text};

impl TxtBase for Yandex360 {
    fn provider(&self) -> ProviderId {
        ProviderId::Yandex360
    }

    fn capabilities(&self) -> &Capabilities {
        &super::meta::META.capabilities
    }

    fn locks(&self) -> &NameLocks {
        &self.locks
    }

    /// Refuses a value the API would not store, list and serve as given
    /// (`records::unsendable_text`).
    fn check_value(&self, value: &Txt) -> Result<(), Error> {
        match unsendable_text(value) {
            None => Ok(()),
            Some(reason) => Err(Error::InvalidInput {
                detail: Detail::constant(reason),
                code: None,
                maybe_applied: false,
            }),
        }
    }
}

impl PerRecord for Yandex360 {
    /// The record's identifier.
    type Handle = u64;

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
    ) -> Result<PerRecordRead<u64>, Error> {
        let all = self.api.records(zone).await?;
        let mut records = Vec::new();
        for record in all {
            if record.rtype.eq_ignore_ascii_case(TXT) && is_owner(&record.name, zone, name) {
                records.push(TxtRecord {
                    // `None` for a text that is not in the listing's escaped form: a value
                    // the client does not know.
                    value: record.text().and_then(read_text),
                    ttl: record.ttl.and_then(|secs| RrsetTtl::from_secs(secs).ok()),
                    handle: record.record_id,
                });
            }
        }
        Ok(PerRecordRead::Records(records))
    }

    async fn create(
        &self,
        zone: &DomainName,
        name: &DomainName,
        value: &Txt,
        ttl: WriteTtl,
    ) -> Result<(), Error> {
        let relative = match name.relative_to(zone) {
            Some(relative) if !relative.is_empty() => relative,
            // Refused before any request by `add_txt_value`; kept here so that no path can
            // send an invented name.
            Some(_) => return Err(apex_not_written()),
            None => return Err(Error::name_outside_zone(name.clone(), zone.clone())),
        };
        // Refused before any request by the value layer (`check_value`); kept here so that no
        // path can send a value the API would change.
        let text = match (unsendable_text(value), value.as_str()) {
            (None, Some(text)) => text.to_owned(),
            (reason, _) => {
                return Err(Error::InvalidInput {
                    detail: Detail::constant(
                        reason.unwrap_or("the TXT value cannot be sent as text"),
                    ),
                    code: None,
                    maybe_applied: false,
                });
            }
        };
        let ttl = match ttl {
            WriteTtl::New(Some(RrsetTtl::Explicit(ttl)))
            | WriteTtl::Existing(Some(RrsetTtl::Explicit(ttl))) => ttl.as_secs(),
            // The API requires a TTL: with none reported, the configured one is sent.
            WriteTtl::New(None | Some(RrsetTtl::ProviderDefault))
            | WriteTtl::Existing(None | Some(RrsetTtl::ProviderDefault)) => self.ttl,
        };
        let record = NewRecord {
            rtype: TXT,
            name: relative,
            ttl,
            fields: Fields {
                text: Some(Value::String(text)),
                ..Fields::default()
            },
        };
        match self.api.create_record(zone, &record).await? {
            Created::Done => Ok(()),
            // The domain does not exist (any more): nothing was written.
            Created::NotFound => Err(Error::zone_not_found(zone.clone())),
            // Refused: because the record is invalid, or because it exists (the answer is the
            // same). The layer read the name before this create and did not find the value,
            // so it exists only if another writer added it since; a new read tells.
            Created::Refused(refusal) => match self.read(zone, name).await {
                Ok(PerRecordRead::Records(now))
                    if now.iter().any(|r| r.value.as_ref() == Some(value)) =>
                {
                    Ok(())
                }
                _ => Err(refusal),
            },
        }
    }

    async fn delete(
        &self,
        zone: &DomainName,
        name: &DomainName,
        record: &TxtRecord<u64>,
    ) -> Result<(), Error> {
        match self.api.delete_record(zone, record.handle).await? {
            Written::Done => Ok(()),
            Written::NotFound => {
                // The record is gone, or the domain is and was created again. Only a new read
                // tells them apart.
                let PerRecordRead::Records(now) = self.read(zone, name).await? else {
                    return Ok(());
                };
                let still_there = now.iter().any(|r| r.value == record.value);
                if still_there && record.value.is_some() {
                    Err(Error::Conflict {
                        detail: Detail::constant(
                            "the value was found again after its delete was answered \
                             \"not found\"; the domain changed between the read and the delete",
                        ),
                        maybe_applied: false,
                    })
                } else {
                    Ok(())
                }
            }
        }
    }
}

/// The refusal of an add at the zone's own name.
pub(super) fn apex_not_written() -> Error {
    Error::InvalidInput {
        detail: Detail::constant(
            "a TXT value at the name of the zone itself is not written at this provider: no \
             source shows a create there; only names below the zone are written",
        ),
        code: None,
        maybe_applied: false,
    }
}
