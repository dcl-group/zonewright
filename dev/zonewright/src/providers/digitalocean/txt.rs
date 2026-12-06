//! TXT value operations: the `PerRecord` shape of the value layer over the record API.
//!
//! Every TXT value is a record of its own with an identifier, so a request names only our
//! record and a foreign value cannot be part of it (`ValueGuarantee::PerValue`). The value
//! layer takes the per-name lock, reads and decides; this file maps its calls onto the API:
//!
//! - read: `GET …/records?type=TXT&name=…`, every page, an exact name match on the client's
//!   side, under no cached identifier: the domain's name is the key in every path;
//! - create: `POST …/records`, sent once, with the zone-file name, the value and the TTL the
//!   value layer chose (the rrset's as read when the name has TXT records, else the caller's),
//!   or the configured one when it chose none: for a new name without a requested TTL, and
//!   for a name whose records the read reported without a TTL;
//! - delete: `DELETE …/records/{id}`. An answer "not found" says that the record, or the whole
//!   domain with it, is gone; a domain deleted and created again could hold the value under a
//!   new identifier, so it counts as done only after a new read finds no record with the value.
//!
//! TXT dialect (design sections 4.4 and 11.2): read `Raw`, write `Raw`. lego sends the value
//! itself in `data`, unquoted (providers/dns/digitalocean/digitalocean.go line 129), and the
//! live API was observed on 2026-12-06 to take `data` as the value, quotes included, and to
//! refuse only a backslash (`records.rs`, "TXT"). The value operations send what the record
//! level sends and refuse the rest before any request (`TxtBase::check_value`).

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::DomainName;
use crate::record::{RrsetTtl, Ttl, Txt, TxtDialect};
use crate::redact::Detail;
use crate::values::{PerRecord, PerRecordRead, TxtBase, TxtRecord, WriteTtl};

use super::api::{Extra, NewRecord, TXT, Written, normalize_name};
use super::client::{DigitalOcean, create_ttl};

/// How TXT data is read.
const READ: TxtDialect = super::records::TXT_READ;

/// How a value being added is written.
const WRITE: TxtDialect = super::records::TXT_WRITE;

impl TxtBase for DigitalOcean {
    fn provider(&self) -> ProviderId {
        ProviderId::DigitalOcean
    }

    fn capabilities(&self) -> &Capabilities {
        &super::meta::META.capabilities
    }

    fn locks(&self) -> &NameLocks {
        &self.locks
    }

    fn check_value(&self, value: &Txt) -> Result<(), Error> {
        if super::records::sendable_txt(value) {
            Ok(())
        } else {
            Err(Error::InvalidInput {
                detail: Detail::constant(
                    "the provider takes a TXT value as text and refuses a backslash: the value \
                     must be UTF-8 text without a backslash or a control character, not empty \
                     and without a space at either end",
                ),
                code: None,
                maybe_applied: false,
            })
        }
    }
}

/// The number the value layer chose for the record of a value being added, if it chose one.
fn chosen_ttl(ttl: WriteTtl) -> Option<Ttl> {
    match ttl {
        WriteTtl::New(Some(RrsetTtl::Explicit(ttl)))
        | WriteTtl::Existing(Some(RrsetTtl::Explicit(ttl))) => Some(ttl),
        // A new name without a requested TTL, or a set whose TTL was not reported: no number
        // is chosen, and `create_ttl` sends the client's `ttl` setting.
        WriteTtl::New(None | Some(RrsetTtl::ProviderDefault))
        | WriteTtl::Existing(None | Some(RrsetTtl::ProviderDefault)) => None,
    }
}

impl PerRecord for DigitalOcean {
    /// The record's identifier.
    type Handle = u64;

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
    ) -> Result<PerRecordRead<u64>, Error> {
        let records = self
            .api
            .records(zone, name, TXT)
            .await?
            .into_iter()
            .filter(|record| {
                record.rtype == TXT
                    && record
                        .name
                        .as_deref()
                        .and_then(|stated| normalize_name(stated, zone))
                        .as_ref()
                        == Some(name)
            })
            .map(|record| TxtRecord {
                value: record.data.as_deref().and_then(|data| READ.read(data)),
                ttl: record.ttl.and_then(|secs| RrsetTtl::from_secs(secs).ok()),
                handle: record.id,
            })
            .collect();
        Ok(PerRecordRead::Records(records))
    }

    async fn create(
        &self,
        zone: &DomainName,
        name: &DomainName,
        value: &Txt,
        ttl: WriteTtl,
    ) -> Result<(), Error> {
        let data = WRITE.write(value).ok_or(Error::InvalidInput {
            detail: Detail::constant("the TXT value cannot be written in this dialect"),
            code: None,
            maybe_applied: false,
        })?;
        let record = NewRecord {
            rtype: TXT,
            name: name.as_str(),
            data: &data,
            ttl: Some(create_ttl(chosen_ttl(ttl), self.ttl)),
            extra: Extra::default(),
        };
        match self.api.create_record(zone, &record).await? {
            Written::Done => Ok(()),
            // The domain does not exist (any more): nothing was written.
            Written::NotFound => Err(Error::zone_not_found(zone.clone())),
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

#[cfg(test)]
mod tests {
    use super::{chosen_ttl, create_ttl};
    use crate::record::RrsetTtl;
    use crate::values::WriteTtl;

    /// The client's `ttl` setting in these tests.
    const SETTING: u32 = 77;

    fn sent(ttl: WriteTtl) -> u32 {
        create_ttl(chosen_ttl(ttl), SETTING)
    }

    /// A create always carries a number: the one chosen for the record, and the client's `ttl`
    /// setting where none was chosen, also for a value that joins a set whose TTL the read
    /// did not state (design section 3.6).
    #[test]
    fn every_write_ttl_is_sent_as_a_number() {
        let explicit = Some(RrsetTtl::from_secs(600).unwrap());
        assert_eq!(sent(WriteTtl::New(explicit)), 600);
        assert_eq!(sent(WriteTtl::Existing(explicit)), 600);
        for nothing_chosen in [
            WriteTtl::New(None),
            WriteTtl::New(Some(RrsetTtl::ProviderDefault)),
            WriteTtl::Existing(None),
            WriteTtl::Existing(Some(RrsetTtl::ProviderDefault)),
        ] {
            assert_eq!(sent(nothing_chosen), SETTING, "{nothing_chosen:?}");
        }
    }
}
