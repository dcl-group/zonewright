//! TXT value operations: the `PerRecord` shape of the value layer over the record API.
//!
//! Every TXT value is a record of its own, with an identifier. Adding creates one record and
//! removing deletes the records that hold the value, by identifier, so a request never names a
//! foreign value: `ValueGuarantee::PerValue`. The value layer takes the per-name lock, reads,
//! decides and calls [`PerRecord::create`] or [`PerRecord::delete`]; this file maps those onto
//! the API:
//!
//! - read: `GET …/dns_records?type=TXT&name=`, exact name match, under the zone-ID cache;
//! - create: `POST …/dns_records`, sent once; a refusal is followed by a new read, and our
//!   value found there is `Error::Conflict` (created by another writer meanwhile);
//! - delete: `DELETE …/dns_records/{id}`, by the identifier just read. A `404` is success only
//!   when a new read, under a freshly looked-up zone, no longer finds the value. Observed
//!   against the live API of Cloudflare on 2026-12-06 (`live_cloudflare_assumptions`, two
//!   clients deleting one TXT set at once): the delete of a record the other client had just
//!   deleted was answered `404`, three times, one of them on the transport's second attempt
//!   after a first that got no answer; each time the new read found the value gone and the
//!   operation ended as deleted.
//!
//! Both writes go to the zone identifier the read of the same operation was made under
//! ([`Op`]), not to whatever the cache holds by then: another operation of the client can evict
//! the entry and look the zone up again between this operation's read and its write, and a
//! write under the new identifier would change a zone this operation never read (one deleted
//! and created again). Under the old identifier such a write is refused. A `404` is handled as
//! described above. A `403` is what a records call under an identifier the API does not know
//! was observed to get (`api.rs`, "Zone identifiers"), and also what a token without the
//! permission gets, so it is followed by one lookup of the zone by name (`Cloudflare::settle`):
//! the same identifier again and the refusal stands as `Error::Forbidden`; no zone or another
//! identifier and the write is handled like one answered `404`. Nothing was written either
//! way.
//!
//! TXT dialect (design sections 4.4 and 11.2, and `records.rs`, "TXT content"): a value is
//! written as its canonical text, quoted character-strings with escapes; quoted content is
//! read with the parser and unquoted content without a backslash as the value itself. A value
//! outside what was observed is refused before any request ([`TxtBase::check_value`]).
//!
//! TTL: the API stores a TTL on every record, `1` meaning automatic, which reads as the
//! provider's default (design section 3.6). A record added to an existing set gets the smallest
//! explicit TTL read; when there is none, the set is automatic and the record is created with
//! `1`. A new set asked to have the provider's default is created with `1` as well.

use std::sync::{Mutex, PoisonError};

use crate::error::Error;
use crate::http::{Attempt, ZoneId};
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::DomainName;
use crate::record::{Txt, TxtDialect};
use crate::redact::Detail;
use crate::values::{PerRecord, PerRecordRead, TxtBase, TxtRecord, WriteTtl};

use super::api::{NewRecord, TXT, Written};
use super::client::Cloudflare;
use super::config::TTL_AUTOMATIC;
use super::records::{read_ttl, read_txt, sendable_txt, unsendable_txt, write_ttl};

/// How a value being added is written.
const WRITE: TxtDialect = TxtDialect::Presentation;

/// One TXT value operation: the client, and the zone identifier the operation's read was made
/// under, which its writes go to (see the module documentation). The record level hands the
/// read's identifier to its writes the same way (`records.rs`, the context of a read).
pub(super) struct Op<'a> {
    client: &'a Cloudflare,
    /// The identifier the last read of this operation ended with.
    zone_id: Mutex<Option<String>>,
}

impl<'a> Op<'a> {
    pub(super) fn new(client: &'a Cloudflare) -> Self {
        Op {
            client,
            zone_id: Mutex::new(None),
        }
    }

    /// The zone identifier this operation's read was made under. The value layer reads before
    /// every write, so a write without one is a defect of the caller, reported as an error.
    fn zone_id(&self) -> Result<String, Error> {
        self.zone_id
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or(Error::Protocol {
                detail: Detail::constant("a write was attempted before the zone was read"),
                maybe_applied: false,
            })
    }
}

impl TxtBase for Op<'_> {
    fn provider(&self) -> ProviderId {
        ProviderId::Cloudflare
    }

    fn capabilities(&self) -> &Capabilities {
        &super::meta::META.capabilities
    }

    fn locks(&self) -> &NameLocks {
        &self.client.locks
    }

    fn check_value(&self, value: &Txt) -> Result<(), Error> {
        if sendable_txt(value) {
            Ok(())
        } else {
            Err(unsendable_txt())
        }
    }
}

impl PerRecord for Op<'_> {
    /// The record's identifier.
    type Handle = String;

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
    ) -> Result<PerRecordRead<String>, Error> {
        let client = self.client;
        let (id, records) = client
            .zones
            .read_zone(
                zone,
                || client.resolve_zone(zone),
                |id| client.read_txt(zone, name, id),
            )
            .await?;
        *self.zone_id.lock().unwrap_or_else(PoisonError::into_inner) = Some(id.id);
        Ok(PerRecordRead::Records(records))
    }

    async fn create(
        &self,
        zone: &DomainName,
        name: &DomainName,
        value: &Txt,
        ttl: WriteTtl,
    ) -> Result<(), Error> {
        let content = WRITE.write(value).ok_or(Error::InvalidInput {
            detail: Detail::constant("the TXT value cannot be written in this dialect"),
            code: None,
            maybe_applied: false,
        })?;
        let zone_id = self.zone_id()?;
        let record = NewRecord {
            rtype: TXT,
            name: name.without_dot(),
            content: Some(&content),
            priority: None,
            data: None,
            ttl: self.client.new_ttl(ttl),
            proxied: None,
            private_routing: None,
            settings: None,
        };
        let written = self.client.api.create_record(&zone_id, &record).await;
        match self.client.settle(zone, &zone_id, written).await? {
            Written::Done => Ok(()),
            Written::NotFound => {
                self.client.zones.forget(zone);
                Err(vanished())
            }
            // The API documents no refusal for a record that exists already, and none was
            // observed (in `live_cloudflare_assumptions` of 2026-12-06 the second of two
            // clients adding one value at once read the first one's record before it wrote).
            // So a refused create is followed by a new read (design section 3.5): our value
            // found there now
            // was created by another writer after this operation's read, nothing was written,
            // and the repeat of the operation reports it present. Otherwise, or when the read
            // fails, the refusal is the error. A refusal is a 4xx answer or a 2xx one whose
            // envelope says `success: false` (`Api::written`).
            Written::Refused(
                e @ Error::Rejected {
                    status: Some(200..=499),
                    ..
                },
            ) => match self.read(zone, name).await {
                Ok(PerRecordRead::Records(records))
                    if records.iter().any(|r| r.value.as_ref() == Some(value)) =>
                {
                    Err(Error::Conflict {
                        detail: Detail::constant(
                            "the TXT value was created by another writer between the read \
                                 and the write",
                        ),
                        maybe_applied: false,
                    })
                }
                _ => Err(e),
            },
            Written::Refused(e) => Err(e),
        }
    }

    async fn delete(
        &self,
        zone: &DomainName,
        name: &DomainName,
        record: &TxtRecord<String>,
    ) -> Result<(), Error> {
        let zone_id = self.zone_id()?;
        let written = self
            .client
            .api
            .delete_record(&zone_id, &record.handle)
            .await;
        match self.client.settle(zone, &zone_id, written).await? {
            Written::Done => Ok(()),
            // The record is gone, or the zone identifier is (a zone recreated with the record
            // in it). Only a new read under a freshly looked-up zone tells them apart.
            Written::NotFound => {
                self.client.zones.forget(zone);
                let PerRecordRead::Records(records) = self.read(zone, name).await? else {
                    return Err(vanished());
                };
                match &record.value {
                    Some(value) if records.iter().any(|r| r.value.as_ref() == Some(value)) => {
                        Err(Error::Conflict {
                            detail: Detail::constant(
                                "the TXT value was found again after its delete was answered \
                                 \"not found\"; the zone changed between the read and the delete",
                            ),
                            maybe_applied: false,
                        })
                    }
                    _ => Ok(()),
                }
            }
            Written::Refused(e) => Err(e),
        }
    }
}

impl Cloudflare {
    /// The read phase under the zone cache: the TXT records of `name` in the zone `id`, or
    /// `Stale` when the zone identifier may be stale (see `records.rs`, `fetch`).
    async fn read_txt(
        &self,
        zone: &DomainName,
        name: &DomainName,
        id: ZoneId,
    ) -> Result<Attempt<Vec<TxtRecord<String>>>, Error> {
        Ok(match self.fetch(zone, id, Some(name), Some(TXT)).await? {
            Attempt::Done(records) => Attempt::Done(
                records
                    .into_iter()
                    .map(|r| TxtRecord {
                        // A record without content holds no value this client can match.
                        value: r.content.as_deref().and_then(read_txt),
                        ttl: read_ttl(&r),
                        handle: r.id,
                    })
                    .collect(),
            ),
            Attempt::Stale => Attempt::Stale,
        })
    }

    /// The TTL of a new record: the caller's, else the configured one for a new rrset; the TTL
    /// of the existing set, or automatic when it is automatic or reports none.
    fn new_ttl(&self, ttl: WriteTtl) -> u32 {
        ttl.resolve(self.ttl).map_or(TTL_AUTOMATIC, write_ttl)
    }
}

/// A write addressed a zone that no longer exists: it changed after the read, and nothing was
/// written.
fn vanished() -> Error {
    Error::Conflict {
        detail: Detail::constant("the zone was removed between the read and the write"),
        maybe_applied: false,
    }
}
