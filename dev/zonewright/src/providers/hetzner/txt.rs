//! TXT value operations: the `ValueCalls` shape of the value layer over the rrset actions.
//!
//! The API's unit is the rrset, and it changes it by value: `add_records` appends the values it
//! is given (creating the rrset when there is none) and `remove_records` removes the values it
//! is given (deleting the rrset when nothing is left). A request therefore names only our value
//! and a foreign value cannot be part of it (`ValueGuarantee::PerValue`). The value layer takes
//! the per-name lock, reads and decides; this file maps its calls onto the API:
//!
//! - read: `GET …/rrsets/{rr_name}/TXT` under the zone-ID cache (`rrset.rs`). The `404` answer
//!   cannot tell a missing rrset from a missing zone: under an identifier resolved in this call
//!   it means the rrset is absent; under a cached one the zone is looked up again and the read
//!   repeated;
//! - add: `add_records` with the value in zone-file text (quoted), sent once, then the action is
//!   waited for. The TTL is the one the value layer chose: the rrset's as read when it exists
//!   (the API refuses another one), else the caller's or the configured one;
//! - remove: `remove_records` with the texts the API returned for the records that hold our
//!   value, each text once, sent once, then the action is waited for. The API identifies a
//!   record by its value within an rrset (the published OpenAPI description,
//!   <https://docs.hetzner.cloud/cloud.spec.json>, `Record`: "The `value` is used to identify the
//!   record in an RRSet"), which suggests that an rrset holds each value once, but `add_records`
//!   only says the records "are appended", so two writers adding one value at once might leave it
//!   twice. Every copy holds our value and is ours to remove: the text is named once, which is how
//!   the API identifies all of them, and a request never names one text twice, which the
//!   reference does not say it accepts. An answer "not found" says that the rrset,
//!   or the zone with it, is gone; the zone may have been deleted and created again with the
//!   value in it, so it counts as done only after a new read under a freshly looked-up zone no
//!   longer finds the value.
//!
//! Both writes go to the zone identifier the read of the same operation was made under
//! ([`Op`]), not to whatever the cache holds by then: another operation of the client can evict
//! the entry and look the zone up again between this operation's read and its write, and a
//! write under the new identifier would change a zone this operation never read (one deleted
//! and created again). Under the old identifier such a write is refused. The reference names
//! no status of their own for a missing zone under the two actions (`201`, `4XX`, `5XX` and
//! the operation-specific `422`); its general table of error codes has `404` `not_found`,
//! "Entity not found". When the refusal is that `404`, each write handles it as described
//! above; any other refusal is returned as it is.
//!
//! TXT dialect (design sections 4.4 and 11.2): read `Auto`, write `Presentation`. The DNS
//! documentation says that a TXT value "has to be quoted", and lego writes `strconv.Quote` of the
//! value (hetznerv1.go:125). Plain values, the only ones the capabilities accept, need no escape.

use std::sync::{Mutex, PoisonError};

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::DomainName;
use crate::record::{Txt, TxtDialect};
use crate::redact::Detail;
use crate::values::{TxtBase, TxtRecord, ValueCalls, WriteTtl};

use super::api::{MAX_RECORDS_PER_CALL, TXT};
use super::client::Hetzner;
use super::rrset::{api_ttl, rr_name, rrset_ttl, vanished};

/// How TXT data is read.
const READ: TxtDialect = TxtDialect::Auto;

/// How a value being added is written.
const WRITE: TxtDialect = TxtDialect::Presentation;

/// One TXT value operation: the client, and the zone identifier the operation's read was made
/// under, which its writes go to (see the module documentation). The record level hands the
/// read's identifier to its writes the same way (`records.rs`, the context of a read).
pub(super) struct Op<'a> {
    client: &'a Hetzner,
    /// The identifier the last read of this operation ended with.
    zone_id: Mutex<Option<String>>,
}

impl<'a> Op<'a> {
    pub(super) fn new(client: &'a Hetzner) -> Self {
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
        ProviderId::Hetzner
    }

    fn capabilities(&self) -> &Capabilities {
        &super::meta::META.capabilities
    }

    fn locks(&self) -> &NameLocks {
        &self.client.locks
    }
}

impl ValueCalls for Op<'_> {
    /// The value exactly as the API returned it.
    type Handle = String;

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
    ) -> Result<Vec<TxtRecord<String>>, Error> {
        let rr = rr_name(zone, name)?;
        let (zone_id, set) = self.client.read_rrset(zone, &rr, TXT).await?;
        *self.zone_id.lock().unwrap_or_else(PoisonError::into_inner) = Some(zone_id);
        let Some(set) = set else {
            return Ok(Vec::new());
        };
        let ttl = rrset_ttl(&set)?;
        Ok(set
            .records
            .into_iter()
            .map(|record| TxtRecord {
                value: READ.read(&record.value),
                ttl,
                handle: record.value,
            })
            .collect())
    }

    async fn add(
        &self,
        zone: &DomainName,
        name: &DomainName,
        value: &Txt,
        ttl: WriteTtl,
    ) -> Result<(), Error> {
        let rr = rr_name(zone, name)?;
        let text = WRITE.write(value).ok_or(Error::InvalidInput {
            detail: Detail::constant("the TXT value cannot be written in this dialect"),
            code: None,
            maybe_applied: false,
        })?;
        // A number is sent as such. The provider's default, requested for a new set or read
        // from an existing one, is sent as no TTL: "If not set, the Zone's Default TTL is used"
        // (`add_zone_rrset_records`), and an existing set without one keeps it.
        let client = self.client;
        let ttl = ttl.resolve(client.ttl).and_then(api_ttl);
        let zone_id = self.zone_id()?;
        match client.api.add_records(&zone_id, &rr, &text, ttl).await? {
            Some(action) => client.api.wait(&client.poller, action).await,
            None => {
                client.zones.forget(zone);
                Err(vanished())
            }
        }
    }

    async fn remove(
        &self,
        zone: &DomainName,
        name: &DomainName,
        records: &[&TxtRecord<String>],
    ) -> Result<(), Error> {
        let rr = rr_name(zone, name)?;
        // The values as the API returned them: it identifies a record by its value.
        // Each text once: copies of our value share it, and the value identifies them all.
        let mut values: Vec<&str> = Vec::with_capacity(records.len());
        for record in records {
            if !values.contains(&record.handle.as_str()) {
                values.push(record.handle.as_str());
            }
        }
        if values.len() > MAX_RECORDS_PER_CALL {
            return Err(Error::Protocol {
                detail: Detail::constant(
                    "the rrset holds more copies of the value than one request can remove",
                ),
                maybe_applied: false,
            });
        }
        let client = self.client;
        let zone_id = self.zone_id()?;
        match client.api.remove_records(&zone_id, &rr, &values).await? {
            Some(action) => client.api.wait(&client.poller, action).await,
            // The rrset is gone, or the zone identifier is (a zone recreated with the value in
            // it). Only a new read under a freshly looked-up zone tells them apart.
            None => {
                client.zones.forget(zone);
                let now = self.read(zone, name).await?;
                let still_there = records.iter().any(|ours| {
                    ours.value.is_some() && now.iter().any(|record| record.value == ours.value)
                });
                if still_there {
                    Err(Error::Conflict {
                        detail: Detail::constant(
                            "the TXT value was found again after its removal was answered \
                             \"not found\"; the zone changed between the read and the write",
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
