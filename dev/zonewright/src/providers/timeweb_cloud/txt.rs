//! TXT value operations: the `PerRecord` shape of the value layer over the record API.
//!
//! Every TXT value is a record of its own with an identifier, so a request names only our
//! record and a foreign value cannot be part of it (`ValueGuarantee::PerValue`). The value
//! layer takes the per-name lock, reads and decides; this file maps its calls onto the API. All
//! three calls are addressed to the owner name itself (the zone, or the full name below it):
//!
//! - read: the listings of the zone and of every subdomain the domain's answer states, every
//!   page, each record placed at its owner name as the record-level read and the zone listing
//!   place it (`names.rs`), then the records of type TXT at exactly the requested name. Every
//!   record at the name is seen and no identifier needs to be remembered between operations. A
//!   TXT record whose stated name may be the requested name or another one is refused
//!   (`Error::Protocol`): a value is never taken for ours, nor deleted, on a guess. Observed
//!   against the live API of Timeweb Cloud on 2026-12-06 (`api.rs`): the zone's listing holds
//!   the TXT records of every name of the zone, so the TXT records of a name that is not a
//!   subdomain, as a challenge name is, are read too;
//! - create: `POST /v2/domains/{name}/dns-records`, sent once, with the value and the TTL the
//!   value layer chose (the rrset's as read when the name has TXT records, else the caller's,
//!   else the configured one, else none, so that the provider decides: 600 was observed). A
//!   name whose leftmost label begins with an underscore, as a challenge name does, was observed
//!   to need no subdomain. At another name that is not a subdomain yet the create is answered
//!   `404`; the subdomain is then added, the TXT record the provider puts at a new subdomain is
//!   deleted, and the create is sent once more (`subdomains.rs`). A refusal `409`
//!   `dns_record_exists` (the value exists already, created by another writer after the read)
//!   is followed by a new read: when the value is there now the add is done, otherwise the
//!   refusal is the error;
//! - delete: `DELETE /v2/domains/{name}/dns-records/{id}`. An answer "not found" says that the
//!   record, or the whole domain with it, is gone; a domain deleted and created again could hold
//!   the value under a new identifier, so it counts as done only after a new read finds no record
//!   with the value.
//!
//! TXT dialect (design sections 4.4 and 11.2): read `Auto`, write `Raw`. The create's `value` is
//! described as the record's text, and lego sends the value itself, unquoted
//! (providers/dns/timewebcloud/timewebcloud.go line 115 at commit `012a2c1e01`).
//!
//! # What the API accepts as a value
//!
//! Observed against the live API of Timeweb Cloud on 2026-12-06 (plain `POST`s of TXT records
//! in two probes, the listings afterwards, and queries of the zone's four name servers once all
//! of them had the change):
//!
//! - accepted with `201`: `two words`, `semi;colon`, `v=spf1 include:_spf.example.net ~all`,
//!   and a value of 300 letters. The name servers served `two words` and `lead and trail` as
//!   one string each, and the 300 letters as two strings of 255 and 45; the zone's listing
//!   stated the 300 letters as one `value`;
//! - changed: a value sent as ` lead and trail `, with a space at each end, came back in the
//!   create's answer, was listed and was served as `lead and trail`. The API trims spaces at
//!   the ends;
//! - refused with `400` `validation_error`: `"quoted"`, `in"ner`, `back\slash` and a value of
//!   Cyrillic letters.
//!
//! So the client sends a value that the API was seen to store as it is, and refuses every other
//! ([`sendable`]; the TXT value operations before any request, `set_rrset` after its read and
//! before any write): 1 or more printable ASCII octets (0x20 to 0x7E) without
//! `"` and `\`, with no space at either end (the provider would store another value than the
//! one asked for, and a later removal would not find it) and no two spaces in a row. Observed
//! against the live API of Timeweb Cloud on 2026-12-07 (probe of plain requests, the zone's
//! listing, and every name server once all four had the change): `two  spaces`, `three   spaces`
//! and `a  b  c  d` were accepted with `201` and listed as sent, and every name server served
//! them with each run of spaces as one space (`"two spaces"`). The DNS does not carry the value
//! that was asked for, so the client refuses it. A tab, the octet 0x01 and 0x7f were refused
//! with `400` `validation_error`; values of 255, 256, 512, 1024 and 2048 octets were stored and
//! served as sent, in strings of 255; one of 4096 octets was refused with `400`
//! `validation_error`, and so were values of 2100, 3000, 4000 and 4095 octets (2026-12-07,
//! probe of plain requests). The limit lies between 2049 and 2099 octets; the client sends any
//! length, and a refusal is the API's (`400`, `Error::InvalidInput`), with nothing written.
//!
//! The rule is the same for the TXT value operations and for a TXT value of `set_rrset`;
//! `Capabilities::txt_plain_only` is false. A value longer than 255 octets is sent as one
//! `value` and reads back as the one value it is. A value read from the listing is taken as it is stated, compared and
//! removed like any other.

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::DomainName;
use crate::record::{Txt, TxtDialect};
use crate::redact::Detail;
use crate::values::{PerRecord, PerRecordRead, TxtBase, TxtRecord, WriteTtl};

use super::api::{Deleted, NewRecord, TXT};
use super::client::TimewebCloud;
use super::names::{self, Owner};
use super::records::{ambiguous, api_ttl, read_ttl};

/// How TXT data is read.
const READ: TxtDialect = TxtDialect::Auto;

/// How a value being added is written.
const WRITE: TxtDialect = TxtDialect::Raw;

impl TxtBase for TimewebCloud {
    fn provider(&self) -> ProviderId {
        ProviderId::TimewebCloud
    }

    fn capabilities(&self) -> &Capabilities {
        &super::meta::META.capabilities
    }

    fn locks(&self) -> &NameLocks {
        &self.locks
    }

    fn check_value(&self, value: &Txt) -> Result<(), Error> {
        if sendable(value) {
            return Ok(());
        }
        Err(Error::InvalidInput {
            detail: Detail::constant(
                "the provider stores a TXT value unchanged only when it is printable ASCII \
                 without quotes and backslashes, with no space at either end and no two spaces \
                 in a row",
            ),
            code: None,
            maybe_applied: false,
        })
    }
}

/// Whether the API stores `value` as it is sent (module documentation, "What the API accepts as
/// a value"): at least one octet, all printable ASCII without `"` and `\`, no space at either
/// end and no two spaces in a row.
pub(super) fn sendable(value: &Txt) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|&b| (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\')
        && bytes.first() != Some(&b' ')
        && bytes.last() != Some(&b' ')
        && !bytes.windows(2).any(|pair| pair == b"  ")
}

/// Whether `error` is the provider's answer to a create of a record that exists already:
/// `409` with the code `dns_record_exists` (observed on 2026-12-07, see `create` below).
fn record_exists(error: &Error) -> bool {
    matches!(error, Error::Rejected { status: Some(409), code: Some(code), .. }
        if code.as_str() == "dns_record_exists")
}

impl PerRecord for TimewebCloud {
    /// The record's identifier; the listing's schema allows a record without one, which can be
    /// read but not deleted.
    type Handle = Option<u64>;

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
    ) -> Result<PerRecordRead<Option<u64>>, Error> {
        // The TXT records of every name are in the zone's listing, so the listing of the name
        // itself is not asked for.
        let listings = self.api.zone_listings(zone, None).await?;
        let mut records = Vec::new();
        for placed in names::place(zone, &listings)? {
            if placed.record.rtype != TXT {
                continue;
            }
            if placed.owner.may_be(name) {
                return Err(ambiguous());
            }
            if placed.owner == Owner::At(name.clone()) {
                let record = placed.record;
                records.push(TxtRecord {
                    value: record.value().and_then(|text| READ.read(text)),
                    ttl: read_ttl(record.ttl()),
                    handle: record.id(),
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
        let data = WRITE.write(value).ok_or(Error::InvalidInput {
            detail: Detail::constant("the TXT value cannot be written in this dialect"),
            code: None,
            maybe_applied: false,
        })?;
        // Always a number: the setting where the read stated no TTL for the name's records.
        let ttl = api_ttl(ttl.resolve(self.ttl).or(Some(self.ttl)));
        let record = NewRecord {
            rtype: TXT,
            value: Some(&data),
            ttl,
            ..NewRecord::default()
        };
        match self.create_at(zone, name, &record).await {
            Err(refusal) if record_exists(&refusal) => {
                // Observed against the live API of Timeweb Cloud on 2026-12-07
                // (`live_timeweb_cloud_assumptions`): of two clients of different contexts
                // adding one value at one name at once, one create was answered `201` and the
                // other `409` `dns_record_exists` "Record already exists"; the value was then
                // at the name once. The API refuses a TXT record that exists already, so the
                // value may have been created by another writer after the read: a new read
                // decides. When the value is there the add is done as asked (the value layer
                // reports `Created` or `Appended`, not `AlreadyPresent`); otherwise the
                // refusal stands.
                let PerRecordRead::Records(now) = self.read(zone, name).await? else {
                    return Err(refusal);
                };
                if now.iter().any(|r| r.value.as_ref() == Some(value)) {
                    Ok(())
                } else {
                    Err(refusal)
                }
            }
            outcome => outcome,
        }
    }

    async fn delete(
        &self,
        zone: &DomainName,
        name: &DomainName,
        record: &TxtRecord<Option<u64>>,
    ) -> Result<(), Error> {
        let Some(id) = record.handle else {
            return Err(Error::Protocol {
                detail: Detail::constant(
                    "the provider lists the record without an identifier, so it cannot be deleted",
                ),
                maybe_applied: false,
            });
        };
        if let Deleted::NotFound = self.api.delete_record(name, id).await? {
            // The record is gone, or the domain is and was created again. Only a new read tells
            // them apart.
            let PerRecordRead::Records(now) = self.read(zone, name).await? else {
                return Ok(());
            };
            let still_there = record.value.is_some() && now.iter().any(|r| r.value == record.value);
            if still_there {
                return Err(Error::Conflict {
                    detail: Detail::constant(
                        "the value was found again after its delete was answered \
                         \"not found\"; the domain changed between the read and the delete",
                    ),
                    maybe_applied: false,
                });
            }
        }
        Ok(())
    }
}
