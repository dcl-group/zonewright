//! The rrset primitives both layers build on: read one rrset by name and type, create it,
//! replace its records and TTL, delete it. `txt.rs` (the TXT value layer) and `records.rs` (the
//! record layer) call these with the API's type name; the rules for each answer live here once.
//!
//! - read: `GET …/rrsets/{subname}/{type}/`. A `404` answers a missing rrset and a domain the
//!   account does not own alike, so the domain is then read: a missing one is
//!   `Error::ZoneNotFound`.
//! - create: `POST …/rrsets/`, sent once. The API answers a create of an rrset that exists with
//!   `400`, which it also answers for invalid content, so any refusal is followed by a new read:
//!   an rrset found there now was created by someone else after the operation's read, nothing of
//!   it was overwritten, and the result is `Error::Conflict` (design section 3.5); otherwise the
//!   refusal is the error, with the provider's message.
//! - change: `PATCH …/rrsets/{subname}/{type}/` with the whole record list and the TTL, sent
//!   once. A `404` means the rrset or the domain went away after the read: `Error::Conflict`,
//!   nothing written.
//! - delete: `DELETE …/rrsets/{subname}/{type}/`, sent once; `204` also for an rrset that is not
//!   there. A `404` can only be the domain; a new read then reports it.
//!
//! Writes to one domain are paced (`min_write_interval_ms`). A write that waits at the pacing
//! reads the rrset again after the wait and is sent only when it is as the operation read it
//! (absent, for a create); otherwise the result is `Error::Conflict`, nothing written
//! (`Api::pace`).
//!
//! The zone name is the key of every path, so there are no zone identifiers to cache and none
//! to go stale.

use crate::error::Error;
use crate::name::DomainName;
use crate::redact::Detail;

use super::api::{Rrset, Written};
use super::client::Desec;

impl Desec {
    /// The rrset of `name` and `rtype` (the API's spelling), or `None`; a domain the account
    /// does not own is `Error::ZoneNotFound`.
    pub(super) async fn read_rrset(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: &str,
    ) -> Result<Option<Rrset>, Error> {
        if let Some(rrset) = self.api.rrset(zone, name, rtype).await? {
            return Ok(Some(rrset));
        }
        match self.api.zone(zone).await? {
            Some(_) => Ok(None),
            None => Err(Error::zone_not_found(zone.clone())),
        }
    }

    /// Creates the rrset. When the read after a refusal fails, its error is returned in place
    /// of the refusal: the state is then unknown, which is what the read's error says.
    pub(super) async fn create_rrset(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: &str,
        records: &[String],
        ttl: u32,
    ) -> Result<(), Error> {
        check_size(records)?;
        let refusal = match self.api.create(zone, name, rtype, ttl, records).await? {
            Written::Done => return Ok(()),
            Written::NotFound => return Err(vanished()),
            Written::Refused(e) => e,
        };
        match self.read_rrset(zone, name, rtype).await? {
            Some(_) => Err(Error::Conflict {
                detail: Detail::constant(
                    "an rrset of this name and type was created between the read and the write",
                ),
                maybe_applied: false,
            }),
            None => Err(refusal),
        }
    }

    /// Replaces the records and the TTL of the rrset.
    pub(super) async fn replace_rrset(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: &str,
        prior: &Rrset,
        records: &[String],
        ttl: u32,
    ) -> Result<(), Error> {
        check_size(records)?;
        match self
            .api
            .change(zone, name, rtype, prior, ttl, records)
            .await?
        {
            Written::Done => Ok(()),
            Written::NotFound => Err(vanished()),
            Written::Refused(e) => Err(e),
        }
    }

    /// Deletes the rrset. A `404` is followed by a new read, which reports a domain that went
    /// away; should the rrset be found there after all, its values are still published
    /// (`Error::Conflict`).
    pub(super) async fn delete_rrset(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: &str,
        prior: &Rrset,
    ) -> Result<(), Error> {
        match self.api.delete(zone, name, rtype, prior).await? {
            Written::Done => Ok(()),
            Written::NotFound => match self.read_rrset(zone, name, rtype).await? {
                None => Ok(()),
                Some(_) => Err(Error::Conflict {
                    detail: Detail::constant(
                        "the rrset was found again after its delete was answered \
                         \"not found\"; it changed between the read and the delete",
                    ),
                    maybe_applied: false,
                }),
            },
            Written::Refused(e) => Err(e),
        }
    }
}

/// Longest JSON encoding of the `records` array the API accepts, in characters.
// Source: RRsets, field `records`: "the maximum length of the array is 64,000 (after JSON
// encoding)". Counted here as the length of the compact encoding `serde_json` produces, which
// is what the client sends. The server's own encoder is not documented, so the count is a lower
// bound: a list just under it can still be refused by the API, with nothing written. Whether the
// API counts characters or bytes is not documented either; for a value this client adds the two
// agree, because canonical text is ASCII (design section 4.1), and the difference can arise only
// for a kept record that the API returned with non-ASCII content (design section 13.4, open point
// 33).
const MAX_ENCODED_RECORDS: usize = 64_000;

/// Refuses a record list the API would refuse for its size, before the write.
fn check_size(records: &[String]) -> Result<(), Error> {
    let encoded = serde_json::to_string(records).map_or(usize::MAX, |text| text.chars().count());
    if encoded > MAX_ENCODED_RECORDS {
        return Err(Error::InvalidInput {
            detail: Detail::constant(
                "the records of a deSEC rrset are limited to 64,000 characters after JSON encoding",
            ),
            code: None,
            maybe_applied: false,
        });
    }
    Ok(())
}

/// A write addressed a domain or an rrset that no longer exists: it changed after the read, and
/// nothing was written.
fn vanished() -> Error {
    Error::Conflict {
        detail: Detail::constant(
            "the zone or the rrset was removed between the read and the write",
        ),
        maybe_applied: false,
    }
}
