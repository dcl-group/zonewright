//! TXT value operations: the `PerRecord` shape of the value layer over the record API, inside
//! the zone protocol that staged changes require.
//!
//! Every TXT value is a record of its own, with an identifier. Adding stages one record and
//! removing stages the deletion of the records that hold the value, by identifier, so a request
//! never names a foreign value: `ValueGuarantee::PerValue`. A staged change is published only by
//! a commit, and a commit publishes every staged change of the zone, whoever made it. The client
//! therefore follows design section 11.3:
//!
//! - (a) a lock per zone, held in the [`Context`](crate::Context) for the whole read, edit and
//!   commit, taken after the per-name lock (design section 3.3);
//! - (b) a zone that has staged changes this process did not make is refused with
//!   `Error::Rejected`, and nothing is committed;
//! - (c) the zone is marked "may have our staged changes" in the context before an edit is
//!   sent, and the mark is cleared after a successful commit. The mark is confirmed only when a
//!   commit (or a rollback) failed and a listing made right after it still showed staged
//!   changes (see `Mark`); a zone with staged changes and a confirmed mark is committed before
//!   the operation goes on, which finishes an earlier operation whose commit failed (or rolled
//!   back, when the mark was left by a record-level operation that did not finish, see
//!   `records.rs`). A zone with staged changes and an unconfirmed mark (an operation dropped
//!   while a request was in flight, or one whose settling listing failed) is refused like one
//!   with foreign changes: whether the staged changes are ours is unknown. A zone found without
//!   staged changes has its mark cleared, confirmed or not: nothing of ours can be pending
//!   there, and a stale mark must not later make a foreign edit look like ours;
//! - (d) the commit is tried up to three times; if all fail, `Error::Transient`. A commit the
//!   provider answers with a stated refusal of what is staged is not repeated: the client rolls
//!   its staged change back and returns the refusal, or, when the staged changes may not be its
//!   own, leaves them and says so (`Nicru::commit_own`).
//!
//! The value layer takes the per-name lock and then calls [`PerRecord::read`] and the writes of
//! one operation on an [`Op`], which exists for that one operation: it takes the zone lock in
//! its read and holds it until the operation ends, so the read, the edits and the commits of the
//! operation are one critical section in the zone.
//!
//! - read: `GET /zones` (staged changes of the zone, its service; leftovers of this process
//!   settled by `Nicru::settle_leftovers`), then `GET …/records`, exact name match;
//! - create: mark, `PUT …/records` (sent once), commit;
//! - delete: mark, `DELETE …/records/{id}` (sent once), commit;
//! - a failed edit clears the mark at once when it was certainly refused, and otherwise lists
//!   the zone again: no staged changes clears the mark, staged changes are this edit and are
//!   committed (`Nicru::settle_failed_edit`);
//! - under a [`StopSignal`](crate::StopSignal), everything from the mark to the end of the
//!   commit is a settling section (design section 3.9): a stop is observed before the mark,
//!   at the safe points of the value layer, and inside the section only once its grace period
//!   has passed.
//!
//! TXT dialect (design sections 4.4 and 11.2): read `Raw`, write `Raw`. The API takes the text of
//! each `string` element literally as one character-string (observed against the live API of
//! nic.ru on 2026-12-07; `records.rs`, note 3, has the list). A value is written as the record
//! level writes it (`records::txt_strings`): its text, XML-escaped, in strings of at most 255
//! octets, so what one level writes reads back as the same value at both. A value that cannot be
//! written so (empty, longer than 32000 octets, a space at the end, two spaces in a row, octets
//! that are not valid UTF-8, C0 control characters or DEL) is refused before any request ([`TxtBase::check_value`]), which is why
//! `Capabilities::txt_plain_only` is false.
//!
//! TTL: the API stores a TTL on every record; one without `<ttl>` has the zone's default and
//! reads as the provider's default. A record added to an existing set gets the smallest
//! explicit TTL read; when the set has none, none is sent and the zone's default applies. A new
//! set asked to have the provider's default is staged without `<ttl>` as well.

use std::sync::{Mutex, PoisonError};

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::{NameGuard, NameLocks};
use crate::meta::Capabilities;
use crate::name::DomainName;
use crate::record::{Txt, TxtDialect};
use crate::redact::Detail;
use crate::stop;
use crate::values::{PerRecord, PerRecordRead, TxtBase, TxtRecord, WriteTtl};

use super::api::{Content, TXT};
use super::client::{Commit, Nicru, foreign};
use super::records::{api_ttl, read_ttl, txt_strings, unwritable_txt};

/// How TXT text is read.
const READ: TxtDialect = TxtDialect::Raw;

/// Why a zone with foreign staged changes is refused.
pub(super) const FOREIGN_CHANGES: &str = "the zone has staged changes that this client did not \
     make; a commit would publish them, so nothing is changed until they are committed or rolled \
     back";

/// One TXT value operation: the client, the zone lock once the read has taken it, and the
/// zone's service as the read found it.
pub(super) struct Op<'a> {
    client: &'a Nicru,
    zone_guard: Mutex<Option<NameGuard>>,
    service: Mutex<Option<String>>,
}

impl<'a> Op<'a> {
    /// A new operation of `client`.
    pub(super) fn new(client: &'a Nicru) -> Op<'a> {
        Op {
            client,
            zone_guard: Mutex::new(None),
            service: Mutex::new(None),
        }
    }

    /// Takes the zone lock unless this operation holds it already. The wait is a safe point
    /// (design section 3.9).
    async fn lock_zone(&self, zone: &DomainName) -> Result<(), Error> {
        if self.holds_zone() {
            return Ok(());
        }
        let guard = self.client.state().zone_locks.lock(zone).await?;
        *self
            .zone_guard
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(guard);
        Ok(())
    }

    fn holds_zone(&self) -> bool {
        self.zone_guard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// The zone's service, as this operation's read found it.
    fn service(&self) -> Result<String, Error> {
        self.service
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
        ProviderId::Nicru
    }

    fn capabilities(&self) -> &Capabilities {
        &super::meta::META.capabilities
    }

    fn locks(&self) -> &NameLocks {
        &self.client.locks
    }

    fn check_value(&self, value: &Txt) -> Result<(), Error> {
        txt_strings(value).map(|_| ()).ok_or_else(unwritable_txt)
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
        self.lock_zone(zone).await?;
        let target = self.client.resolve_zone(zone).await?;
        // Refuses foreign staged changes, and finishes (commits) or discards (rolls back) our
        // own from an earlier operation that failed or was dropped before its end (design
        // section 11.3, points b and c).
        self.client.settle_leftovers(zone, &target, false).await?;
        *self.service.lock().unwrap_or_else(PoisonError::into_inner) = Some(target.service.clone());
        let listing = self.client.api.records(&target.service, zone).await?;
        if listing.has_changes == Some(true) {
            // Staged after the zone lookup: not by this process, which holds the zone lock and
            // has settled its own.
            return Err(foreign(FOREIGN_CHANGES));
        }
        super::client::remember_published(&listing);
        let records = listing
            .records
            .into_iter()
            .filter(|rr| rr.rtype.eq_ignore_ascii_case(TXT) && rr.owner.as_ref() == Some(name))
            .map(|rr| TxtRecord {
                value: rr.txt.as_deref().and_then(|text| READ.read(text)),
                ttl: read_ttl(rr.ttl),
                handle: rr.id,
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
        let strings = txt_strings(value).ok_or_else(unwritable_txt)?;
        let owner = match name.relative_to(zone) {
            Some("") => "@",
            Some(relative) => relative,
            None => return Err(Error::name_outside_zone(name.clone(), zone.clone())),
        };
        let ttl = api_ttl(ttl.resolve(self.client.ttl));
        let service = self.service()?;
        // From the mark to the end of the commit, a settling section (design section 3.9): a
        // stop after the mark would leave an unconfirmed mark, and the zone refused.
        stop::settling(|| async {
            // Recorded before the edit is sent (design section 3.2), so that an edit whose
            // answer is lost is recognized as ours.
            self.client.mark(zone);
            match self
                .client
                .api
                .add_record(&service, zone, owner, ttl, TXT, Content::Strings(&strings))
                .await
            {
                Ok(()) => self.client.commit_own(zone, &service, Commit::Write).await,
                Err(failed) => {
                    // Even when the staging turns out to have happened and is committed now,
                    // the operation reports the edit's error: the repeat reads the zone and
                    // reports what is there.
                    self.client
                        .settle_failed_edit(zone, &service, failed.refused)
                        .await?;
                    Err(failed.error)
                }
            }
        })
        .await
    }

    async fn delete(
        &self,
        zone: &DomainName,
        _name: &DomainName,
        record: &TxtRecord<String>,
    ) -> Result<(), Error> {
        let service = self.service()?;
        // A settling section, as for `create`.
        stop::settling(|| async {
            self.client.mark(zone);
            match self
                .client
                .api
                .delete_record(&service, zone, &record.handle)
                .await
            {
                Ok(()) => self.client.commit_own(zone, &service, Commit::Write).await,
                Err(failed) => {
                    // Even when the deletion turns out to have been staged and is committed
                    // now, the operation reports the edit's error; its repeat reads the zone.
                    self.client
                        .settle_failed_edit(zone, &service, failed.refused)
                        .await?;
                    Err(failed.error)
                }
            }
        })
        .await
    }
}
