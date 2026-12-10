//! The provider trait, write preconditions, outcomes and reports (design section 2.6).

use std::future::Future;
use std::time::Duration;

use crate::bounds::TimeBound;
#[cfg(doc)]
use crate::bounds::{Bound, Unbounded};
use crate::error::{Error, Operation, OperationPart};
use crate::id::ProviderId;
use crate::meta::Capabilities;
use crate::name::DomainName;
use crate::record::{RecordType, RrSet, RrsetTtl, SoaFields, Txt, TxtBoundaries};
use crate::redact::Detail;
use crate::staged::{Resolution, Settled, StagedState};

/// The operations of one provider client.
///
/// [`Provider::id`] and [`Provider::check`] are the only methods without a default body. Every
/// other method has a default that returns [`Error::Unsupported`] for its operation, so a client
/// implements exactly what its [`Capabilities`] announce; the defaults of
/// [`Provider::get_rrset_with`] and [`Provider::list_rrsets_with`] call `get_rrset` and
/// `list_rrsets` for the joined reading and refuse the kept one. Implementations write `async fn`;
/// the declared futures are `Send` by contract. There is no `dyn Provider`: the set of providers is
/// dispatched through [`AnyProvider`](crate::AnyProvider).
///
/// A call through `AnyProvider` or through [`Stoppable`](crate::Stoppable) ends the type of its
/// future at a box; a client called directly has a deep future type, which is `Send`. The
/// compiler's `recursion_limit` (128 by default) bounds two things an application's own future
/// that holds such a call needs: its layout, where going past the limit is a hard error on
/// stable compilers ("queries overflow the depth limit"), and the proof that it is `Send`, where
/// it is today a warning on nightly compilers. Where an application meets either, it calls
/// through `AnyProvider` or boxes the call at its own task boundary (see "Futures" at
/// [`AnyProvider`](crate::AnyProvider)).
///
/// # Dropped calls and writes in flight
///
/// A call is its future: nothing of it runs in the background, and dropping the future stops
/// it at its next await point. What a dropped write did is unknown, as after an error whose
/// [`Error::maybe_applied`] is true: a request already sent can still be carried out by the
/// provider, and where a write completes through a provider-side operation
/// ([`Capabilities::asynchronous`]) that operation goes on without the client. Where
/// [`Capabilities::cancel_safe`] is true, repeating the call converges; where it is false
/// (nic.ru), a call must not be dropped at all.
///
/// A call can be stopped instead of dropped: [`Stoppable`](crate::Stoppable) runs the calls of a
/// client under a [`StopSignal`](crate::StopSignal), and a stopped call ends at a safe point,
/// never while a write is in flight, after it has settled what it staged, with
/// [`Error::Stopped`]. That works at every provider, nic.ru included.
///
/// The crate offers no way to ask whether a write that was dropped, or whose wait expired, is
/// still in flight, and none is planned. A client keeps no record of its calls: the crate
/// persists nothing, a dropped future has no state left to ask, and what the provider is still
/// doing with a request it received is not something every API reports; a second process could
/// not ask the first in any case. An application that needs the answer has two means. It does
/// not drop the call: it runs it in a task of its own and waits for the task, so "still in
/// flight" is "the task has not finished". Or it reads the state: [`Provider::get_rrset`]
/// shows whether the write has taken effect, and repeating the write reads first and sends only
/// what is missing, so a repeat that answers with a "nothing to do" outcome is the
/// confirmation.
///
/// The trait is not sealed: an application can implement it for a test double. Everything an
/// implementation has to return can be built outside the crate through the `new` constructors of
/// the report types and the constructor functions of [`Error`]. Such an implementation emits no
/// operation event (see "Observability" in the crate documentation); the crate's own clients do.
///
/// Every operation that takes a zone and a name checks, before any network request and in this
/// order: that the operation and the record type are supported; that the zone is neither the root
/// nor a wildcard and the type not a meta type; that the name is within the zone; and that the
/// request fits the provider (design section 3.1, `docs/design/03-semantics.md` in the repository).
pub trait Provider: Send + Sync {
    /// The provider this client talks to.
    fn id(&self) -> ProviderId;

    /// What this client can do. The provider's static capabilities.
    fn capabilities(&self) -> &'static Capabilities {
        &self.id().meta().capabilities
    }

    /// The guaranteed upper bounds of the time of a call of `operation` at this client, under a
    /// [`StopSignal`](crate::StopSignal) with the grace period `grace` (design section 3.7):
    /// from the stop to the call's return ([`TimeBound::after_stop`]), and of the whole call
    /// ([`TimeBound::whole_call`], and [`TimeBound::under_deadline`] for a call under a
    /// deadline). Asked before a call, of any client, without naming the provider: "how long
    /// can `add_txt_value` take here after I signal a stop?"
    ///
    /// The figures follow from the crate's own algorithm and the application's settings: the
    /// context's `request_timeout` (and `connect_timeout` for RFC 2136), the client's pacing
    /// interval,
    /// [`ContextOptions::max_concurrent_calls`](crate::ContextOptions::max_concurrent_calls) and
    /// `grace`; not from how fast the provider answers. The nic.ru client uses exact chains
    /// for operations with a known number of requests (design section 3.7). A singleton
    /// replacement can finish a sequence of deletes whose length depends on the zone.
    /// The other clients follow the general formula. A bound that does not follow
    /// from the settings is [`Bound::Unbounded`] with the reason, for example
    /// [`Unbounded::NoConcurrencyCap`] after a stop at a client that paces or exchanges tokens and
    /// settles, while no cap is set.
    ///
    /// The stop-related bounds apply to calls made through [`Stoppable`](crate::Stoppable).
    /// All bounds assume the executor polls the call and any other admitted calls ahead of
    /// it in an uninterruptible wait when they wake. The default, for an
    /// implementation outside the crate, is [`TimeBound::NOT_STATED`]; every client of the crate,
    /// [`AnyProvider`](crate::AnyProvider) and `Stoppable` give their own.
    fn time_bound(&self, operation: Operation, grace: Option<Duration>) -> TimeBound {
        let _ = (operation, grace);
        TimeBound::NOT_STATED
    }

    /// Verifies the credentials and reports, for each zone, whether it is visible and usable.
    ///
    /// `zones` is anything that yields zone names by reference: `[&zone]` for one zone, a slice
    /// or a `&Vec` for several, an empty array to verify the credentials alone.
    ///
    /// An implementation collects `zones` before its first `.await`: the argument is `Send`, but
    /// the iterator it turns into need not be, so that iterator cannot be held across one.
    fn check<'a>(
        &self,
        zones: impl IntoIterator<Item = &'a DomainName> + Send,
    ) -> impl Future<Output = Result<CheckReport, Error>> + Send;

    /// Zones in which these credentials can change records.
    fn list_zones(&self) -> impl Future<Output = Result<Vec<ZoneInfo>, Error>> + Send {
        let provider = self.id();
        async move { Err(Error::unsupported(provider, Operation::ListZones)) }
    }

    /// Every rrset of the zone, of every type the provider reports. TXT rrsets are of the joined
    /// reading ([`TxtBoundaries::Joined`]).
    fn list_rrsets(
        &self,
        zone: &DomainName,
    ) -> impl Future<Output = Result<ZoneListing, Error>> + Send {
        let _ = zone;
        let provider = self.id();
        async move { Err(Error::unsupported(provider, Operation::ListRrsets)) }
    }

    /// `list_rrsets` in the given TXT reading; every TXT rrset of a kept listing is of the kept
    /// reading ([`RrSet::txt_boundaries`]). [`TxtBoundaries::Joined`] is `list_rrsets`.
    /// [`TxtBoundaries::Kept`] is [`Error::Unsupported`] (operation `ListRrsets`, part
    /// [`OperationPart::TxtBoundariesKept`]) before any request where
    /// [`Capabilities::txt_boundaries`] is not
    /// [`TxtBoundarySupport::Kept`](crate::TxtBoundarySupport::Kept).
    ///
    /// The default body calls `list_rrsets` for `Joined` and answers `Kept` with that error.
    fn list_rrsets_with(
        &self,
        zone: &DomainName,
        txt: TxtBoundaries,
    ) -> impl Future<Output = Result<ZoneListing, Error>> + Send {
        async move {
            if txt == TxtBoundaries::Joined {
                self.list_rrsets(zone).await
            } else {
                Err(kept_refused(self, Operation::ListRrsets))
            }
        }
    }

    /// The rrset of `name` and `rtype`, or `None`. For a type the client reads
    /// ([`Capabilities::can_read`]), the same data `list_rrsets` would return for that name and
    /// type. A type outside [`Capabilities::record_types`] is
    /// [`Error::UnsupportedRecordType`] before any request (design section 3.1), although
    /// `list_rrsets` lists such a set; a set the record model cannot hold (two records of a
    /// singleton type), which `list_rrsets` reports in `skipped`, is [`Error::Protocol`].
    fn get_rrset(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> impl Future<Output = Result<Option<RrSet>, Error>> + Send {
        let _ = (zone, name, rtype);
        let provider = self.id();
        async move { Err(Error::unsupported(provider, Operation::GetRrset)) }
    }

    /// `get_rrset` in the given TXT reading. [`TxtBoundaries::Kept`] returns a TXT rrset whose
    /// records are the character-strings the provider stores ([`CharacterStrings`]), of the kept
    /// reading, and is [`Error::Unsupported`] (operation `GetRrset`, part
    /// [`OperationPart::TxtBoundariesKept`]) before any request where
    /// [`Capabilities::txt_boundaries`] is not
    /// [`TxtBoundarySupport::Kept`](crate::TxtBoundarySupport::Kept). For a type other than
    /// TXT, `Kept` reads as `Joined`, which is `get_rrset`.
    ///
    /// The default body calls `get_rrset` for `Joined` and for a type other than TXT, and
    /// answers `Kept` with that error.
    ///
    /// [`CharacterStrings`]: crate::CharacterStrings
    fn get_rrset_with(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        txt: TxtBoundaries,
    ) -> impl Future<Output = Result<Option<RrSet>, Error>> + Send {
        async move {
            if txt.for_type(rtype) == TxtBoundaries::Joined {
                self.get_rrset(zone, name, rtype).await
            } else {
                Err(kept_refused(self, Operation::GetRrset))
            }
        }
    }

    /// Makes the rrset at `rrset.name()` / `rrset.rtype()` equal to `rrset`, if `expect` holds
    /// for the rrset as it is at the provider.
    ///
    /// The reading of TXT data is the reading of `rrset` ([`RrSet::txt_boundaries`]): a set of
    /// the kept reading is written string by string and compared so, and is
    /// [`Error::Unsupported`] (part [`OperationPart::TxtBoundariesKept`]) before any request where
    /// [`Capabilities::txt_boundaries`] is not
    /// [`TxtBoundarySupport::Kept`](crate::TxtBoundarySupport::Kept); an `Expect::Matches` set
    /// of the other reading is `Error::InvalidInput` before any request. A write of the joined
    /// reading never changes the strings of a record the provider holds and the set keeps.
    ///
    /// The NS rrset at the zone apex (`rrset.name()` equal to `zone`) is written only where
    /// [`Capabilities::apex_ns`] allows it, and only under `Expect::Matches`: elsewhere
    /// [`Error::Unsupported`] (part [`OperationPart::ApexNs`]), with `Expect::Any` or
    /// `Expect::Absent` `Error::InvalidInput`, both before any request. The apex NS set says which
    /// servers answer for the zone: a wrong set can make the zone unreachable, and the crate does
    /// not compare it with the delegation in the parent zone. The SOA rrset is never written
    /// here ([`Error::UnsupportedRecordType`]); [`Provider::update_soa`] changes its fields. A
    /// DS rrset ([`Ds`](crate::Ds)) is data of the parent zone, at the name of a delegation: one
    /// at the zone apex is `Error::InvalidInput` before any request.
    ///
    /// `rrset.ttl()` is what the write asks for the TTL: `None` keeps the TTL of an existing
    /// rrset and gives a new one the client's `ttl` setting; `Some(RrsetTtl::Explicit(n))` sets
    /// `n`; `Some(RrsetTtl::ProviderDefault)` gives the rrset the provider's default TTL, and is
    /// `Error::InvalidInput` before any request where [`Capabilities::provider_default_ttl`]
    /// does not allow it (TTL policy: design section 3.6, `docs/design/03-semantics.md` in the
    /// repository). A CNAME at a name that holds other data, or another type at a name that
    /// holds a CNAME (RFC 1034 section 3.6.2), is `Error::InvalidInput` where the client's read
    /// shows it; elsewhere the provider's own answer is returned
    /// (design section 3.4, `docs/design/03-semantics.md` in the repository).
    ///
    /// A member of `rrset` that the provider already holds is not sent anew. That matters for
    /// two kinds of member. A non-canonical one ([`RecordData::is_canonical`] false, from a
    /// listing) is accepted only when the rrset at the provider holds a record with exactly
    /// that text, and that record is then left as the provider has it: untouched where the API
    /// works with individual records, written back as the provider returned it where a write
    /// carries the whole set. A non-canonical member the provider does not hold is
    /// `Error::InvalidInput` after the operation's read and before any write (design section
    /// 4.9, `docs/design/04-normalization.md` in the repository). And a canonical member the
    /// provider holds goes back in the provider's own spelling of it, so a value another writer
    /// stored is not re-encoded by this client. A canonical member the provider does not hold
    /// is a new value: where the client's encoding of it for the provider is not established
    /// (see [`Capabilities::txt_plain_only`] for TXT), the write is `Error::InvalidInput`, also
    /// after the read and before any write.
    ///
    /// [`RecordData::is_canonical`]: crate::RecordData::is_canonical
    ///
    /// Where [`Capabilities::atomic_rrset_write`] is false, replacing an rrset can take several
    /// requests, and [`SetOutcome::Replaced`] then stands for all of them. An error, or dropping
    /// the future, part-way can leave the rrset with a mixture of the old and the new values,
    /// and a name of a single-record type such as CNAME without its record. Repeating the call
    /// reads what is there and sends only the remaining difference (design section 3.2,
    /// `docs/design/03-semantics.md` in the repository, which also names the one client where a
    /// repeat after a dropped future can be refused instead: nic.ru, whose
    /// [`Capabilities::cancel_safe`] is false).
    fn set_rrset(
        &self,
        zone: &DomainName,
        rrset: &RrSet,
        expect: Expect<'_>,
    ) -> impl Future<Output = Result<SetOutcome, Error>> + Send {
        let _ = (zone, rrset, expect);
        let provider = self.id();
        async move { Err(Error::unsupported(provider, Operation::SetRrset)) }
    }

    /// Removes all published values of `name` and `rtype`, if `expect` holds. `Expect::Absent`
    /// is `Error::InvalidInput`. An `Expect::Matches` set of the kept reading compares in that
    /// reading (see [`Provider::set_rrset`]). The NS rrset at the zone apex is never deleted
    /// (`Error::InvalidInput`), and the SOA rrset neither ([`Error::UnsupportedRecordType`]).
    ///
    /// Where [`Capabilities::atomic_rrset_write`] is false, the removal can take several
    /// requests. An error, or dropping the future, part-way can leave some of the values
    /// published; repeating the call removes the rest (design section 3.2,
    /// `docs/design/03-semantics.md` in the repository).
    fn delete_rrset(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        expect: Expect<'_>,
    ) -> impl Future<Output = Result<DeleteOutcome, Error>> + Send {
        let _ = (zone, name, rtype, expect);
        let provider = self.id();
        async move { Err(Error::unsupported(provider, Operation::DeleteRrset)) }
    }

    /// Adds one value to the TXT rrset at `name` without touching its other values.
    /// `ttl` is used only if the rrset has to be created: a number, the provider's default
    /// (`Error::InvalidInput` before any request where [`Capabilities::provider_default_ttl`]
    /// does not allow it), or with `None` the client's `ttl` setting. An existing rrset keeps
    /// its TTL.
    fn add_txt_value(
        &self,
        zone: &DomainName,
        name: &DomainName,
        value: &Txt,
        ttl: Option<RrsetTtl>,
    ) -> impl Future<Output = Result<AddOutcome, Error>> + Send {
        let _ = (zone, name, value, ttl);
        let provider = self.id();
        async move { Err(Error::unsupported(provider, Operation::AddTxtValue)) }
    }

    /// Removes that one value from the TXT rrset at `name` and nothing else. The value is the
    /// joined octets of a record, wherever its strings are cut (design sections 3.5 and 4.4):
    /// every record whose joined value equals `value` is removed, also one another writer stored
    /// in other cuts, which the kept reading tells apart and this call does not.
    fn remove_txt_value(
        &self,
        zone: &DomainName,
        name: &DomainName,
        value: &Txt,
    ) -> impl Future<Output = Result<RemoveOutcome, Error>> + Send {
        let _ = (zone, name, value);
        let provider = self.id();
        async move { Err(Error::unsupported(provider, Operation::RemoveTxtValue)) }
    }

    /// The SOA fields of `zone` as the provider reports them: every field where the SOA is a
    /// record, the fields its zone settings carry where it keeps them so (a field the provider
    /// does not report is `None`). Where [`Capabilities::get_soa`] is false,
    /// [`Error::Unsupported`] before any request. Reads only, takes no lock.
    fn get_soa(&self, zone: &DomainName) -> impl Future<Output = Result<SoaFields, Error>> + Send {
        let _ = zone;
        let provider = self.id();
        async move { Err(Error::unsupported(provider, Operation::GetSoa)) }
    }

    /// Changes the SOA fields `update` names, and nothing else.
    ///
    /// Reads the fields first. When every named field already has the named value, nothing is
    /// written and the result is [`SetOutcome::Unchanged`]. Otherwise the write carries the named
    /// fields and, where the provider's request carries more, every other field as read; then
    /// the fields are read again, and a named field that does not have the named value is
    /// [`Error::Rejected`] with [`Error::maybe_applied`] true and a detail naming the field (a
    /// provider that answers success and keeps another value, as a plan can make it do, is found
    /// so). The result is [`SetOutcome::Replaced`].
    ///
    /// The serial: a named serial must be greater than the serial as read in serial-number
    /// arithmetic (RFC 1982); an equal one is no change of that field; a smaller one (or one
    /// exactly 2^31 away, which RFC 1982 leaves undefined) is `Error::InvalidInput` after the
    /// read and before any write. Where the update names none, what happens to it is
    /// [`Capabilities::soa_serial`].
    ///
    /// Before any request: [`Error::Unsupported`] (operation `UpdateSoa`) where
    /// [`Capabilities::update_soa`] is false; `Error::Unsupported` with
    /// [`OperationPart::SoaField`] for a named field outside [`Capabilities::soa_fields`];
    /// `Error::InvalidInput` for an empty update, a TTL the provider does not accept, a value
    /// outside a bound the provider documents or was seen to enforce, one of two fields that the
    /// provider sets together named alone or with another value than the other (see
    /// [`Capabilities::soa_fields`]), a root or wildcard zone. A field in
    /// [`Capabilities::soa_fields_by_plan`] that the account's plan does not allow is refused by
    /// the provider (`Error::Rejected` with its code) or found by the read after the write.
    /// Serialized with every other write at the zone's own name (the per-name lock of the zone
    /// name); repeating it converges. Under a [`StopSignal`](crate::StopSignal) the call stops at
    /// the safe points of a write (design section 3.9): after the first read and before the
    /// write; the read after the write is a read, and a stop there ends the call with
    /// `maybe_applied` true.
    fn update_soa(
        &self,
        zone: &DomainName,
        update: &SoaFields,
    ) -> impl Future<Output = Result<SetOutcome, Error>> + Send {
        let _ = (zone, update);
        let provider = self.id();
        async move { Err(Error::unsupported(provider, Operation::UpdateSoa)) }
    }

    /// Whether `zone` holds staged, uncommitted changes, and the mark this context holds for
    /// it ([`StagedState`]). Reads only: it settles nothing, takes no lock of the zone, and
    /// may be dropped at any point. Where [`Capabilities::staged_changes`] is false,
    /// [`Error::Unsupported`] before any request.
    ///
    /// For an application that persists its intent before a write: run it at start and
    /// before a write. Staged changes without a mark of this context, after a restart, are
    /// the application's own when its journal says a write in the zone did not finish; they
    /// are resolved with [`Provider::settle_staged`].
    fn staged_state(
        &self,
        zone: &DomainName,
    ) -> impl Future<Output = Result<StagedState, Error>> + Send {
        let _ = zone;
        let provider = self.id();
        async move { Err(Error::unsupported(provider, Operation::StagedState)) }
    }

    /// Declares the staged changes of `zone` the application's own and resolves them as
    /// `resolution` says: rolls them back, commits them, or commits them only if they are
    /// exactly the changes the application expects ([`Resolution`]). Clears this context's
    /// mark of the zone when the zone is left without staged changes. A zone without staged
    /// changes is [`Settled::NothingStaged`]. Where [`Capabilities::staged_changes`] is false,
    /// [`Error::Unsupported`] before any request.
    ///
    /// The call sets no mark and leaves nothing of its own staged: dropped or stopped part-way
    /// (a stop leaves the zone as it was, with `unsettled` false, since the staged changes are
    /// not the call's), it can be repeated, and the repeat reads the zone afresh. A rollback or
    /// commit refused by the provider is [`Error::Rejected`] with the provider's code, and the
    /// staged changes stay. When an attempt ended without a known outcome and the zone still
    /// holds staged changes, a mark this context held for the zone becomes unconfirmed: the
    /// staged changes may now be another writer's, and every operation refuses the zone until
    /// the application calls this again.
    fn settle_staged(
        &self,
        zone: &DomainName,
        resolution: Resolution<'_>,
    ) -> impl Future<Output = Result<Settled, Error>> + Send {
        let _ = (zone, resolution);
        let provider = self.id();
        async move { Err(Error::unsupported(provider, Operation::SettleStaged)) }
    }
}

/// The refusal of the kept reading by a default body: `Unsupported` of `operation`, with the
/// part where the operation itself is offered.
fn kept_refused<P: Provider + ?Sized>(client: &P, operation: Operation) -> Error {
    let part = client
        .capabilities()
        .supports(operation)
        .then_some(OperationPart::TxtBoundariesKept);
    Error::unsupported_for(client.id(), operation, part)
}

/// Precondition of a write, evaluated against the rrset as it is at the provider.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum Expect<'a> {
    /// No precondition: create or replace.
    Any,
    /// The rrset must not exist: create only.
    Absent,
    /// The rrset must have exactly these records and, if the given set states a TTL, that
    /// TTL: `Some(RrsetTtl::Explicit(n))` holds for an rrset that reads with `n`,
    /// `Some(RrsetTtl::ProviderDefault)` for one that has the provider's default, and `None`
    /// for any TTL. The given set must have the name and type the operation is about; anything
    /// else is `Error::InvalidInput` before any request.
    Matches(&'a RrSet),
}

/// The result of a successful `set_rrset`.
///
/// An rrset exists when the provider holds at least one enabled (published) record of the name
/// and type. A set that holds only disabled records, at a provider that has such records,
/// counts as not existing: writing it reports [`SetOutcome::Created`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SetOutcome {
    /// The rrset did not exist and now does.
    Created,
    /// The rrset existed and was changed. Where [`Capabilities::atomic_rrset_write`] is false
    /// the change can have taken several requests.
    Replaced,
    /// The rrset was already as requested; nothing was written.
    Unchanged,
}

/// The result of a successful `delete_rrset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeleteOutcome {
    /// The rrset existed and was removed.
    Deleted,
    /// The rrset did not exist; nothing was written. A set that holds only disabled records
    /// counts as not existing (see [`SetOutcome`]), and those records stay.
    NotPresent,
}

/// The result of a successful `add_txt_value`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddOutcome {
    /// The rrset did not exist and now holds the value.
    Created,
    /// The rrset existed with other values and now also holds the value.
    Appended,
    /// The value was already there; nothing was written.
    AlreadyPresent,
    /// The value was sent and not refused, or the client held back the repeat of a value it had
    /// sent shortly before (acme-dns); the state before and after could not be observed.
    Accepted,
}

/// The result of a successful `remove_txt_value`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RemoveOutcome {
    /// The value was removed; other values remain.
    Removed,
    /// The value was the only one; the rrset no longer exists.
    RrsetDeleted,
    /// The value was not there; nothing was written.
    NotPresent,
    /// The removal was sent and not refused; the state before and after could not be observed.
    Accepted,
}

/// The result of [`Provider::check`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct CheckReport {
    /// The credentials were exercised against the provider and accepted. False when no request
    /// tested them: the provider offers no request that tests credentials without naming a zone
    /// and `zones` was empty, or the provider offers no request that tests credentials without
    /// writing (acme-dns, whose only authenticated request stores a value, so its `check` sends
    /// nothing and always reports false).
    pub credentials_verified: bool,
    /// One entry per requested zone, in the order given.
    pub zones: Vec<ZoneCheck>,
}

impl CheckReport {
    /// A report from its fields.
    #[must_use]
    pub fn new(credentials_verified: bool, zones: Vec<ZoneCheck>) -> CheckReport {
        CheckReport {
            credentials_verified,
            zones,
        }
    }
}

/// The state of one zone in a [`CheckReport`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ZoneCheck {
    /// The zone.
    pub zone: DomainName,
    /// The zone exists at the provider, is visible to these credentials and accepts changes.
    pub found: bool,
    /// Why the zone is not usable, or a warning about a usable one.
    pub detail: Option<Detail>,
}

impl ZoneCheck {
    /// A zone entry from its fields.
    #[must_use]
    pub fn new(zone: DomainName, found: bool, detail: Option<Detail>) -> ZoneCheck {
        ZoneCheck {
            zone,
            found,
            detail,
        }
    }
}

/// A zone returned by [`Provider::list_zones`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ZoneInfo {
    /// The zone name.
    pub name: DomainName,
}

impl ZoneInfo {
    /// A zone entry from its name.
    #[must_use]
    pub fn new(name: DomainName) -> ZoneInfo {
        ZoneInfo { name }
    }
}

/// The result of [`Provider::list_rrsets`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ZoneListing {
    /// Sorted by name, then type.
    pub rrsets: Vec<RrSet>,
    /// What the provider reported for the zone but the model cannot hold. Never silently empty:
    /// every such rrset has an entry.
    pub skipped: Vec<SkippedRrset>,
}

impl ZoneListing {
    /// A listing from its parts. The rrsets are sorted by name, then type.
    #[must_use]
    pub fn new(mut rrsets: Vec<RrSet>, skipped: Vec<SkippedRrset>) -> ZoneListing {
        rrsets.sort_by(|a, b| a.name().cmp(b.name()).then(a.rtype().cmp(&b.rtype())));
        ZoneListing { rrsets, skipped }
    }
}

/// Most characters of a provider's type name a [`SkippedRrset`] keeps.
const TYPE_NAME_MAX_CHARS: usize = 32;

/// An rrset a provider reported that the record model cannot hold.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SkippedRrset {
    /// The owner name. For [`SkipReason::UnsupportedName`], whose owner is not a valid name, the
    /// zone's name: the owner the provider reported is not kept, so several such entries of one
    /// type are equal.
    pub name: DomainName,
    /// The type as the provider spells it, at most 32 characters. Every character outside
    /// printable ASCII (0x21 to 0x7E) is replaced with U+FFFD, so the text holds no control,
    /// whitespace, bidirectional formatting or zero-width character.
    pub type_name: String,
    /// Why it was skipped.
    pub reason: SkipReason,
}

impl SkippedRrset {
    /// An entry from its fields. Every character of `type_name` outside printable ASCII (0x21
    /// to 0x7E) is replaced with U+FFFD, and the result is cut to 32 characters.
    #[must_use]
    pub fn new(name: DomainName, type_name: &str, reason: SkipReason) -> SkippedRrset {
        let type_name = type_name
            .chars()
            // The text comes from a provider's answer and ends up in an application's log or
            // user interface: nothing invisible and nothing that reorders the text around it.
            .map(|c| {
                if c.is_ascii_graphic() {
                    c
                } else {
                    char::REPLACEMENT_CHARACTER
                }
            })
            .take(TYPE_NAME_MAX_CHARS)
            .collect();
        SkippedRrset {
            name,
            type_name,
            reason,
        }
    }
}

/// Why an rrset was skipped in a listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SkipReason {
    /// The type name is neither a registered mnemonic, nor `TYPE<code>`, nor a pseudo-type.
    UnknownType,
    /// Not a plain rrset: an alias to a provider resource, a routing-policy set and the like.
    NotPlainRecords,
    /// The owner name is not a valid `DomainName` (design section 2.1,
    /// `docs/design/02-public-api.md` in the repository). [`SkippedRrset::name`] of such an entry
    /// is the zone's name.
    UnsupportedName,
}

#[cfg(test)]
mod tests {
    use super::{SkipReason, SkippedRrset, ZoneListing};
    use crate::name::DomainName;
    use crate::record::{RecordData, RecordType, RrSet};

    #[test]
    fn skipped_type_name_is_bounded() {
        let name = DomainName::parse("x.example.org").unwrap();
        let s = SkippedRrset::new(
            name,
            &format!("A\nB{}", "Z".repeat(100)),
            SkipReason::UnknownType,
        );
        assert_eq!(s.type_name.chars().count(), 32);
        assert!(s.type_name.starts_with("A\u{FFFD}BZ"));
    }

    #[test]
    fn skipped_type_name_keeps_printable_ascii_only() {
        let skipped = |type_name: &str| {
            let name = DomainName::parse("x.example.org").unwrap();
            SkippedRrset::new(name, type_name, SkipReason::UnknownType).type_name
        };
        // A registered mnemonic, a generic type and a provider's own kind are kept as they are.
        for kept in ["TXT", "TYPE65534", "ALIAS", "x-custom_1.2", "!~"] {
            assert_eq!(skipped(kept), kept);
        }
        // A right-to-left override, a zero-width space, a byte order mark, a no-break space, a
        // space, a tab, a delete character and a letter outside ASCII.
        assert_eq!(skipped("A\u{202E}B"), "A\u{FFFD}B");
        assert_eq!(skipped("A\u{200B}B"), "A\u{FFFD}B");
        assert_eq!(skipped("\u{FEFF}A"), "\u{FFFD}A");
        assert_eq!(skipped("A\u{A0}B"), "A\u{FFFD}B");
        assert_eq!(skipped("A B\tC\u{7F}"), "A\u{FFFD}B\u{FFFD}C\u{FFFD}");
        assert_eq!(skipped("ТХТ"), "\u{FFFD}\u{FFFD}\u{FFFD}");
        // One replacement per character, counted before the cut.
        let long = skipped(&"\u{202E}".repeat(100));
        assert_eq!(long, "\u{FFFD}".repeat(32));
    }

    #[test]
    fn listing_is_sorted() {
        let set = |n: &str, t: RecordType, v: &str| {
            RrSet::new(
                DomainName::parse(n).unwrap(),
                t,
                None,
                [RecordData::parse(t, v).unwrap()],
            )
            .unwrap()
        };
        let listing = ZoneListing::new(
            vec![
                set("b.example.org", RecordType::A, "192.0.2.1"),
                set("a.example.org", RecordType::TXT, "x"),
                set("a.example.org", RecordType::A, "192.0.2.2"),
            ],
            Vec::new(),
        );
        let order: Vec<_> = listing
            .rrsets
            .iter()
            .map(|s| (s.name().as_str().to_owned(), s.rtype()))
            .collect();
        assert_eq!(
            order,
            [
                ("a.example.org.".to_owned(), RecordType::A),
                ("a.example.org.".to_owned(), RecordType::TXT),
                ("b.example.org.".to_owned(), RecordType::A),
            ]
        );
    }
}
