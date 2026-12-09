//! Staged changes: the state a provider keeps between an edit and the commit that publishes it,
//! and the calls by which an application inspects and resolves it (design section 11.3,
//! `docs/design/11-providers.md` in the repository).
//!
//! Only a provider whose [`Capabilities::staged_changes`](crate::Capabilities::staged_changes) is
//! true stages changes; today that is nic.ru, where every edit is staged and published by a
//! commit that covers the whole zone. Its client records in the [`Context`](crate::Context) which
//! zones may hold staged changes of its own (a *mark*), and that record is lost with the process.
//! An application that persisted its intent before a write can, after a restart, read the zone's
//! state with [`Provider::staged_state`](crate::Provider::staged_state) and resolve it with
//! [`Provider::settle_staged`](crate::Provider::settle_staged).

use crate::name::DomainName;
use crate::record::{RecordData, RecordError, RecordType, RrSet, RrsetTtl, Txt};

/// What is to become of staged changes this context recorded as its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PendingResolution {
    /// They make up a complete change: the next operation in the zone commits them.
    Commit,
    /// They may be part of a change that did not finish, or the provider refused to commit
    /// them: the next operation in the zone rolls them back.
    Rollback,
}

/// The record this [`Context`](crate::Context) holds of a zone in which it may have staged
/// changes (design section 11.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StagedMark {
    /// What the next operation in the zone does with the staged changes, once the mark is
    /// confirmed.
    pub pending: PendingResolution,
    /// A listing made after the last request that could change the staged state showed staged
    /// changes. An unconfirmed mark means that a request of this context that could change the
    /// staged state ended without a known outcome; its client refuses the zone while it has
    /// staged changes.
    pub confirmed: bool,
    /// An attempt to commit or roll back ended without a known outcome before the mark was
    /// confirmed: the staged changes may no longer be this context's alone, and its client
    /// rolls nothing back under the mark. Meaningful only with `confirmed`.
    pub unsure: bool,
}

impl StagedMark {
    /// A mark from its fields, for an implementation of [`Provider`](crate::Provider) outside
    /// the crate (a test double) that returns one in a [`StagedState`].
    ///
    /// ```
    /// use zonewright::{DomainName, PendingResolution, StagedMark, StagedState};
    ///
    /// let zone = DomainName::parse("example.org").unwrap();
    /// let mark = StagedMark::new(PendingResolution::Rollback, true, false);
    /// let state = StagedState::new(zone, true, Some(mark));
    /// assert_eq!(state.mark.map(|mark| mark.pending), Some(PendingResolution::Rollback));
    /// ```
    #[must_use]
    pub fn new(pending: PendingResolution, confirmed: bool, unsure: bool) -> StagedMark {
        StagedMark {
            pending,
            confirmed,
            unsure,
        }
    }
}

/// The staged state of a zone, as [`Provider::staged_state`](crate::Provider::staged_state)
/// read it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StagedState {
    /// The zone.
    pub zone: DomainName,
    /// The provider reports staged changes of the zone that are not committed, whoever made
    /// them.
    pub staged: bool,
    /// The mark this context holds for the zone; `None` when it holds none, which after a
    /// restart is always the case.
    pub mark: Option<StagedMark>,
}

impl StagedState {
    /// A state from its fields.
    #[must_use]
    pub fn new(zone: DomainName, staged: bool, mark: Option<StagedMark>) -> StagedState {
        StagedState { zone, staged, mark }
    }
}

/// What [`Resolution::CommitIf`] expects one rrset to look like once its staged changes are
/// published, relative to the rrset as it is published now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedChange {
    name: DomainName,
    rtype: RecordType,
    kind: ChangeKind,
}

/// The kinds of [`StagedChange`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ChangeKind {
    /// The rrset becomes exactly these records; `ttl` is compared when it is given.
    Becomes {
        records: Vec<RecordData>,
        ttl: Option<RrsetTtl>,
    },
    /// The rrset no longer exists.
    Absent,
    /// The rrset holds what is published and this value.
    AddsValue(RecordData),
    /// The rrset holds what is published without this value.
    RemovesValue(RecordData),
}

impl StagedChange {
    /// The staged change of [`Provider::set_rrset`](crate::Provider::set_rrset) with `rrset`:
    /// the rrset becomes exactly its records, with its TTL when it states one.
    #[must_use]
    pub fn set(rrset: &RrSet) -> StagedChange {
        StagedChange {
            name: rrset.name().clone(),
            rtype: rrset.rtype(),
            kind: ChangeKind::Becomes {
                records: rrset.records().to_vec(),
                ttl: rrset.ttl(),
            },
        }
    }

    /// The staged change of [`Provider::delete_rrset`](crate::Provider::delete_rrset): the rrset
    /// no longer exists.
    #[must_use]
    pub fn delete(name: DomainName, rtype: RecordType) -> StagedChange {
        StagedChange {
            name,
            rtype,
            kind: ChangeKind::Absent,
        }
    }

    /// The staged change of [`Provider::add_txt_value`](crate::Provider::add_txt_value): the
    /// TXT rrset at `name` holds what is published and `value`.
    pub fn add_txt_value(name: DomainName, value: &Txt) -> Result<StagedChange, RecordError> {
        Ok(StagedChange {
            name,
            rtype: RecordType::TXT,
            kind: ChangeKind::AddsValue(value.to_data()?),
        })
    }

    /// The staged change of [`Provider::remove_txt_value`](crate::Provider::remove_txt_value):
    /// the TXT rrset at `name` holds what is published without `value`.
    pub fn remove_txt_value(name: DomainName, value: &Txt) -> Result<StagedChange, RecordError> {
        Ok(StagedChange {
            name,
            rtype: RecordType::TXT,
            kind: ChangeKind::RemovesValue(value.to_data()?),
        })
    }

    /// The owner name of the rrset.
    #[must_use]
    pub fn name(&self) -> &DomainName {
        &self.name
    }

    /// The type of the rrset.
    #[must_use]
    pub fn rtype(&self) -> RecordType {
        self.rtype
    }

    /// What is expected of the rrset.
    // Used by the clients of providers that stage changes: unused in a build without one.
    #[cfg_attr(not(feature = "nicru"), allow(dead_code))]
    pub(crate) fn kind(&self) -> &ChangeKind {
        &self.kind
    }
}

/// What [`Provider::settle_staged`](crate::Provider::settle_staged) is to do with the staged
/// changes of a zone, which the application declares its own.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum Resolution<'a> {
    /// Discard every staged change of the zone. Always safe for the published zone: nothing is
    /// published, and a writer outside the application that staged changes loses them.
    Rollback,
    /// Publish every staged change of the zone, whoever staged it: changes another writer
    /// staged are published with the application's (hard rule 2 of the crate; the
    /// capability [`staged_changes`](crate::Capabilities::staged_changes) says so).
    Commit,
    /// Publish the staged changes only if the staged zone differs from the published one by
    /// exactly these rrset changes, and in no other rrset the two views show (the record listing
    /// for the staged zone, the latest version for the published one: the SOA is left out of
    /// both, and a record listed twice counts once, so a staged change that shows in neither, an
    /// SOA edit or a duplicate of a published record, is published with the named ones, and a
    /// named change the published zone already holds, a value added that is published, holds);
    /// otherwise nothing is changed and the call is
    /// [`Error::Rejected`](crate::Error::Rejected) with
    /// [`Rejection::StagedChangesNotAsExpected`]. A change another writer staged at the same
    /// moment as the commit, after the comparison, is still published with the application's:
    /// no API call closes that window.
    CommitIf(&'a [StagedChange]),
}

/// The result of a successful [`Provider::settle_staged`](crate::Provider::settle_staged).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Settled {
    /// The zone held no staged changes; nothing was sent but the reads.
    NothingStaged,
    /// The staged changes were committed: they are published.
    Committed,
    /// The staged changes were rolled back: they are discarded.
    RolledBack,
}

/// Why a write or a read was refused, where the crate can tell more than
/// [`ErrorKind::Rejected`](crate::ErrorKind::Rejected) says ([`Error::rejection`]). A refusal
/// without one of these reasons is an ordinary one: the provider's, or the client's for a
/// reason its text states.
///
/// [`Error::rejection`]: crate::Error::rejection
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Rejection {
    /// The zone holds staged changes for which this context holds no mark: another writer's,
    /// or this application's from before a restart. Nothing is read or changed until they are
    /// committed or rolled back ([`Provider::settle_staged`](crate::Provider::settle_staged)).
    ForeignStagedChanges,
    /// The zone holds staged changes that this context made or may have made, but a request of
    /// it ended without a known outcome (an unconfirmed or unsure mark): the client cannot tell
    /// them from another writer's and changes nothing until they are settled.
    OwnStagedChangesUnknown,
    /// [`Resolution::CommitIf`]: the staged zone does not differ from the published one by
    /// exactly the changes named, or the client could not read one of the two; nothing was
    /// changed.
    StagedChangesNotAsExpected,
}

impl Rejection {
    /// Stable snake_case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Rejection::ForeignStagedChanges => "foreign_staged_changes",
            Rejection::OwnStagedChangesUnknown => "own_staged_changes_unknown",
            Rejection::StagedChangesNotAsExpected => "staged_changes_not_as_expected",
        }
    }
}
