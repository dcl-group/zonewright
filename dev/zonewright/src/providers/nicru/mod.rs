//! nic.ru (provider ID `nicru`): the RU-CENTER DNS hosting API ("DNS-master"), authenticated
//! with the provider's OAuth 2 server.
//!
//! The metadata is present in every build. The client, `Nicru`, with its settings
//! `NicruConfig` and credentials `NicruCredentials`, is compiled with the cargo feature
//! `nicru`.
//!
//! This version offers `check`, `list_zones`, the TXT value operations, and the record-level
//! operations for A, AAAA, CNAME, DNAME, MX, NS, PTR, SRV and TXT (SOA read only, also by
//! `get_soa`).
//! Every value is a record of its own, so a request never names a foreign value. Changes are
//! staged and published by a commit that covers the whole zone: the client refuses a zone that
//! has staged changes it did not make, publishes all edits of one operation with one commit,
//! rolls back the edits of an operation that failed part-way and its own staged changes that the
//! provider refuses to commit, and refuses a zone whose staged
//! changes it cannot show to be its own (an edit, commit or rollback whose outcome stayed
//! unknown). A zone left with such staged changes, or with this process's staged changes when the
//! process ends, is committed or rolled back by the application
//! ([`Provider::settle_staged`](crate::Provider::settle_staged), which can commit only the changes
//! the application names) or by hand.

pub(crate) mod meta;

#[cfg(feature = "nicru")]
mod api;
// The time bounds of design section 3.7 (`Provider::time_bound`), held to the code by tests.
#[cfg(feature = "nicru")]
pub(crate) mod bounds;
// The explicit safe points of the client, stopped at one by one (design section 3.9).
#[cfg(feature = "nicru")]
mod client;
#[cfg(feature = "nicru")]
mod config;
#[cfg(feature = "nicru")]
mod records;
#[cfg(feature = "nicru")]
mod soa;
#[cfg(feature = "nicru")]
mod staged;
#[cfg(test)]
#[cfg(feature = "nicru")]
mod stop_tests;
#[cfg(feature = "nicru")]
mod txt;

#[cfg(feature = "nicru")]
pub use client::Nicru;
#[cfg(feature = "nicru")]
pub(crate) use client::from_json;
#[cfg(feature = "nicru")]
pub use config::{NicruConfig, NicruCredentials};

/// Process-local state of the nic.ru client (design section 11.3): a lock per zone, held for the
/// whole read, edit and commit, and the zones that hold staged changes of this process, with
/// what is to become of them.
///
/// Held by [`Context`](crate::Context), so it outlives any one client. It is lost with the
/// process: a zone left with staged changes of this process is then settled by the application
/// ([`Provider::settle_staged`](crate::Provider::settle_staged)) or by hand.
#[cfg(feature = "nicru")]
#[derive(Debug, Default)]
pub(crate) struct State {
    /// One lock per zone, taken after the name lock (design section 3.3).
    pub(crate) zone_locks: crate::locks::NameLocks,
    /// Zones in which this process may have staged changes that are not committed yet.
    pub(crate) staged: std::sync::Mutex<std::collections::HashMap<crate::name::DomainName, Mark>>,
}

/// The mark of a zone in which this process may have staged changes.
///
/// A mark is set before every request that can change the zone's staged state (an edit, a
/// commit, a rollback) and starts unconfirmed: once such a request has been sent, whether it was
/// applied is unknown until its success answer arrives or the zone is listed again. It becomes
/// confirmed only when, after the last such request of an operation failed, the zone was listed
/// again under the zone lock and still had staged changes (`Nicru::commit_own`,
/// `Nicru::rollback_own`). What that establishes: when the operation read the zone under the
/// zone lock it had no staged changes other than this process's (which it settled first), every
/// edit, commit and rollback of this process in the zone happens under that lock, and the last
/// request did not empty the staged state; so the staged changes include this process's. What
/// it does not establish: that a writer outside the process staged nothing between the
/// operation's read and the listing, or after the listing, once the zone lock is released.
///
/// A confirmed mark also records whether one of the failed attempts before the listing ended
/// without a known outcome (`unsure`). After such an attempt the listing cannot show whose the
/// staged changes are: the attempt may have been applied and the changes listed may be a
/// foreign writer's. Under an unsure mark the client never sends a rollback: a mark pending
/// rollback makes every operation refuse the zone, and a commit the provider refuses for what
/// is staged is reported without the rollback that otherwise follows it.
///
/// Only a confirmed mark is acted on (committed or rolled back) by a later operation. An
/// unconfirmed mark on a zone with staged changes makes every operation refuse the zone
/// (`Error::Rejected`) until the staged changes are committed or rolled back by hand; a zone
/// found without staged changes loses its mark, confirmed or not.
#[cfg(feature = "nicru")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Mark {
    /// What is to become of the staged changes.
    pub(crate) pending: Pending,
    /// A listing after the last request that could change the staged state showed staged
    /// changes.
    pub(crate) confirmed: bool,
    /// A commit or rollback attempt before the confirming listing ended without a known outcome.
    /// It may have been applied, which emptied the staged state, and what the listing then
    /// showed may be what a writer outside the process staged afterwards: the staged changes
    /// may no longer be this process's alone. A commit is still sent under such a mark, as
    /// under any confirmed one, but nothing is ever rolled back under it: a rollback could
    /// discard the other writer's changes (hard rule 2). Meaningful only with `confirmed`.
    pub(crate) unsure: bool,
}

/// What the next operation in a zone does with staged changes of this process it finds there,
/// once their mark is confirmed.
#[cfg(feature = "nicru")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pending {
    /// They are a complete change (one TXT edit, or every edit of a record-level operation):
    /// commit them.
    Commit,
    /// They may be part of a record-level change that did not finish, or the provider refused to
    /// commit them and the rollback after that did not succeed: roll them back, so that a
    /// half-applied replacement is never published and a refused change does not stay staged.
    Rollback,
}
