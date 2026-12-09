//! The nic.ru client: construction, `Debug`, zone resolution, the staged-change marks and the
//! commit, and the [`Provider`] implementation. The layout of a provider module is described in
//! the Selectel v2 client.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::sync::PoisonError;
use std::time::Duration;

use secrecy::{ExposeSecret as _, SecretString};

use crate::context::Context;
use crate::error::Error;
use crate::http::Http;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::name::DomainName;
use crate::operation::Call;
use crate::provider::{
    AddOutcome, CheckReport, DeleteOutcome, Expect, Provider, RemoveOutcome, SetOutcome, ZoneCheck,
    ZoneInfo, ZoneListing,
};
use crate::providers::stored;
use crate::record::{RecordType, RrSet, RrsetTtl, Txt};
use crate::redact::Detail;
use crate::staged::{PendingResolution, Rejection, Resolution, Settled, StagedMark, StagedState};
use crate::{rrsets, scoped, stop, values};

use super::api::{self, Api, EditError, RecordListing, Zone};
use super::config::{self, NicruConfig, NicruCredentials};
use super::records::{RecordOp, STAGED_READ};
use super::txt::{FOREIGN_CHANGES, Op};
use super::{Mark, Pending, State, staged};

/// How many times a commit is tried before the operation gives up (design section 11.3). A
/// rollback is tried as often.
pub(super) const COMMIT_ATTEMPTS: u32 = 3;

/// Pause before commit attempt `n + 1`: `n` times this. The design fixes the number of
/// attempts, not their spacing; the pause is the client's own, shorter than the transport's
/// back-off because the commit is repeated by the operation, not by the transport.
pub(super) const COMMIT_BACKOFF: Duration = Duration::from_millis(200);

/// Why a zone of a Secondary service cannot be used.
// Source: "API of DNS hosting" section 3.2.2 (`has-primary="false"` – Secondary service) and
// section 4, whose record calls are described "for DNS master services".
const ZONE_SECONDARY: &str =
    "the zone is placed under a Secondary service, whose records this client cannot change";

/// Why a zone listed under several DNS-master services cannot be used. No setting selects a
/// service.
const ZONE_AMBIGUOUS: &str = "the zone is listed under more than one DNS-master service of the \
                              contract and the client does not choose between them; only one \
                              of the services may hold the zone";

/// Why a zone is refused whose staged changes may be this process's but cannot be shown to be.
pub(super) const UNCONFIRMED_CHANGES: &str = "the zone has staged changes that this client \
     cannot show to be its own: an earlier edit, commit or rollback of this process ended without \
     a known outcome; nothing is read or changed until they are committed or rolled back by hand";

/// Why a conditional commit was not sent.
const NOT_AS_EXPECTED: &str = "the staged changes of the zone are not exactly the changes named, \
     or the client could not read the staged or the published zone; nothing was committed";

/// A warning about a usable zone with staged changes of this process.
const OWN_CHANGES: &str = "the zone has staged changes of this process that are not committed \
     yet; the next operation in the zone commits them or, if they belong to a record-level \
     operation that did not finish or the provider refuses to publish them, rolls them back";

/// The same, when an earlier commit of them ended without a known outcome (a mark confirmed as
/// unsure, see [`Mark`]): nothing is ever rolled back under such a mark.
const OWN_CHANGES_UNSURE: &str = "the zone has staged changes of this process that are not \
     committed yet, after a commit of them ended without a known outcome; the next operation in \
     the zone commits them, and if the provider refuses to publish them, nothing is rolled back \
     and the zone is refused until its staged changes are committed or rolled back by hand";

/// Which commit [`Nicru::commit_own`] sends: it decides the wording of a refusal and what the
/// error says about the call (`Error::maybe_applied`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Commit {
    /// The commit that ends a write whose edits were each answered with success.
    Write,
    /// The commit of an edit whose own answer left its outcome open and which a listing then
    /// showed staged.
    Unsettled,
    /// Before a write does anything of its own: the commit of what an earlier operation of this
    /// process left staged.
    LeftoversOfWrite,
    /// The same before a read.
    LeftoversOfRead,
}

impl Commit {
    /// The changes to commit are those an earlier operation left staged.
    fn leftovers(self) -> bool {
        matches!(self, Commit::LeftoversOfWrite | Commit::LeftoversOfRead)
    }
}

/// What the call being polled did to the zone, as far as it decides whether a refused commit
/// that was rolled back leaves the call without any effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trace {
    /// Nothing that a rollback would not undo: at most edits that were answered with success
    /// and are still staged.
    Open,
    /// A commit was or may have been applied, an edit ended without a known outcome, or a
    /// request that can change the staged state followed a rollback: the call may have changed
    /// something.
    Kept,
    /// The provider refused the commit and the rollback that followed was answered with
    /// success, with nothing of the `Kept` kind before it: every edit of the call is discarded
    /// and nothing was published.
    Undone,
}

/// What the call being polled did to the zone: its [`Trace`], and whether it set a mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Record {
    trace: Trace,
    /// The call set a mark of the zone (`Nicru::mark_for`).
    marked: bool,
    /// The fingerprint of the published zone as the call's record listing found it, before any
    /// edit of the call ([`remember_published`]); `None` until then, or when the listing did not
    /// state that the zone had no staged changes.
    published: Option<u64>,
}

thread_local! {
    /// The [`Record`] of the call being polled ([`tracked`]).
    static TRACE: Cell<Option<Record>> = const { Cell::new(None) };
}

/// Runs the work of one `Provider` method in `zone` that can change the zone's staged state,
/// with a [`Trace`] and a record of applied requests (`crate::applied`) of its own, and passes
/// that record on to the call unless the work ended with an error after a rollback that
/// certainly undid everything the call had done (`Trace::Undone`): a refused commit rolled
/// back, or the edits of a record-level operation that failed or was stopped part-way, rolled
/// back.
///
/// Without this the call would report `maybe_applied: true` for such an error, because the
/// edits it staged were answered with success: true of each request and wrong of the call,
/// whose edits the rollback discarded before anything was published.
///
/// A call that observed a stop (design section 3.9) reports whether it leaves changes of its
/// own unsettled: a mark it set is still in the context, which happens only when the grace
/// period cut its settling or the settling failed (`Error::Stopped::unsettled`).
///
/// `work` only builds the future; it is held once, inside the innermost layer, behind a box
/// (`stop::boxed`): the client's layers above and below this one nest deeper than any other
/// client's, and without the box an application's generic `async fn` that joined the reads and
/// the writes of a nic.ru client called directly exceeded the compiler's default
/// `recursion_limit` while its layout was computed, a hard error on stable compilers
/// (`tests/future_depth.rs`). One allocation per call.
async fn tracked<T, M, F>(client: &Nicru, zone: &DomainName, work: M) -> Result<T, Error>
where
    M: FnOnce() -> F,
    F: Future<Output = Result<T, Error>> + Send,
{
    let start = Record {
        trace: Trace::Open,
        marked: false,
        published: None,
    };
    let ((result, applied), record) = scoped::run(&TRACE, start, || {
        crate::applied::track(|| stop::boxed(work()))
    })
    .await;
    if applied && !(result.is_err() && record.trace == Trace::Undone) {
        crate::applied::note();
    }
    if result.is_err() && stop::observed().is_some() {
        stop::report_unsettled(record.marked && client.mark_of(zone).is_some());
    }
    result
}

/// Records that the call being polled may have changed something a later rollback does not
/// undo (`Trace::Kept`).
pub(super) fn keep() {
    scoped::update(&TRACE, |record| Record {
        trace: Trace::Kept,
        ..record
    });
}

/// The fingerprint of the zone a record listing shows: its record identifiers, which the API
/// never reuses and never keeps for a changed record (it has no edit call).
fn fingerprint(listing: &RecordListing) -> u64 {
    use std::hash::{Hash as _, Hasher as _};
    let mut ids: Vec<&str> = listing.records.iter().map(|rr| rr.id.as_str()).collect();
    ids.sort_unstable();
    let mut hasher = std::hash::DefaultHasher::new();
    ids.hash(&mut hasher);
    hasher.finish()
}

/// Records the published zone the call being polled read, when the listing states that the
/// zone has no staged changes: what [`Nicru::undone_if_unchanged`] compares with.
pub(super) fn remember_published(listing: &RecordListing) {
    if listing.has_changes == Some(false) {
        let published = Some(fingerprint(listing));
        scoped::update(&TRACE, |record| Record {
            published,
            ..record
        });
    }
}

/// The record of the call being polled, if there is one.
fn current_record() -> Option<Record> {
    let mut current = None;
    scoped::update(&TRACE, |record| {
        current = Some(record);
        record
    });
    current
}

/// Records that a rollback of the call being polled discarded everything the call staged
/// (`Trace::Undone`), unless something of the `Kept` kind happened before.
fn undone() {
    scoped::update(&TRACE, |record| match record.trace {
        Trace::Open => Record {
            trace: Trace::Undone,
            ..record
        },
        _ => record,
    });
}

/// The nic.ru (RU-CENTER) DNS hosting client.
///
/// Authenticates with the OAuth 2 password grant (the contract number and the account's
/// password, with the OAuth application's ID and secret) and sends the token as
/// `Authorization: Bearer`. The native unit is the individual record: TXT value operations
/// stage one record per value, or the deletion of the records that hold the value, by
/// identifier, so a request never names a foreign value (`ValueGuarantee::PerValue`).
///
/// Changes are staged until a commit, and a commit publishes every staged change of the zone,
/// including changes staged by anyone else; a rollback discards every staged change of the zone in
/// the same way. Changes that a writer outside this process stages between the client's check of
/// the zone and its commit are therefore published with the client's own, or discarded by its
/// rollback. The client refuses a zone that has staged changes it did not make (`Error::Rejected`),
/// holds a lock per zone in the [`Context`] for the whole read, edit and commit, and remembers in
/// the context which zones may hold its own staged changes. When a commit or a rollback fails and a
/// listing made right after it still shows staged changes, the next operation in the zone commits
/// or rolls them back. When the provider states that it does not commit what is staged (observed:
/// an NS record whose target is a name inside the zone without an address record there, refused
/// with `409`), the client does not repeat the commit: it rolls its staged changes back and returns
/// the refusal as `Error::Rejected` with nothing applied, so the zone is not left with changes that
/// make the provider refuse every later commit. It sends that rollback only when the staged changes
/// are certainly its own; when they may be another writer's (an earlier attempt to commit them, in
/// this operation or in the one that left them staged, ended without a known outcome), it rolls
/// nothing back and returns an `Error::Rejected` that says so. For the same reason staged changes
/// that were to be rolled back are left alone, and the zone refused, once a rollback attempt has
/// ended without a known outcome. When the outcome of an edit, a commit or a rollback stays unknown
/// (the operation was dropped while the request was in flight, or the listing that should settle it
/// failed too), the client cannot tell its staged changes from someone else's and refuses the zone
/// while it has staged changes (`Error::rejection` says which case it is). Such a zone, and a zone
/// left with this process's staged changes when the process ends, is committed or rolled back by
/// the application with [`Provider::settle_staged`], which can commit only the changes the
/// application names, or by hand, in the provider's control panel or with its API.
/// [`Provider::staged_state`] reads the state without changing it.
///
/// The record-level operations stage every edit of one operation (records to create, the
/// deletions of records to remove) and publish them with one commit, so the published rrset
/// changes in one step; an operation that fails before its commit has its staged edits rolled
/// back, and a zone with staged changes is not read, since its record listing could show them
/// as published. The API has no edit call: a TTL change stages each record again.
///
/// The zone listing and the record listing each arrive in one answer, bounded by the
/// transport's 4 MiB limit. Zones are looked up afresh on every operation.
pub struct Nicru {
    /// The client's place under the context's cap on calls at a time (`crate::admission`).
    admission: crate::admission::Admission,
    config: NicruConfig,
    /// The API.
    pub(super) api: Api,
    /// The per-name locks of the context.
    pub(super) locks: NameLocks,
    /// The context, for the client's process-local state.
    ctx: Context,
    /// TTL of a new rrset.
    pub(super) ttl: RrsetTtl,
}

impl fmt::Debug for Nicru {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The settings hold no secret.
        f.debug_struct("Nicru")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Nicru {
    /// Builds the client. Validates the settings and the credentials; makes no request.
    pub fn new(
        config: NicruConfig,
        credentials: NicruCredentials,
        ctx: &Context,
    ) -> Result<Nicru, Error> {
        let settings = config.validate(ctx)?;
        credentials.validate()?;
        let mut http = Http::builder(ctx, ProviderId::Nicru)
            .endpoint(&settings.api)
            .endpoint(&settings.token)
            .secret(credentials.password.expose_secret())
            .secret(credentials.client_id.expose_secret())
            .secret(credentials.client_secret.expose_secret())
            // Not a secret, but it travels in the token request with the others, and an echo
            // of it is withheld as well.
            .secret(&config.username)
            .message(api::error_message);
        if !settings.interval.is_zero() {
            http = http.pacing(settings.interval);
        }
        let grant = api::grant(
            &config.username,
            &config.scope,
            &credentials.password,
            &credentials.client_id,
            &credentials.client_secret,
        );
        Ok(Nicru {
            admission: crate::admission::Admission::new(ctx),
            api: Api::new(http.build()?, settings.api, &settings.token, grant),
            locks: ctx.locks().clone(),
            ctx: ctx.clone(),
            ttl: settings.ttl,
            config,
        })
    }

    /// The process-local state of the nic.ru clients of the context.
    pub(super) fn state(&self) -> &State {
        self.ctx.nicru()
    }

    /// The mark of `zone`: `None` when this process holds no staged changes there.
    pub(super) fn mark_of(&self, zone: &DomainName) -> Option<Mark> {
        self.state()
            .staged
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(zone)
            .copied()
    }

    /// Marks `zone` as possibly holding staged changes of this process that make up a complete
    /// change, to be committed. Set before an edit is sent; unconfirmed.
    pub(super) fn mark(&self, zone: &DomainName) {
        self.mark_for(zone, Pending::Commit);
    }

    /// Marks `zone` as possibly holding staged changes of this process, to be treated as
    /// `pending`. Set before every request that can change the zone's staged state, so the mark
    /// is unconfirmed (see [`Mark`]).
    pub(super) fn mark_for(&self, zone: &DomainName, pending: Pending) {
        // A request that can change the staged state follows: a rollback this call made
        // before no longer covers everything the call did.
        scoped::update(&TRACE, |record| Record {
            trace: match record.trace {
                Trace::Undone => Trace::Kept,
                other => other,
            },
            marked: true,
            ..record
        });
        self.state()
            .staged
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                zone.clone(),
                Mark {
                    pending,
                    confirmed: false,
                    unsure: false,
                },
            );
    }

    /// Confirms the mark of `zone`: called only after a listing, made under the zone lock after
    /// the last request that could change the staged state, showed staged changes. `unsure`
    /// says that an attempt before the listing ended without a known outcome, so that the
    /// staged changes may no longer be this process's alone (see [`Mark`]).
    fn confirm(&self, zone: &DomainName, unsure: bool) {
        if let Some(mark) = self
            .state()
            .staged
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(zone)
        {
            mark.confirmed = true;
            mark.unsure = unsure;
        }
    }

    /// After a rollback of the call's own edits answered with success: the call is undone
    /// (`Trace::Undone`, so its error says `maybe_applied: false`) only when the published zone
    /// is as the call's listing found it before its first edit, by a record listing that shows
    /// no staged changes. Otherwise, or when nothing of the `Kept` kind may be ruled out, the
    /// flag stays as it is: another writer may have committed the call's edits between an edit
    /// and the rollback (found by the review of 2026-12-08). One more listing, after a rollback
    /// that succeeded; the bound counts it in place of the listing after a failed one.
    async fn undone_if_unchanged(&self, zone: &DomainName, service: &str) {
        let Some(Record {
            trace: Trace::Open,
            published: Some(before),
            ..
        }) = current_record()
        else {
            return;
        };
        if let Ok(listing) = self.api.records(service, zone).await
            && listing.has_changes == Some(false)
            && fingerprint(&listing) == before
        {
            undone();
        }
    }

    /// Puts back the mark `previous` of `zone` that a commit or rollback replaced before its
    /// attempts, when the grace period of a stop ended them and none can have been applied (the
    /// review of 2026-12-08, N3): a confirmed mark of an earlier operation stays confirmed, and the
    /// zone stays settleable. A confirmed mark is never one this call set (a call confirms a mark
    /// only after its last request failed), so the call is not reported `unsettled` for it.
    fn restore(&self, zone: &DomainName, previous: Option<Mark>) {
        let mut marks = self
            .state()
            .staged
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match previous {
            Some(mark) => {
                marks.insert(zone.clone(), mark);
                if mark.confirmed {
                    scoped::update(&TRACE, |record| Record {
                        marked: false,
                        ..record
                    });
                }
            }
            None => {
                marks.remove(zone);
            }
        }
    }

    /// Makes the mark of `zone`, if there is one, unconfirmed: nothing is acted on under it, and
    /// every operation refuses the zone while it has staged changes.
    fn doubt(&self, zone: &DomainName) {
        if let Some(mark) = self
            .state()
            .staged
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(zone)
        {
            mark.confirmed = false;
        }
    }

    /// Clears the mark of `zone`.
    pub(super) fn unmark(&self, zone: &DomainName) {
        self.state()
            .staged
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(zone);
    }

    /// Before an operation reads or edits `zone`, under the zone lock, with `target` as the zone
    /// lookup of this operation found it (design section 11.3, points b and c):
    ///
    /// - a zone without staged changes has its mark cleared: nothing of ours can be pending
    ///   there, and a stale mark must not later make a foreign edit look like ours;
    /// - staged changes without a mark are not this process's: `Error::Rejected`;
    /// - staged changes with an unconfirmed mark cannot be shown to be this process's (an
    ///   earlier edit, commit or rollback ended without a known outcome, and the listing that
    ///   should have settled it failed): `Error::Rejected`, and the mark stays until a lookup
    ///   finds the zone clean;
    /// - staged changes with a confirmed mark are committed or rolled back, as the mark says,
    ///   except that nothing is rolled back under a mark that is unsure (see [`Mark`]): a mark
    ///   pending rollback is then refused like an unconfirmed one, and a commit the provider
    ///   refuses is reported without a rollback.
    ///   When the provider refuses to commit them they are rolled back and the refusal is the
    ///   operation's error ([`Nicru::commit_own`]): the operation that left them was told that
    ///   its change may still be published, and the next operation in the zone, this one, is
    ///   where its caller or anyone else learns that it never will be. The zone is clean then,
    ///   and a repeat of this operation goes on.
    ///
    /// With `reading` set (`get_rrset`, `list_rrsets`), staged changes without a mark are
    /// refused with the read's own message. An unconfirmed mark is never acted on, by a read or
    /// a write.
    pub(super) async fn settle_leftovers(
        &self,
        zone: &DomainName,
        target: &Zone,
        reading: bool,
    ) -> Result<(), Error> {
        if !target.has_changes {
            self.unmark(zone);
            return Ok(());
        }
        match self.mark_of(zone) {
            None if reading => Err(foreign(STAGED_READ)),
            None => Err(foreign(FOREIGN_CHANGES)),
            Some(mark) if !mark.confirmed => Err(own_unknown(UNCONFIRMED_CHANGES)),
            Some(Mark {
                pending: Pending::Commit,
                unsure,
                ..
            }) => {
                let commit = if reading {
                    Commit::LeftoversOfRead
                } else {
                    Commit::LeftoversOfWrite
                };
                // The last safe point before the settling, which is a section of its own: the
                // commit sets a mark before its request (design section 3.9).
                stop::point(stop::at::SETTLE)?;
                stop::settling(|| self.commit_staged(zone, &target.service, commit, unsure)).await
            }
            // An earlier rollback attempt may have discarded this process's changes, and what
            // is staged now may be another writer's: nothing is rolled back (hard rule 2), and
            // the mark stays until a lookup finds the zone clean.
            Some(Mark {
                pending: Pending::Rollback,
                unsure: true,
                ..
            }) => Err(own_unknown(UNCONFIRMED_CHANGES)),
            Some(Mark {
                pending: Pending::Rollback,
                ..
            }) => {
                stop::point(stop::at::SETTLE)?;
                // The staged changes of an earlier operation: discarding them changes the zone's
                // staged state, which no rollback of this call's own edits can undo.
                keep();
                stop::settling(|| self.rollback_own(zone, &target.service, reading)).await
            }
        }
    }

    /// After the last attempt of a commit or a rollback failed, still under the zone lock: the
    /// zone is listed once more, since an attempt may have been applied with its answer lost.
    /// Without staged changes the mark is cleared (nothing of ours is pending, and a foreign
    /// edit staged later must not be taken for ours); with staged changes the mark is
    /// confirmed; when the listing fails the mark stays unconfirmed, and later operations refuse
    /// the zone while it has staged changes. `unsure` is recorded with the confirmation: an
    /// attempt ended without a known outcome, now or before an earlier confirmation of the mark
    /// this commit or rollback acted on.
    async fn relist_after_failure(&self, zone: &DomainName, unsure: bool) {
        if let Ok(zones) = self.api.zones().await
            && let Lookup::Found(found) = lookup(&zones, zone)
        {
            if found.has_changes {
                self.confirm(zone, unsure);
            } else {
                self.unmark(zone);
            }
        }
    }

    /// Whether `zone` has staged changes now, by a fresh zone listing; `None` when the listing
    /// fails or does not hold the zone.
    async fn staged_now(&self, zone: &DomainName) -> Option<bool> {
        let zones = self.api.zones().await.ok()?;
        match lookup(&zones, zone) {
            Lookup::Found(found) => Some(found.has_changes),
            _ => None,
        }
    }

    /// Commits `zone`, up to [`COMMIT_ATTEMPTS`] times, and clears its mark after a successful
    /// commit. The mark is set to an unconfirmed `Commit` first.
    ///
    /// # A failure that may pass
    ///
    /// When every attempt fails without the provider stating a refusal (no answer, a 5xx, a
    /// rate limit, a rejected token), the result is `Error::Transient`, and the zone is listed
    /// once more ([`Nicru::relist_after_failure`]): a confirmed mark makes the next operation
    /// commit the staged changes. For [`Commit::LeftoversOfRead`] the error's `maybe_applied`
    /// says whether one of the attempts may have been carried out: false only when every attempt
    /// was refused by its answer or never sent. For the other commits it is true: a write
    /// staged the changes itself or is about to change the zone, so its outcome is unknown
    /// whatever the commit's answers.
    ///
    /// # A refusal of what is staged
    ///
    /// An attempt the provider answers with a stated refusal (`EditError::stated`) ends the
    /// attempts: the staged changes are not publishable as they are, and no repeat changes
    /// that. Left staged they would make the provider refuse every later commit of the zone,
    /// whoever sends it, so nothing could be changed in the zone any more. What follows depends
    /// on whether the staged changes are certainly this process's
    /// ([`Nicru::settle_refused_commit`]).
    // Observed against the live API of nic.ru on 2026-12-06 (`live_nicru_probes`): an NS record
    // whose target is a name inside the zone that has no address record there was staged (`PUT
    // …/records` answered 200) and then refused by every commit (`409`, code 4019, see
    // `api.rs`). The client of that day sent the commit three times, returned `Transient` and
    // left the record staged; each of the four operations that followed in the zone (deletions
    // at other names) began by committing "its own staged changes", was refused three times
    // more and returned the same `Transient`. The zone took no change until a rollback sent by
    // hand (`POST …/rollback`, answered 200 `success`), after which `GET /zones` showed
    // `has-changes="false"`, the staged record was gone from the record listing and the
    // records committed before were still there.
    pub(super) async fn commit_own(
        &self,
        zone: &DomainName,
        service: &str,
        commit: Commit,
    ) -> Result<(), Error> {
        self.commit_staged(zone, service, commit, false).await
    }

    /// [`Nicru::commit_own`], with `unsure` as the confirmed mark this commit acts on had it:
    /// true when the staged changes may no longer be this process's alone, because an earlier
    /// commit attempt ended without a known outcome before the mark was confirmed. The commit
    /// is sent all the same; the uncertainty decides what follows a refusal
    /// ([`Nicru::settle_refused_commit`]) and is recorded again if this commit fails too.
    async fn commit_staged(
        &self,
        zone: &DomainName,
        service: &str,
        commit: Commit,
        unsure: bool,
    ) -> Result<(), Error> {
        let previous = self.mark_of(zone);
        self.mark_for(zone, Pending::Commit);
        let failed = match self.attempts(|| self.api.commit(service, zone)).await {
            Ok(()) => {
                self.unmark(zone);
                // Published: no later rollback of this call undoes it.
                keep();
                return Ok(());
            }
            Err(failed) => failed,
        };
        if failed.possibly {
            keep();
        }
        if failed.cut && !failed.possibly {
            // The grace period of a stop ended the attempts and none can have been applied:
            // the staged state is as it was, and so is the mark that stood for it.
            self.restore(zone, previous);
        } else if failed.stated {
            match self
                .settle_refused_commit(zone, service, commit, &failed, unsure)
                .await
            {
                Some(error) => return Err(error),
                // An earlier attempt was applied after all: reported as before.
                None => self.unmark(zone),
            }
        } else {
            self.relist_after_failure(zone, unsure || failed.possibly)
                .await;
        }
        let cause = &failed.last;
        let tried = failed.tried();
        Err(Error::Transient {
            detail: self.api.detail(&format!(
                "the staged changes are not committed {tried}; the next operation in the zone \
                 commits them if the zone still shows staged changes of this process ({cause})"
            )),
            // A commit whose answer was lost may have published the staged changes. A write
            // staged them itself, so its outcome is unknown whatever the commit's answers.
            maybe_applied: failed.possibly || commit != Commit::LeftoversOfRead,
        })
    }

    /// After the provider stated that it does not commit the staged changes of `zone`
    /// (`failed.last`), still under the zone lock. Returns the operation's error, or `None`
    /// when the zone turned out to have no staged changes (an earlier attempt of the commit was
    /// applied with its answer lost).
    ///
    /// **Every attempt of this commit was answered with a refusal or never sent**
    /// (`failed.possibly` false): the staged changes are the ones the mark stands for, this
    /// process's, exactly as for any commit or rollback the client sends (the operation read
    /// the zone under the zone lock without staged changes other than those of a confirmed mark,
    /// and every edit of this process in the zone happens under that lock). They are rolled
    /// back, which discards every staged change of the zone; a writer outside the process that
    /// staged an edit after this operation's read loses it, the window every rollback of this
    /// client has (`Nicru::discard_own`). The mark is set to an unconfirmed `Rollback` first.
    ///
    /// - The rollback is answered with success: the mark is cleared and the result is the
    ///   provider's refusal, `Error::Rejected` with its status and code and `maybe_applied`
    ///   false. Nothing was published and nothing is staged: the zone is as it was before the
    ///   edits. The call reports the same (`Trace::Undone`), except after an edit whose own
    ///   answer left its outcome open ([`Commit::Unsettled`]).
    /// - No rollback attempt is answered with success, and a listing right after shows no
    ///   staged changes (an attempt was applied with its answer lost): the same result.
    /// - Otherwise the zone still holds the refused changes, or cannot be listed. The result is
    ///   `Error::Transient`, since a repeat can succeed, with both failures in its text. The
    ///   mark is `Rollback`, confirmed when the listing showed staged changes: the next
    ///   operation in the zone then sends the rollback again before anything else, never the
    ///   commit. `maybe_applied` is as for a failed rollback ([`Nicru::rollback_own`]): true
    ///   for a write, whose edits may still be staged, and for a read whether a rollback
    ///   attempt may have been carried out.
    ///
    /// **An earlier attempt ended without a known outcome**, of this commit (`failed.possibly`)
    /// or of the commit an earlier operation gave up on before the mark was confirmed
    /// (`unsure`; the uncertainty travels with the mark, see [`Mark`]):
    /// it may have published this process's changes, and what the provider now refuses to
    /// commit may be what another writer staged afterwards. The zone is listed again. Without
    /// staged changes there is nothing to refuse or discard: `None`. With staged changes, or
    /// when the listing fails, nothing is rolled back (hard rule 2: a rollback would discard a
    /// foreign writer's changes), the mark stays unconfirmed, so every later operation refuses
    /// the zone while it has staged changes, and the result is `Error::Rejected` with the
    /// provider's status and code, a text that says so, and `maybe_applied` as for any failed
    /// commit: true for a write and when an attempt of this commit may have been applied,
    /// false for a read whose one commit attempt was refused.
    async fn settle_refused_commit(
        &self,
        zone: &DomainName,
        service: &str,
        commit: Commit,
        failed: &Failed,
        unsure: bool,
    ) -> Option<Error> {
        let (status, code, reason) = match &failed.last {
            Error::Rejected {
                status,
                code,
                detail,
                ..
            } => (*status, code.clone(), detail.to_string()),
            other => (None, None, other.to_string()),
        };
        let whose = if commit.leftovers() {
            "the changes an earlier operation of this process left staged"
        } else {
            "the changes this operation staged"
        };
        if failed.possibly || unsure {
            if self.staged_now(zone).await == Some(false) {
                return None;
            }
            return Some(Error::Rejected {
                reason: Some(Rejection::OwnStagedChangesUnknown),
                status,
                detail: self.api.detail(&format!(
                    "the zone holds staged changes that the provider refuses to commit \
                     ({reason}); the client did not roll them back because they may not be its \
                     own: an earlier attempt to commit them ended without a known outcome \
                     and may have published {whose}, so what is staged now may be another \
                     writer's; nothing is read or changed in the zone until its staged changes \
                     are committed or rolled back by hand"
                )),
                code,
                // An attempt of this commit may have published the changes; a write says
                // unknown as for any failed commit.
                maybe_applied: failed.possibly || commit != Commit::LeftoversOfRead,
            });
        }
        self.mark_for(zone, Pending::Rollback);
        let rolled_back = match self.attempts(|| self.api.rollback(service, zone)).await {
            Ok(()) => {
                self.unmark(zone);
                if commit != Commit::Unsettled {
                    self.undone_if_unchanged(zone, service).await;
                }
                Ok(())
            }
            Err(rollback) => match self.staged_now(zone).await {
                Some(false) => {
                    self.unmark(zone);
                    Ok(())
                }
                Some(true) => {
                    // After a rollback attempt of unknown outcome the mark is unsure, and
                    // the next operation refuses the zone instead of rolling it back.
                    self.confirm(zone, rollback.possibly);
                    Err(rollback)
                }
                None => Err(rollback),
            },
        };
        Some(match rolled_back {
            Ok(()) => Error::Rejected {
                reason: None,
                status,
                detail: self.api.detail(&format!(
                    "the provider refuses to commit {whose}: {reason}; they were rolled back, \
                     and the zone has no staged changes"
                )),
                code,
                maybe_applied: false,
            },
            Err(rollback) => {
                let cause = &rollback.last;
                Error::Transient {
                    detail: self.api.detail(&format!(
                        "the provider refuses to commit {whose} ({reason}), and the rollback \
                         that should discard them failed ({cause}): the zone still holds them, \
                         and no change of the zone can be committed until they are rolled back; \
                         the next operation in the zone sends the rollback again if the zone \
                         still shows staged changes that are certainly this process's, and \
                         refuses the zone otherwise"
                    )),
                    // The refused changes may still be staged; a rollback whose answer was
                    // lost may have discarded them.
                    maybe_applied: rollback.possibly || commit != Commit::LeftoversOfRead,
                }
            }
        })
    }

    /// Rolls `zone` back, up to [`COMMIT_ATTEMPTS`] times, and clears its mark after a
    /// successful rollback. The mark is set to an unconfirmed `Rollback` first. When every
    /// attempt fails, the result is `Error::Transient`, and the zone is listed once more
    /// ([`Nicru::relist_after_failure`]): a rollback applied with its answer lost leaves a clean
    /// zone, which loses its mark; a confirmed mark makes the next operation roll the staged
    /// changes back before it does anything else, unless an attempt ended without a known
    /// outcome: it may have discarded this process's changes, what is staged afterwards may be
    /// another writer's, and the mark, confirmed as unsure, makes every later operation refuse
    /// the zone until a person has settled it.
    ///
    /// With `reading` set (a read that settles what an earlier operation left staged), the
    /// error's `maybe_applied` says whether one of the attempts may have been carried out: false
    /// only when every attempt was refused by its answer or never sent. Otherwise it is true.
    // Observed against the live API of nic.ru on 2026-12-06 (plain requests): `POST …/rollback`
    // on a zone with one staged record was answered 200 with `<status>success</status>` and no
    // data; the zone listing then showed `has-changes="false"` and the record listing no longer
    // held the staged record, while a record committed before was still listed. A second probe of
    // that day sent a commit and then a rollback to a zone with `has-changes="false"`: each was
    // answered 200 `success`, and `has-changes` stayed `false`. So a rollback or a commit that
    // finds nothing staged (an earlier attempt applied with its answer lost) succeeds.
    pub(super) async fn rollback_own(
        &self,
        zone: &DomainName,
        service: &str,
        reading: bool,
    ) -> Result<(), Error> {
        let previous = self.mark_of(zone);
        self.mark_for(zone, Pending::Rollback);
        let failed = match self.attempts(|| self.api.rollback(service, zone)).await {
            Ok(()) => {
                self.unmark(zone);
                return Ok(());
            }
            Err(failed) => failed,
        };
        if failed.cut && !failed.possibly {
            // As in `commit_staged`: nothing can have been applied, the mark is as it was.
            self.restore(zone, previous);
        } else {
            self.relist_after_failure(zone, failed.possibly).await;
        }
        let cause = &failed.last;
        let tried = failed.tried();
        Err(Error::Transient {
            detail: self.api.detail(&format!(
                "the staged changes of an unfinished operation are not rolled back {tried}; the \
                 next operation in the zone rolls them back if the zone still shows staged \
                 changes that are certainly this process's, and refuses the zone otherwise \
                 ({cause})"
            )),
            // A rollback whose answer was lost may have discarded the staged changes; the
            // staged changes of the unfinished operation may still be there.
            maybe_applied: failed.possibly || !reading,
        })
    }

    /// Sends `request` up to [`COMMIT_ATTEMPTS`] times, with a growing pause between the
    /// attempts, until one succeeds or the provider states a refusal (`EditError::stated`),
    /// which no repeat changes. When none succeeds: the last attempt's error, whether any
    /// attempt may have been carried out, and whether the last was a stated refusal. Every
    /// attempt counts for the second, not only the last: an earlier one that got no answer may
    /// have been applied although the last was refused.
    async fn attempts<F>(&self, request: impl Fn() -> F) -> Result<(), Failed>
    where
        F: Future<Output = Result<(), EditError>>,
    {
        let mut failed = Failed {
            last: Error::Transient {
                detail: Detail::constant("no attempt was made"),
                maybe_applied: false,
            },
            possibly: false,
            stated: false,
            cut: false,
        };
        for attempt in 0..COMMIT_ATTEMPTS {
            // Inside a settling section the pause ends early only when the grace period of a
            // stop has passed, and then no attempt follows (design section 3.9, rule 6).
            if attempt > 0
                && stop::pause(stop::at::PAUSE, COMMIT_BACKOFF * attempt)
                    .await
                    .is_err()
            {
                failed.cut = true;
                break;
            }
            match request().await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    failed.possibly |= !e.refused;
                    failed.stated = e.stated;
                    if let Error::Stopped { .. } = e.error {
                        // Not sent: the grace period had passed. The last real failure, if
                        // there was one, stays the cause.
                        failed.cut = true;
                        if attempt == 0 {
                            failed.last = e.error;
                        }
                        break;
                    }
                    failed.last = e.error;
                    if e.stated {
                        break;
                    }
                }
            }
        }
        Err(failed)
    }

    /// After a record-level operation failed with some of its edits possibly staged, still
    /// under the zone lock: its edits are discarded, never published (a commit would publish
    /// a half-applied replacement). The zone is listed again; without staged changes nothing
    /// was staged and the mark is cleared, with staged changes the zone is rolled back. A
    /// rollback discards every staged change of the zone: when this operation read the zone it
    /// had none but ours, which it settled first, and every edit of this process in the zone
    /// happens under the zone lock; a writer outside the process that stages an edit between
    /// this operation's read and the rollback loses that edit, the same window as the one
    /// before a commit. If the zone cannot be listed again the mark stays unconfirmed, and
    /// later operations refuse the zone while it has staged changes.
    pub(super) async fn discard_own(&self, zone: &DomainName, service: &str) -> Result<(), Error> {
        let zones = self.api.zones().await?;
        let Lookup::Found(found) = lookup(&zones, zone) else {
            return Ok(());
        };
        if !found.has_changes {
            self.unmark(zone);
            return Ok(());
        }
        self.rollback_own(zone, service, false).await?;
        // The rollback answered with success: every edit of the call is discarded and nothing
        // was published. Unless something of the `Kept` kind happened before (an edit of
        // unknown outcome, a commit, a leftover settled), the call says so with
        // `maybe_applied: false`, whatever its error (decided by the maintainer on 2026-12-08;
        // in 0.4.0 only a refused commit that was rolled back said so). A zone found without
        // staged changes is not taken for that: an edit answered with success that is no
        // longer staged was committed or discarded by someone else.
        self.undone_if_unchanged(zone, service).await;
        Ok(())
    }

    /// After an edit failed, still under the zone lock: makes sure the mark of `zone` stays only
    /// while the zone may hold staged changes of this process (design section 11.3, points b
    /// and c). Returns `Ok(true)` when the edit turned out to be staged and is now committed.
    ///
    /// - An edit that was certainly not applied stages nothing: the mark is cleared at once,
    ///   without looking at the zone, so that a foreign edit staged meanwhile is not committed.
    /// - Otherwise the zone is listed again. Without staged changes, nothing of ours is
    ///   pending and the mark is cleared. With staged changes, they are taken to be this edit
    ///   and committed: when this operation read the zone under the zone lock it had no staged
    ///   changes (or only ours, which it committed first), every edit of this process in the
    ///   zone happens under that lock, and earlier edits of this operation were each committed
    ///   before the next one. A writer outside the process that stages an edit between this
    ///   operation's read and this commit is not detected; that window is the same as the one
    ///   between a successful edit and its commit, which no API call can close.
    /// - If the zone cannot be listed again, the mark stays unconfirmed: later operations clear
    ///   it on a clean zone and refuse a zone with staged changes.
    pub(super) async fn settle_failed_edit(
        &self,
        zone: &DomainName,
        service: &str,
        refused: bool,
    ) -> Result<bool, Error> {
        if refused {
            self.unmark(zone);
            return Ok(false);
        }
        // The edit may be applied whatever happens next.
        keep();
        let zones = self.api.zones().await?;
        let Lookup::Found(found) = lookup(&zones, zone) else {
            return Ok(false);
        };
        if !found.has_changes {
            self.unmark(zone);
            return Ok(false);
        }
        self.commit_own(zone, service, Commit::Unsettled).await?;
        Ok(true)
    }

    /// The zone to write to, looked up afresh. A missing zone is `Error::ZoneNotFound`; a zone
    /// of a Secondary service is `Error::Rejected`, and one listed under several DNS-master
    /// services, where the client cannot tell which service holds its records, `Error::Config`.
    pub(super) async fn resolve_zone(&self, zone: &DomainName) -> Result<Zone, Error> {
        let zones = self.api.zones().await?;
        match lookup(&zones, zone) {
            Lookup::Found(found) => Ok(found),
            Lookup::Missing => Err(Error::zone_not_found(zone.clone())),
            Lookup::Secondary => Err(rejected(ZONE_SECONDARY)),
            Lookup::Ambiguous => Err(Error::Config {
                detail: Detail::constant(ZONE_AMBIGUOUS),
                maybe_applied: false,
            }),
        }
    }

    /// The work of [`Provider::settle_staged`].
    async fn settle_zone(
        &self,
        zone: &DomainName,
        resolution: Resolution<'_>,
    ) -> Result<Settled, Error> {
        if let Resolution::CommitIf(changes) = resolution
            && let Some(outside) = changes.iter().find(|c| !c.name().is_within(zone))
        {
            return Err(Error::name_outside_zone(
                outside.name().clone(),
                zone.clone(),
            ));
        }
        let _zone_guard = self.state().zone_locks.lock(zone).await?;
        // Safe point: nothing sent yet that changes the zone.
        let target = self.resolve_zone(zone).await?;
        if !target.has_changes {
            self.unmark(zone);
            return Ok(Settled::NothingStaged);
        }
        let commit = match resolution {
            Resolution::Rollback => false,
            Resolution::Commit => true,
            Resolution::CommitIf(changes) => {
                if !self
                    .staged_as_expected(zone, &target.service, changes)
                    .await?
                {
                    return Err(refusal(
                        NOT_AS_EXPECTED,
                        Some(Rejection::StagedChangesNotAsExpected),
                    ));
                }
                true
            }
        };
        // The last safe point (design section 3.9): the reads are done, the requests that
        // change the zone follow, and they and the listing that settles their outcome are one
        // settling section.
        stop::point(stop::at::SETTLE)?;
        stop::settling(|| self.resolve(zone, &target.service, commit)).await
    }

    /// The commit or rollback of [`Nicru::settle_zone`] and what settles its outcome.
    async fn resolve(
        &self,
        zone: &DomainName,
        service: &str,
        commit: bool,
    ) -> Result<Settled, Error> {
        let failed = if commit {
            self.attempts(|| self.api.commit(service, zone)).await
        } else {
            self.attempts(|| self.api.rollback(service, zone)).await
        };
        let done = if commit {
            Settled::Committed
        } else {
            Settled::RolledBack
        };
        let failed = match failed {
            Ok(()) => {
                self.unmark(zone);
                if commit {
                    keep();
                }
                return Ok(done);
            }
            Err(failed) => failed,
        };
        if failed.possibly {
            keep();
        }
        // An attempt whose answer was lost may have been applied: a zone found clean now is
        // settled. A stated refusal is the provider's answer to what is staged; it is still
        // listed, because an earlier attempt of unknown outcome may have emptied the zone.
        if (failed.possibly || !failed.stated) && self.staged_now(zone).await == Some(false) {
            self.unmark(zone);
            return Ok(done);
        }
        if failed.possibly {
            // An attempt may have been applied: what is staged now may be another writer's, and
            // a mark of this context from before no longer stands for it. Left confirmed, it
            // would let the next operation commit or roll back what it cannot show to be its own
            // (found by the review of 2026-12-08): the mark becomes unconfirmed, and the zone is
            // refused while it has staged changes.
            self.doubt(zone);
        }
        if failed.stated {
            return Err(failed.last.with_maybe_applied(failed.possibly));
        }
        let cause = &failed.last;
        let tried = failed.tried();
        Err(Error::Transient {
            detail: self.api.detail(&format!(
                "the staged changes are not settled {tried}; the zone still shows staged \
                 changes, or could not be listed ({cause})"
            )),
            maybe_applied: failed.possibly,
        })
    }

    /// Whether the staged zone differs from the published one by exactly `changes`
    /// (`staged.rs`). `false` also when a view cannot be read.
    async fn staged_as_expected(
        &self,
        zone: &DomainName,
        service: &str,
        changes: &[crate::staged::StagedChange],
    ) -> Result<bool, Error> {
        let listing = self.api.records(service, zone).await?;
        if listing.has_changes != Some(true) {
            // The zone emptied between the lookup and the listing: nothing to commit as named.
            return Ok(false);
        }
        let Some(latest) = self.api.revisions(service, zone).await?.into_iter().max() else {
            return Ok(false);
        };
        let file = self.api.revision(service, zone, latest).await?;
        let Some((published, default_ttl)) = staged::zone_file_view(&file, zone) else {
            return Ok(false);
        };
        let Some(staged_view) = staged::staged_view(&listing, zone, default_ttl) else {
            return Ok(false);
        };
        Ok(staged::differs_by_exactly(
            &published,
            &staged_view,
            changes,
        ))
    }

    fn check_zone(&self, zones: &[Zone], zone: &DomainName) -> ZoneCheck {
        match lookup(zones, zone) {
            Lookup::Found(found) if found.has_changes => {
                let detail = match self.mark_of(zone) {
                    Some(Mark {
                        pending: Pending::Rollback,
                        unsure: true,
                        ..
                    }) => UNCONFIRMED_CHANGES,
                    Some(Mark {
                        pending: Pending::Commit,
                        unsure: true,
                        confirmed: true,
                    }) => OWN_CHANGES_UNSURE,
                    Some(mark) if mark.confirmed => OWN_CHANGES,
                    Some(_) => UNCONFIRMED_CHANGES,
                    None => FOREIGN_CHANGES,
                };
                ZoneCheck::new(zone.clone(), true, Some(Detail::constant(detail)))
            }
            Lookup::Found(_) => ZoneCheck::new(zone.clone(), true, None),
            Lookup::Missing => ZoneCheck::new(zone.clone(), false, None),
            Lookup::Secondary => {
                ZoneCheck::new(zone.clone(), false, Some(Detail::constant(ZONE_SECONDARY)))
            }
            Lookup::Ambiguous => {
                ZoneCheck::new(zone.clone(), false, Some(Detail::constant(ZONE_AMBIGUOUS)))
            }
        }
    }
}

/// Why the attempts of a commit or a rollback ended without a success ([`Nicru::attempts`]).
struct Failed {
    /// The error of the last attempt.
    last: Error,
    /// An attempt may have been carried out: it was neither refused by its answer nor
    /// certainly unsent.
    possibly: bool,
    /// The last attempt was answered with a stated refusal (`EditError::stated`), which ended
    /// the attempts.
    stated: bool,
    /// The grace period of a stop ended the attempts before all were made (design section
    /// 3.9).
    cut: bool,
}

impl Failed {
    /// How the attempts ended, for the text of the error.
    fn tried(&self) -> &'static str {
        if self.cut {
            "because the grace period of the stop ended the attempts"
        } else {
            "after three attempts"
        }
    }
}

/// What a lookup by name found.
enum Lookup {
    Found(Zone),
    Missing,
    Secondary,
    Ambiguous,
}

/// The zone named `zone` among `zones`: the one of a DNS-master service. The listing covers
/// every service of the contract, so a name can appear more than once. A zone is addressed by
/// its service and its name (`Api::zone_url`), so an entry of a service that an earlier entry
/// of the name had is the same zone listed again, and only different services are several
/// zones. Only the zone found is copied out of the listing.
fn lookup(zones: &[Zone], zone: &DomainName) -> Lookup {
    let mut named = zones
        .iter()
        .filter(|z| z.name.as_ref() == Some(zone))
        .peekable();
    let any = named.peek().is_some();
    let mut services = BTreeSet::new();
    let mut primary = named
        .filter(|z| z.primary)
        .filter(|z| services.insert(z.service.as_str()));
    match (primary.next(), primary.next()) {
        (Some(found), None) => Lookup::Found(found.clone()),
        (Some(_), Some(_)) => Lookup::Ambiguous,
        (None, _) if any => Lookup::Secondary,
        (None, _) => Lookup::Missing,
    }
}

/// The client's refusal with a fixed text and no typed reason (an ordinary refusal).
pub(super) fn rejected(text: &'static str) -> Error {
    refusal(text, None)
}

/// The refusal of a zone that holds staged changes this context holds no mark for
/// ([`Rejection::ForeignStagedChanges`]).
pub(super) fn foreign(text: &'static str) -> Error {
    refusal(text, Some(Rejection::ForeignStagedChanges))
}

/// The refusal of a zone whose staged changes this context may have made but cannot show to
/// be its own ([`Rejection::OwnStagedChangesUnknown`]).
pub(super) fn own_unknown(text: &'static str) -> Error {
    refusal(text, Some(Rejection::OwnStagedChangesUnknown))
}

fn refusal(text: &'static str, reason: Option<Rejection>) -> Error {
    Error::Rejected {
        status: None,
        detail: Detail::constant(text),
        code: None,
        maybe_applied: false,
        reason,
    }
}

impl crate::admission::Admitted for Nicru {
    fn admission(&self) -> &crate::admission::Admission {
        &self.admission
    }

    fn timing(&self) -> crate::bounds::Timing {
        // nic.ru's chains (`bounds.rs`).
        crate::bounds::Timing::new(&self.admission)
            .paced(std::time::Duration::from_millis(
                self.config.min_request_interval_ms,
            ))
            .tokens()
            .nicru()
    }
}

impl Provider for Nicru {
    fn id(&self) -> ProviderId {
        ProviderId::Nicru
    }

    fn time_bound(
        &self,
        operation: crate::Operation,
        grace: Option<std::time::Duration>,
    ) -> crate::TimeBound {
        crate::bounds::time_bound(crate::admission::Admitted::timing(self), operation, grace)
    }

    /// Exchanges the credentials for a new token, even when one is cached, and lists the zones
    /// once. A zone with staged changes is reported as found, with a detail that says whose
    /// they are as far as this process knows.
    async fn check<'a>(
        &self,
        zones: impl IntoIterator<Item = &'a DomainName> + Send,
    ) -> Result<CheckReport, Error> {
        let zones: Vec<DomainName> = zones.into_iter().cloned().collect();
        Call::check(zones.len())
            .observe(self, || async {
                let zones = zones.as_slice();
                self.api.authenticate().await?;
                let listed = self.api.zones().await?;
                let checks = zones
                    .iter()
                    .map(|zone| self.check_zone(&listed, zone))
                    .collect();
                Ok(CheckReport::new(true, checks))
            })
            .await
    }

    /// Every zone of a DNS-master service of the contract, each name once.
    async fn list_zones(&self) -> Result<Vec<ZoneInfo>, Error> {
        Call::list_zones()
            .observe(self, || async {
                let names: BTreeSet<DomainName> = self
                    .api
                    .zones()
                    .await?
                    .into_iter()
                    .filter(|z| z.primary)
                    .filter_map(|z| z.name)
                    .collect();
                Ok(names.into_iter().map(ZoneInfo::new).collect())
            })
            .await
    }

    async fn add_txt_value(
        &self,
        zone: &DomainName,
        name: &DomainName,
        value: &Txt,
        ttl: Option<RrsetTtl>,
    ) -> Result<AddOutcome, Error> {
        let op = Op::new(self);
        Call::add_txt_value(zone, name)
            .observe(self, || {
                tracked(self, zone, || {
                    values::add_per_record(&op, zone, name, value, ttl)
                })
            })
            .await
    }

    async fn remove_txt_value(
        &self,
        zone: &DomainName,
        name: &DomainName,
        value: &Txt,
    ) -> Result<RemoveOutcome, Error> {
        let op = Op::new(self);
        Call::remove_txt_value(zone, name)
            .observe(self, || {
                tracked(self, zone, || {
                    values::remove_per_record(&op, zone, name, value)
                })
            })
            .await
    }

    /// Lists the zones once and reads the mark of the zone; takes no lock and sends nothing
    /// that changes the zone.
    async fn staged_state(&self, zone: &DomainName) -> Result<StagedState, Error> {
        Call::staged_state(zone)
            .observe(self, || async {
                let found = self.resolve_zone(zone).await?;
                let mark = self.mark_of(zone).map(|mark| StagedMark {
                    pending: match mark.pending {
                        Pending::Commit => PendingResolution::Commit,
                        Pending::Rollback => PendingResolution::Rollback,
                    },
                    confirmed: mark.confirmed,
                    unsure: mark.unsure,
                });
                Ok(StagedState::new(zone.clone(), found.has_changes, mark))
            })
            .await
    }

    /// Under the zone lock (design section 11.3): looks the zone up, and for
    /// [`Resolution::CommitIf`] compares the staged zone with the published one
    /// (`staged.rs`), then commits or rolls back, up to three attempts each. Sets no mark;
    /// clears the mark of the zone once the zone is found clean.
    async fn settle_staged(
        &self,
        zone: &DomainName,
        resolution: Resolution<'_>,
    ) -> Result<Settled, Error> {
        Call::settle_staged(zone)
            .observe(self, || {
                tracked(self, zone, || self.settle_zone(zone, resolution))
            })
            .await
    }

    /// Every record of the zone. Staged changes this process left behind are committed or
    /// rolled back first, as their mark says; refused (`Error::Rejected`) while the zone has
    /// other staged changes: the listing would show them as if they were published.
    async fn list_rrsets(&self, zone: &DomainName) -> Result<ZoneListing, Error> {
        Call::list_rrsets(zone)
            .observe(self, || {
                tracked(self, zone, || {
                    self.list_zone(zone, crate::record::TxtBoundaries::Joined)
                })
            })
            .await
    }

    /// Settles this process's own staged changes first and refuses (`Error::Rejected`) a zone
    /// with other staged changes, as `list_rrsets`.
    async fn get_rrset(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<Option<RrSet>, Error> {
        let op = RecordOp::reading(self);
        Call::get_rrset(zone, name, rtype)
            .observe(self, || {
                tracked(self, zone, || {
                    rrsets::get_per_record(&op, zone, name, rtype)
                })
            })
            .await
    }

    /// Stages every edit of the replacement, then publishes them with one commit; an operation
    /// that fails before its commit has its staged edits rolled back.
    async fn set_rrset(
        &self,
        zone: &DomainName,
        rrset: &RrSet,
        expect: Expect<'_>,
    ) -> Result<SetOutcome, Error> {
        Call::set_rrset(zone, rrset)
            .observe(self, || {
                tracked(self, zone, || async {
                    let op = RecordOp::writing(self);
                    let result = rrsets::set_per_record(&op, zone, rrset, expect).await;
                    op.finish(zone, result).await
                })
            })
            .await
    }

    /// Stages the deletion of every record of the rrset, then publishes them with one commit; an
    /// operation that fails before its commit has its staged edits rolled back.
    async fn delete_rrset(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        expect: Expect<'_>,
    ) -> Result<DeleteOutcome, Error> {
        Call::delete_rrset(zone, name, rtype)
            .observe(self, || {
                tracked(self, zone, || async {
                    let op = RecordOp::writing(self);
                    let result = rrsets::delete_per_record(&op, zone, name, rtype, expect).await;
                    op.finish(zone, result).await
                })
            })
            .await
    }

    async fn list_rrsets_with(
        &self,
        zone: &DomainName,
        txt: crate::record::TxtBoundaries,
    ) -> Result<ZoneListing, Error> {
        Call::list_rrsets(zone)
            .observe(self, || tracked(self, zone, || self.list_zone(zone, txt)))
            .await
    }

    async fn get_rrset_with(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        txt: crate::record::TxtBoundaries,
    ) -> Result<Option<RrSet>, Error> {
        let op = RecordOp::reading(self);
        Call::get_rrset(zone, name, rtype)
            .observe(self, || {
                tracked(self, zone, || {
                    rrsets::get_per_record_with(&op, zone, name, rtype, txt)
                })
            })
            .await
    }

    /// The SOA record of the zone listing (`soa.rs`).
    async fn get_soa(&self, zone: &DomainName) -> Result<crate::record::SoaFields, Error> {
        let op = RecordOp::reading(self);
        Call::get_soa(zone)
            .observe(self, || {
                tracked(self, zone, || crate::soa::get_soa(&op, zone))
            })
            .await
    }

    async fn update_soa(
        &self,
        zone: &DomainName,
        update: &crate::record::SoaFields,
    ) -> Result<SetOutcome, Error> {
        let _ = update;
        Call::update_soa(zone).unsupported(self).await
    }
}

/// Builds the client from stored configuration: deserializes both objects and calls
/// [`Nicru::new`].
pub(crate) fn from_json(
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<Nicru, Error> {
    let (settings, credentials) = stored::parse(settings, credentials, &config::STORED_FORM)?;
    Nicru::new(settings, credentials, ctx)
}
