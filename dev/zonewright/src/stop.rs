//! A cooperative stop of provider calls at safe points (design section 3.9): [`StopSignal`], the
//! view [`Stoppable`] that runs a client's calls under one, and the checks the shared layers and
//! the clients place.
//!
//! A call is its future, and the crate hands no work to another task, so the stop reaches the
//! code deep inside a call the way the record of applied writes does (`crate::applied`): the view
//! puts a scope in a thread-local slot around every poll of the call's future, and the code that
//! waits, reads or is about to take a step looks at the slot. Without a scope every check is a
//! no-op, so a call made without the view behaves as before.
//!
//! Inside a call there are two kinds of region:
//!
//! - outside a settling section, a fired stop ends the call at its next safe point: a wait
//!   ([`interruptible`], [`pause`]), a request that only reads (abandoned in flight), and the
//!   explicit points the layers place before each step ([`point`], [`before_request`]);
//! - inside a settling section ([`settling`]), which a client enters where an interruption would
//!   leave a state it does not accept (nic.ru from its mark to the end of the step), the stop is
//!   not observed, except that once the grace period of the stop has passed no new request is
//!   started and waits end at once.
//!
//! A request that changes the provider's state is never abandoned while it is in flight, in
//! either region.

// Design section 9.2: the transport, the layers and the clients use the checks; with a private
// layer feature enabled by itself only some of them are compiled.
#![cfg_attr(not(feature = "all-providers"), allow(dead_code))]

use std::cell::Cell;
use std::fmt;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::Poll;
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::{Instant, Sleep};

use crate::error::{Error, StopCause};
use crate::name::DomainName;
use crate::provider::{
    AddOutcome, CheckReport, DeleteOutcome, Expect, Provider, RemoveOutcome, SetOutcome, ZoneInfo,
    ZoneListing,
};
use crate::record::{RecordType, RrSet, RrsetTtl, SoaFields, Txt, TxtBoundaries};
use crate::redact::Detail;
use crate::staged::{Resolution, Settled, StagedState};

/// The texts of [`Error::Stopped`]: where a call stopped. Constants, so that a detail names the
/// place and nothing from a request.
pub(crate) mod at {
    /// The view found the stop fired at the first poll of the call.
    pub(crate) const START: &str = "the call was stopped before it started; nothing was sent";
    /// A wait in the queue of the client's cap on calls at a time
    /// (`ContextOptions::max_concurrent_calls`); nothing was sent.
    pub(crate) const ADMISSION: &str =
        "stopped while waiting for the client's cap on calls at a time; nothing was sent";
    /// A wait for the per-name lock or for nic.ru's zone lock.
    pub(crate) const LOCK: &str = "stopped while waiting for the lock of the name or the zone";
    /// A wait at the client's request pacing.
    pub(crate) const PACING: &str = "stopped while waiting for the client's request pacing";
    /// A wait for a token, or the token exchange.
    pub(crate) const TOKEN: &str = "stopped while waiting for a token";
    /// A wait for a request another call is making that this call would use (a lookup kept
    /// for the client, a listing another read of the call makes).
    pub(crate) const OTHER: &str = "stopped while waiting for a request another call is making";
    /// Before an attempt of a request.
    pub(crate) const REQUEST: &str = "stopped before a request was sent";
    /// A request that only reads, abandoned in flight.
    pub(crate) const READ: &str = "stopped while a request that only reads was in flight";
    /// A wait before the transport repeats a request.
    pub(crate) const REPEAT: &str = "stopped while waiting to repeat a request";
    /// A wait between two looks at a provider-side operation.
    pub(crate) const POLL: &str =
        "stopped while waiting for the provider's operation to finish; the write was accepted";
    /// A pause of a client of its own.
    pub(crate) const PAUSE: &str = "stopped during a pause of the client";
    /// Before a write of an operation, after its read.
    pub(crate) const WRITE: &str = "stopped after the read and before the write";
    /// Before the next step of an operation of several requests.
    pub(crate) const STEP: &str = "stopped before the next step of the operation";
    /// Before an operation is run again after a conflict.
    pub(crate) const RERUN: &str = "stopped before the operation was run again after a conflict";
    /// Before nic.ru commits or rolls back staged changes.
    pub(crate) const SETTLE: &str =
        "stopped before the staged changes of the zone were committed or rolled back";
    /// The grace period ended a settling section.
    pub(crate) const GRACE: &str =
        "the grace period of the stop ended before the call had settled what it changed";
}

// ---- The public handle and view --------------------------------------------------------------

/// What clones of one signal share.
#[derive(Debug, Default)]
struct Shared {
    /// Set by the first [`StopSignal::stop`].
    fired: AtomicBool,
    /// When the first [`StopSignal::stop`] was called.
    at: OnceLock<Instant>,
    /// Wakes the waits of the calls under the signal.
    notify: Notify,
}

impl Shared {
    fn fire(&self) {
        // The instant first, so that whoever sees the flag also sees the instant.
        let _ = self.at.set(Instant::now());
        self.fired.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    fn stopped_at(&self) -> Option<Instant> {
        if self.fired.load(Ordering::SeqCst) {
            self.at.get().copied()
        } else {
            None
        }
    }
}

/// A cooperative stop for provider calls made through a [`Stoppable`]: a signal, an optional
/// deadline and an optional grace period (design section 3.9).
///
/// Cheap to clone; clones share the signal, so a handle kept by the application's shutdown
/// path stops every call made under it or under a handle derived from it with
/// [`StopSignal::within`] or [`StopSignal::with_grace`]. Only `std::time::Duration` appears in
/// the API; the deadline is kept on `tokio`'s clock, so a test with a paused clock controls it.
///
/// # The bound a stop gives
///
/// [`Provider::time_bound`] gives it, for each operation of each client: the time from the
/// instant the signal fires (by [`StopSignal::stop`] or by its deadline) to the call's return,
/// and a whole call under a deadline. It follows from the crate's algorithm and the
/// application's settings (the context's timeouts, the client's pacing interval,
/// [`ContextOptions::max_concurrent_calls`](crate::ContextOptions::max_concurrent_calls) and the
/// grace period), not from how fast the provider answers.
///
/// For work bounded by the grace period (design section 3.7), the call returns by `D + g + T`,
/// where `D` is when the signal fired after the call started, `g` the grace period and `T` the
/// longest single request attempt (`request_timeout`, or `connect_timeout + request_timeout`
/// for RFC 2136). The queue of
/// the cap, lock queues, request pacing, waits for a token (another call's exchange included),
/// retries and their waits, polling and paging are cut by the stop or happen before it. One part
/// runs past the grace period: the replacement of a record of a single-record type by a delete
/// and a create, once its delete has started, completes its create, so that the name is never
/// left without its record. Without a grace period, `g` is replaced by what the call is still
/// settling: nothing beyond the attempt in flight at most clients, the closing zone refresh at
/// OVHcloud, the subdomain and the record at Timeweb Cloud, a single-record replacement at a
/// per-record client, and at nic.ru the commit or rollback in progress, which at the default
/// settings can take minutes. At nic.ru the number of records to remove while repairing a
/// singleton can depend on the zone. Its `set_rrset` therefore reports
/// [`Unbounded::StepsNotCounted`](crate::Unbounded::StepsNotCounted) even with grace; its
/// `delete_rrset` reports that reason without grace.
///
/// Inside a section the stop does not cut, each attempt also waits, uncut, at the client's
/// request pacing behind the client's other calls and for tokens they are exchanging. Under a
/// cap of `N` calls those are at most `N − 1`, which the bound counts (`N × I` at the pacing per
/// attempt, `I` the interval). For a counted section whose wait depends on the cap, an absent
/// cap gives [`Unbounded::NoConcurrencyCap`](crate::Unbounded::NoConcurrencyCap). These bounds
/// assume the executor polls the admitted calls ahead of such a wait when they wake.
///
/// # Example
///
/// ```
/// use std::time::Duration;
/// use zonewright::StopSignal;
///
/// // Fired by the service's stop handler.
/// let shutdown = StopSignal::new();
/// // One job: at most two minutes, and at most 20 s more to settle what it staged.
/// let job = shutdown.within(Duration::from_secs(120)).with_grace(Duration::from_secs(20));
/// assert!(!job.is_stopped());
/// shutdown.stop();
/// assert!(job.is_stopped());
/// ```
#[derive(Clone)]
pub struct StopSignal {
    shared: Arc<Shared>,
    deadline: Option<Instant>,
    grace: Option<Duration>,
}

impl StopSignal {
    /// A signal that has not fired, without a deadline and without a grace period.
    #[must_use]
    pub fn new() -> StopSignal {
        StopSignal {
            shared: Arc::new(Shared::default()),
            deadline: None,
            grace: None,
        }
    }

    /// A new signal that also fires `budget` from now. A budget beyond what the clock can
    /// represent is no deadline.
    #[must_use]
    pub fn after(budget: Duration) -> StopSignal {
        StopSignal::new().within(budget)
    }

    /// The same signal (stopping either handle stops both) with a deadline `budget` from now,
    /// or with the deadline this handle has if that is earlier. The grace period is kept.
    #[must_use]
    pub fn within(&self, budget: Duration) -> StopSignal {
        let candidate = Instant::now().checked_add(budget);
        let deadline = match (self.deadline, candidate) {
            (Some(current), Some(new)) => Some(current.min(new)),
            (current, new) => current.or(new),
        };
        StopSignal {
            shared: Arc::clone(&self.shared),
            deadline,
            grace: self.grace,
        }
    }

    /// The same signal with a grace period: once the signal has fired, a call that is still
    /// settling what it changed (nic.ru: committing or rolling back its staged edits) starts no
    /// new request after `grace` has passed, and its waits end at that instant. A request
    /// already in flight then is not abandoned. Without a grace period, settling runs to its
    /// end. A call cut this way returns [`Error::Stopped`] with `unsettled` true when it left
    /// changes of its own staged; [`Provider::settle_staged`] resolves them, also after a
    /// restart.
    #[must_use]
    pub fn with_grace(&self, grace: Duration) -> StopSignal {
        StopSignal {
            shared: Arc::clone(&self.shared),
            deadline: self.deadline,
            grace: Some(grace),
        }
    }

    /// Fires the signal: every call under this handle, a clone of it or a handle made from it,
    /// stops at its next safe point. Waiting calls are woken at once. Idempotent.
    pub fn stop(&self) {
        self.shared.fire();
    }

    /// True once the signal has fired or the deadline has passed.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.shared.fired.load(Ordering::SeqCst)
            || self
                .deadline
                .is_some_and(|deadline| deadline <= Instant::now())
    }

    /// The time left until the deadline: `None` without one, zero once it has passed.
    #[must_use]
    pub fn remaining(&self) -> Option<Duration> {
        self.deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }

    /// The grace period, if one was set.
    #[must_use]
    pub fn grace(&self) -> Option<Duration> {
        self.grace
    }
}

impl Default for StopSignal {
    fn default() -> StopSignal {
        StopSignal::new()
    }
}

impl fmt::Debug for StopSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StopSignal")
            .field("stopped", &self.is_stopped())
            .field("remaining", &self.remaining())
            .field("grace", &self.grace)
            .finish()
    }
}

/// A view of a provider client whose every call runs under a [`StopSignal`] (design section
/// 3.9).
///
/// `Stoppable` implements [`Provider`] by forwarding each method to the client; `id` and
/// `capabilities` are the client's. It works for every client of the crate and for
/// [`AnyProvider`](crate::AnyProvider). It is the way to bound a call from inside, where
/// dropping the future is not safe ([`Capabilities::cancel_safe`] false: nic.ru) or where the
/// application wants a typed result instead of a dropped call.
///
/// # Where a call stops
///
/// Once the signal has fired, a call returns [`Error::Stopped`] at its next safe point: at its
/// start; while it waits (in the queue of the client's cap on calls at a time, for the lock of a
/// name or a zone, at the client's request pacing, for
/// a token, before a repeat, between two looks at a provider-side operation, in a pause of the
/// client); while a request that only reads is in flight, which is abandoned; and before each
/// step of the operation. A request that changes the provider's state is never abandoned while
/// it is in flight: its answer is read and decides the result. A call whose steps all completed
/// returns what it would have returned without the stop, success or error.
///
/// Some steps are settling sections, which a stop does not interrupt: at nic.ru the edit and
/// the commit that publishes it, or the rollback of the edits of a record-level operation that
/// stopped part-way; at OVHcloud the zone refresh that publishes what a write stored; at Timeweb
/// Cloud the subdomain a create needs and the create; at a per-record provider the delete and
/// the create that replace the record of a single-record type (CNAME, DNAME). With a grace
/// period ([`StopSignal::with_grace`]) a settling section starts no new request once the grace
/// period after the stop has passed, with one exception: a single-record replacement whose delete
/// has started sends its create whatever the grace period. A Timeweb Cloud section cut by the
/// grace period can leave the subdomain without the record it was added for, which a repeat
/// creates.
///
/// # What the application may assume after `Error::Stopped`
///
/// - No request of the call is in flight at the client: the call returned, and nothing of it
///   runs in the background. A write sent before the stop may still be carried out by the
///   provider where its answer was not read, as after an `Error::Transient`.
/// - [`Error::maybe_applied`] false: nothing the call did changed the provider's state, and
///   nothing of the call is staged. At nic.ru this includes a record-level call whose edits
///   were rolled back after the stop, when the published zone read after the rollback is the
///   one the call read before its first edit.
/// - `maybe_applied` true: a prefix of the call's steps was carried out. A TXT value added may
///   be present; of the records that held a value removed, some may be deleted. A whole-set
///   write left the old set or the new one, and at a provider that completes writes
///   asynchronously ([`Capabilities::asynchronous`]) the provider may still be applying it. A
///   per-record replacement left old values with some new ones, or new values with some old
///   ones; of a single-record type, the old record or the new one. At nic.ru each TXT edit is
///   committed on its own, so a prefix of the edits is published.
/// - `unsettled` true (nic.ru and OVHcloud only, and only when a grace period cut the settling
///   or the settling failed): the zone holds changes that are neither published nor discarded.
///   At nic.ru they are this call's staged edits: in this process the next operation in the
///   zone settles them or refuses the zone
///   ([`Rejection::OwnStagedChangesUnknown`](crate::Rejection)); in any process the application
///   resolves them from its journal with [`Provider::settle_staged`]. At OVHcloud they are record
///   changes stored by this client that still owe the zone refresh (this call's, or an earlier
///   operation's of the client: the flag is kept per zone and client, so it can overstate, never
///   understate); the client's next operation in the zone refreshes, and the next write in the
///   zone of any client publishes them.
/// - Repeating the call converges (design section 3.2), with the nic.ru exception above.
///
/// # Limits
///
/// The stop reaches the code of a call because the call's future is polled inside the view.
/// Each call of the view boxes the client's future, as [`AnyProvider`](crate::AnyProvider)
/// does: one allocation per call. The type of the view's future ends at the box, so it is a
/// few hundred bytes whatever the client, and awaiting a call through the view adds nothing to
/// the depth at which the compiler meets its `recursion_limit` beyond what the client's own
/// future needs (see "Futures" at `AnyProvider`).
///
/// An implementation of [`Provider`] outside the crate observes only the check at the start of
/// the call. A call stopped at its start sends nothing and emits no operation event, like a
/// future that was never polled; every other stopped call emits its event with the outcome
/// `stopped`.
///
/// [`Capabilities::cancel_safe`]: crate::Capabilities::cancel_safe
/// [`Capabilities::asynchronous`]: crate::Capabilities::asynchronous
#[derive(Debug)]
pub struct Stoppable<'a, P> {
    client: &'a P,
    stop: StopSignal,
}

impl<P> Clone for Stoppable<'_, P> {
    fn clone(&self) -> Self {
        Stoppable {
            client: self.client,
            stop: self.stop.clone(),
        }
    }
}

impl<'a, P: Provider> Stoppable<'a, P> {
    /// `client`, with every call made through the result under `stop`.
    #[must_use]
    pub fn new(client: &'a P, stop: StopSignal) -> Stoppable<'a, P> {
        Stoppable { client, stop }
    }

    /// The client.
    #[must_use]
    pub fn client(&self) -> &'a P {
        self.client
    }

    /// The stop the calls run under.
    #[must_use]
    pub fn stop_signal(&self) -> &StopSignal {
        &self.stop
    }
}

/// `work` behind a box, as `AnyProvider` boxes a client's future: one allocation. The type of
/// a future that holds the result ends at the box, so the compiler's layout of an
/// application's `async fn` that awaits it does not descend through the layers of `work`. Past
/// the compiler's `recursion_limit` that descent is a hard error on stable compilers ("queries
/// overflow the depth limit"): before either box, a nic.ru write through the view, awaited in
/// one `async fn` of an application, exceeded the default limit. The nic.ru client's box
/// around its work (`tracked`) is what lets every client fit today (`tests/future_depth.rs`);
/// the view's box keeps the view from adding depth or size of its own whatever the client,
/// which `tests/future_size.rs` holds (the view's futures under 512 bytes, which only a box
/// allows). A test of depth cannot hold the view's box: a future of the test crate deep enough
/// to need it meets the limit of its own `Send` proof first.
pub(crate) fn boxed<'f, T>(
    work: impl Future<Output = Result<T, Error>> + Send + 'f,
) -> Pin<Box<dyn Future<Output = Result<T, Error>> + Send + 'f>> {
    Box::pin(work)
}

impl<P: Provider> Provider for Stoppable<'_, P> {
    fn id(&self) -> crate::ProviderId {
        self.client.id()
    }

    fn capabilities(&self) -> &'static crate::Capabilities {
        self.client.capabilities()
    }

    fn time_bound(&self, operation: crate::Operation, grace: Option<Duration>) -> crate::TimeBound {
        self.client.time_bound(operation, grace)
    }

    async fn check<'a>(
        &self,
        zones: impl IntoIterator<Item = &'a DomainName> + Send,
    ) -> Result<CheckReport, Error> {
        // Collected before the first `.await`, as the trait asks of an implementation. The box
        // (`boxed`) also matters here for a second reason: the type of the client's future
        // names the lifetime of the zones, and a caller's proof that the view's future is `Send`
        // would otherwise meet a limitation of the compiler (rust-lang/rust#100013).
        let zones: Vec<&DomainName> = zones.into_iter().collect();
        run(&self.stop, || boxed(self.client.check(zones))).await
    }

    async fn list_zones(&self) -> Result<Vec<ZoneInfo>, Error> {
        run(&self.stop, || boxed(self.client.list_zones())).await
    }

    async fn list_rrsets(&self, zone: &DomainName) -> Result<ZoneListing, Error> {
        run(&self.stop, || boxed(self.client.list_rrsets(zone))).await
    }

    async fn list_rrsets_with(
        &self,
        zone: &DomainName,
        txt: TxtBoundaries,
    ) -> Result<ZoneListing, Error> {
        run(&self.stop, || {
            boxed(self.client.list_rrsets_with(zone, txt))
        })
        .await
    }

    async fn get_rrset(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<Option<RrSet>, Error> {
        run(&self.stop, || {
            boxed(self.client.get_rrset(zone, name, rtype))
        })
        .await
    }

    async fn get_rrset_with(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        txt: TxtBoundaries,
    ) -> Result<Option<RrSet>, Error> {
        run(&self.stop, || {
            boxed(self.client.get_rrset_with(zone, name, rtype, txt))
        })
        .await
    }

    async fn set_rrset(
        &self,
        zone: &DomainName,
        rrset: &RrSet,
        expect: Expect<'_>,
    ) -> Result<SetOutcome, Error> {
        run(&self.stop, || {
            boxed(self.client.set_rrset(zone, rrset, expect))
        })
        .await
    }

    async fn delete_rrset(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        expect: Expect<'_>,
    ) -> Result<DeleteOutcome, Error> {
        run(&self.stop, || {
            boxed(self.client.delete_rrset(zone, name, rtype, expect))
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
        run(&self.stop, || {
            boxed(self.client.add_txt_value(zone, name, value, ttl))
        })
        .await
    }

    async fn remove_txt_value(
        &self,
        zone: &DomainName,
        name: &DomainName,
        value: &Txt,
    ) -> Result<RemoveOutcome, Error> {
        run(&self.stop, || {
            boxed(self.client.remove_txt_value(zone, name, value))
        })
        .await
    }

    async fn staged_state(&self, zone: &DomainName) -> Result<StagedState, Error> {
        run(&self.stop, || boxed(self.client.staged_state(zone))).await
    }

    async fn settle_staged(
        &self,
        zone: &DomainName,
        resolution: Resolution<'_>,
    ) -> Result<Settled, Error> {
        run(&self.stop, || {
            boxed(self.client.settle_staged(zone, resolution))
        })
        .await
    }

    async fn get_soa(&self, zone: &DomainName) -> Result<SoaFields, Error> {
        run(&self.stop, || boxed(self.client.get_soa(zone))).await
    }

    async fn update_soa(&self, zone: &DomainName, update: &SoaFields) -> Result<SetOutcome, Error> {
        run(&self.stop, || boxed(self.client.update_soa(zone, update))).await
    }
}

// ---- The scope of a call ---------------------------------------------------------------------

/// What one call under a view observed, shared by the call's scope and its settling sections.
#[derive(Debug, Default)]
struct Record {
    /// The cause of the first stop the call observed: 0 none, 1 signal, 2 deadline.
    observed: AtomicU8,
    /// Where the call first stopped.
    first: OnceLock<&'static str>,
    /// A client reported that the call leaves changes of its own unsettled.
    unsettled: AtomicBool,
    /// The explicit points the call passed, for the tests that stop a call at each of them.
    #[cfg(test)]
    probe: std::sync::Mutex<Probe>,
}

/// The explicit points a call passed outside settling sections ([`point`]), and the one at which
/// the test fires the stop: the tests enumerate the safe points from the code's own list.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Probe {
    /// Fire the call's signals at the point with this index (0-based), before it is checked.
    pub(crate) fire_at: Option<usize>,
    /// Where each point passed is, in order: the file and the line of the call of [`point`].
    pub(crate) seen: Vec<(&'static str, u32)>,
}

/// Runs the future `make` builds under `stop` as [`run`] does, with the stop fired at the
/// explicit point with index `fire_at`; returns the result and the points the call passed.
#[cfg(test)]
pub(crate) async fn run_probed<T, M, F>(
    stop: &StopSignal,
    fire_at: Option<usize>,
    make: M,
) -> (Result<T, Error>, Vec<(&'static str, u32)>)
where
    M: FnOnce() -> F,
    F: Future<Output = Result<T, Error>>,
{
    let record = std::sync::Mutex::new(None::<Arc<Record>>);
    let result = run(stop, || async {
        if let Some(scope) = current() {
            if let Ok(mut probe) = scope.record.probe.lock() {
                probe.fire_at = fire_at;
            }
            if let Ok(mut slot) = record.lock() {
                *slot = Some(Arc::clone(&scope.record));
            }
        }
        make().await
    })
    .await;
    let seen = record
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
        .and_then(|record| record.probe.lock().ok().map(|probe| probe.seen.clone()))
        .unwrap_or_default();
    (result, seen)
}

/// Every call of [`point`] in the library code of `source`, the text of the file `file` (as
/// `file!()` names it): what a test that stops a call at each point has to reach.
#[cfg(test)]
pub(crate) fn points_in(
    file: &'static str,
    source: &str,
) -> std::collections::BTreeSet<(&'static str, u32)> {
    let mut points = std::collections::BTreeSet::new();
    for (at, line) in source.lines().enumerate() {
        let code = line.split("//").next().unwrap_or_default();
        if code.trim_start().starts_with("#[cfg(test)]")
            && source
                .lines()
                .nth(at + 1)
                .is_some_and(|next| next.trim_start().starts_with("mod tests"))
        {
            break;
        }
        if code.contains("stop::point(") || code.contains(" point(at::") {
            points.insert((file, u32::try_from(at + 1).unwrap_or(u32::MAX)));
        }
    }
    points
}

/// The stop a call runs under, as the code inside it sees it.
#[derive(Debug)]
struct Scope {
    /// Every signal the call observes: one per view the call is nested in.
    signals: Vec<Arc<Shared>>,
    /// The earliest deadline of those views.
    deadline: Option<Instant>,
    /// An independent inspector deadline. Later stops have no effect on the call.
    stop_by: Option<Instant>,
    /// The shortest grace period of those views.
    grace: Option<Duration>,
    /// Inside a settling section.
    settling: bool,
    /// What the call observed.
    record: Arc<Record>,
}

/// What ends a wait.
#[derive(Clone, Copy)]
enum Limit {
    /// The stop firing.
    Fire,
    /// The grace period after the stop passing.
    Grace(Duration),
}

impl Scope {
    /// The scope of a call made through a view with `stop`, nested in `outer` if there is one
    /// (rule 11 of design section 3.9: either signal, the earlier deadline, the shorter grace).
    fn for_call(stop: &StopSignal, outer: Option<&Scope>) -> Scope {
        let mut signals = outer.map_or_else(Vec::new, |outer| outer.signals.clone());
        signals.push(Arc::clone(&stop.shared));
        let earlier = |a: Option<Instant>, b: Option<Instant>| match (a, b) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let shorter = |a: Option<Duration>, b: Option<Duration>| match (a, b) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Scope {
            signals,
            deadline: earlier(outer.and_then(|o| o.deadline), stop.deadline),
            stop_by: outer.and_then(|o| o.stop_by),
            grace: shorter(outer.and_then(|o| o.grace), stop.grace),
            settling: outer.is_some_and(|o| o.settling),
            record: Arc::new(Record::default()),
        }
    }

    /// The same scope inside a settling section; without the grace period when `to_the_end`.
    fn section(&self, to_the_end: bool) -> Scope {
        Scope {
            signals: self.signals.clone(),
            deadline: self.deadline,
            stop_by: self.stop_by,
            grace: if to_the_end { None } else { self.grace },
            settling: true,
            record: Arc::clone(&self.record),
        }
    }

    /// The earliest instant a signal was stopped at.
    fn signal_at(&self) -> Option<Instant> {
        self.signals.iter().filter_map(|s| s.stopped_at()).min()
    }

    /// The fire instant: the earlier of the deadline and the first stop, if either is known.
    fn fire_at(&self) -> Option<Instant> {
        let fire = match (self.signal_at(), self.deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        fire.filter(|at| self.stop_by.is_none_or(|deadline| *at <= deadline))
    }

    /// The instant `limit` is reached at, as far as it is known now.
    fn limit_at(&self, limit: Limit) -> Option<Instant> {
        let fire = self.fire_at()?;
        match limit {
            Limit::Fire => Some(fire),
            Limit::Grace(grace) => fire.checked_add(grace),
        }
    }

    fn reached(&self, limit: Limit) -> bool {
        self.limit_at(limit).is_some_and(|at| at <= Instant::now())
    }

    fn fired(&self) -> bool {
        self.reached(Limit::Fire)
    }

    /// What ends a wait here: the stop outside a section, the grace period inside one, nothing
    /// inside a section without a grace period.
    fn limit(&self) -> Option<Limit> {
        if self.settling {
            self.grace.map(Limit::Grace)
        } else {
            Some(Limit::Fire)
        }
    }

    fn cause(&self) -> StopCause {
        match (self.signal_at(), self.deadline) {
            (Some(signal), Some(deadline)) if deadline < signal => StopCause::Deadline,
            (Some(_), _) => StopCause::Signal,
            (None, Some(_)) => StopCause::Deadline,
            (None, None) => StopCause::Signal,
        }
    }

    /// The error of a call that stops here, recorded as observed.
    fn stopped(&self, at: &'static str) -> Error {
        let at = if self.settling { at::GRACE } else { at };
        let cause = self.cause();
        let code = match cause {
            StopCause::Deadline => 2,
            _ => 1,
        };
        let _ = self
            .record
            .observed
            .compare_exchange(0, code, Ordering::SeqCst, Ordering::SeqCst);
        let _ = self.record.first.set(at);
        Error::Stopped {
            cause,
            unsettled: false,
            detail: Detail::constant(at),
            maybe_applied: false,
        }
    }
}

thread_local! {
    /// The scope of the call being polled, if it runs under a view.
    static SCOPE: Cell<Option<Arc<Scope>>> = const { Cell::new(None) };
}

/// The scope of the call being polled.
fn current() -> Option<Arc<Scope>> {
    SCOPE.with(|slot| {
        let scope = slot.take();
        let copy = scope.clone();
        slot.set(scope);
        copy
    })
}

/// One poll inside a scope: the scope is in the slot from `enter` to the drop, also when the
/// poll panics, and the scope of an enclosing future is put back afterwards.
struct Enter {
    outer: Option<Arc<Scope>>,
}

impl Enter {
    fn new(scope: Arc<Scope>) -> Enter {
        Enter {
            outer: SCOPE.with(|slot| slot.replace(Some(scope))),
        }
    }
}

impl Drop for Enter {
    fn drop(&mut self) {
        let outer = self.outer.take();
        SCOPE.with(|slot| slot.set(outer));
    }
}

/// Runs the future `make` builds, one call of a [`Stoppable`], under `stop`. A stop found
/// fired at the first poll ends the call before the work is polled (rule 10).
pub(crate) async fn run<T, M, F>(stop: &StopSignal, make: M) -> Result<T, Error>
where
    M: FnOnce() -> F,
    F: Future<Output = Result<T, Error>>,
{
    run_all(std::slice::from_ref(stop), None, make)
        .await
        .and_then(|result| result)
}

/// Runs the future `make` builds under every signal of `stops`, as [`run`] runs a call of a
/// [`Stoppable`] under one, for a call whose output is not `Result<_, Error>`: the inspector's
/// (design section 8.15). The call observes each signal, the earliest deadline and the shortest
/// grace period, as nested views would (rule 11). A stop later than `stop_by` has no effect.
/// `Err` is the stop found fired at the first poll (rule 10); nothing of the work was polled.
/// Without signals the work runs as it is.
pub(crate) async fn run_all<M, F>(
    stops: &[StopSignal],
    stop_by: Option<Instant>,
    make: M,
) -> Result<F::Output, Error>
where
    M: FnOnce() -> F,
    F: Future,
{
    if stops.is_empty() {
        return Ok(make().await);
    }
    let mut work = pin!(make());
    let mut scope: Option<Arc<Scope>> = None;
    poll_fn(|cx| {
        let entered = match &scope {
            Some(scope) => Arc::clone(scope),
            None => {
                let outer = current();
                let mut nested: Option<Scope> = None;
                for stop in stops {
                    nested = Some(Scope::for_call(stop, nested.as_ref().or(outer.as_deref())));
                }
                let Some(mut nested) = nested else {
                    return work.as_mut().poll(cx).map(Ok);
                };
                if let Some(deadline) = stop_by {
                    nested.stop_by = Some(nested.stop_by.map_or(deadline, |at| at.min(deadline)));
                }
                let created = Arc::new(nested);
                if created.fired() {
                    return Poll::Ready(Err(created.stopped(at::START)));
                }
                scope = Some(Arc::clone(&created));
                created
            }
        };
        let _enter = Enter::new(entered);
        work.as_mut().poll(cx).map(Ok)
    })
    .await
}

// ---- What the layers and clients call ----------------------------------------------------------

/// Runs the future `make` builds as a settling section: the stop is not observed inside it,
/// except that once its grace period has passed no new request starts and waits end. Outside a
/// view, the future runs as it is.
pub(crate) async fn settling<M, F>(make: M) -> F::Output
where
    M: FnOnce() -> F,
    F: Future,
{
    section(false, make).await
}

/// Runs the future `make` builds as a settling section that the grace period does not end
/// either: for the rest of a change that would otherwise leave a state the documents say a stop
/// never leaves (the create after the delete of a record of a single-record type). Its requests
/// count toward the bound beyond the grace period (design section 3.9, rule 6).
pub(crate) async fn finishing<M, F>(make: M) -> F::Output
where
    M: FnOnce() -> F,
    F: Future,
{
    section(true, make).await
}

/// The section of [`settling`] and [`finishing`].
async fn section<M, F>(to_the_end: bool, make: M) -> F::Output
where
    M: FnOnce() -> F,
    F: Future,
{
    let mut work = pin!(make());
    let mut section: Option<Option<Arc<Scope>>> = None;
    poll_fn(|cx| {
        let scope = section
            .get_or_insert_with(|| current().map(|outer| Arc::new(outer.section(to_the_end))));
        let _enter = scope.clone().map(Enter::new);
        work.as_mut().poll(cx)
    })
    .await
}

/// An explicit safe point `at`: outside a settling section, a fired stop ends the call here.
#[track_caller]
pub(crate) fn point(at: &'static str) -> Result<(), Error> {
    #[cfg(test)]
    if let Some(scope) = current()
        && !scope.settling
        && let Ok(mut probe) = scope.record.probe.lock()
    {
        let caller = std::panic::Location::caller();
        if probe.fire_at == Some(probe.seen.len()) {
            for signal in &scope.signals {
                signal.fire();
            }
        }
        probe.seen.push((caller.file(), caller.line()));
    }
    match current() {
        Some(scope) if !scope.settling && scope.fired() => Err(scope.stopped(at)),
        _ => Ok(()),
    }
}

/// The check before an attempt of a request: outside a settling section, a fired stop ends the
/// call (rule 3); inside one, a grace period that has passed does (rule 6).
pub(crate) fn before_request() -> Result<(), Error> {
    match current() {
        Some(scope) => match scope.limit() {
            Some(limit) if scope.reached(limit) => Err(scope.stopped(at::REQUEST)),
            _ => Ok(()),
        },
        None => Ok(()),
    }
}

/// True when the call being polled is outside a settling section of a view: the place where a
/// request that only reads may be abandoned in flight.
pub(crate) fn cuts_reads() -> bool {
    current().is_some_and(|scope| !scope.settling)
}

/// Awaits `work`, a wait or a request that only reads, unless the stop ends it first: outside a
/// settling section when the stop fires, inside one when its grace period passes. Ended, it is
/// dropped and the result is `Error::Stopped` naming `at`. Without a view, or inside a section
/// without a grace period, `work` is awaited as it is.
///
/// `work` is pinned once and every path awaits it through that pin, so the future of this
/// function holds `work` at most twice (the argument and the pinned local; see the bounds of
/// `tests/future_size.rs`). A caller that passes a large future pins it in its own frame and
/// passes the pin.
pub(crate) async fn interruptible<F: Future>(
    at: &'static str,
    work: F,
) -> Result<F::Output, Error> {
    let mut work = pin!(work);
    match current().and_then(|scope| scope.limit().map(|limit| (scope, limit))) {
        Some((scope, limit)) => race(&scope, limit, at, work.as_mut()).await,
        None => Ok(work.await),
    }
}

/// Sleeps `duration`, a wait of a client of its own, unless the stop ends it first
/// ([`interruptible`]).
pub(crate) async fn pause(at: &'static str, duration: Duration) -> Result<(), Error> {
    interruptible(at, tokio::time::sleep(duration)).await
}

/// The race of [`interruptible`]. The stop wins a tie: a lock that was free when the stop had
/// already fired is not taken.
async fn race<F: Future>(
    scope: &Scope,
    limit: Limit,
    at: &'static str,
    mut work: Pin<&mut F>,
) -> Result<F::Output, Error> {
    // Created before the first check: a `Notified` receives `notify_waiters` from the moment
    // it exists, so a stop between the check and the first poll is not lost.
    let mut wakes: Vec<Option<Pin<Box<tokio::sync::futures::Notified<'_>>>>> = scope
        .signals
        .iter()
        .map(|signal| Some(Box::pin(signal.notify.notified())))
        .collect();
    let mut timer: Option<Pin<Box<Sleep>>> = None;
    poll_fn(|cx| {
        for wake in &mut wakes {
            if wake
                .as_mut()
                .is_some_and(|w| w.as_mut().poll(cx).is_ready())
            {
                *wake = None;
            }
        }
        if let Some(instant) = scope.limit_at(limit) {
            if instant <= Instant::now() {
                return Poll::Ready(Err(scope.stopped(at)));
            }
            let sleep = match &mut timer {
                Some(sleep) => {
                    if sleep.deadline() != instant {
                        sleep.as_mut().reset(instant);
                    }
                    sleep
                }
                None => timer.insert(Box::pin(tokio::time::sleep_until(instant))),
            };
            if sleep.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(scope.stopped(at)));
            }
        }
        work.as_mut().poll(cx).map(Ok)
    })
    .await
}

/// The cause of the first stop the call being polled observed, if it observed one.
pub(crate) fn observed() -> Option<StopCause> {
    current().and_then(|scope| match scope.record.observed.load(Ordering::SeqCst) {
        1 => Some(StopCause::Signal),
        2 => Some(StopCause::Deadline),
        _ => None,
    })
}

/// The cause of the first stop the call being polled observed and where it stopped, if it
/// observed one: what the inspector reports for a call it ends (design section 8.15).
// Used by the inspector only.
#[cfg(feature = "inspector")]
pub(crate) fn first_observed() -> Option<(StopCause, &'static str)> {
    let scope = current()?;
    let cause = match scope.record.observed.load(Ordering::SeqCst) {
        1 => StopCause::Signal,
        2 => StopCause::Deadline,
        _ => return None,
    };
    Some((
        cause,
        scope.record.first.get().copied().unwrap_or(at::REQUEST),
    ))
}

/// True when the call being polled runs under a view whose stop has fired, outside a settling
/// section. Records nothing: for code that must not draw conclusions from answers the stop cut
/// (the inspector's discovery, design section 8.15).
// Used by the inspector only.
#[cfg(feature = "inspector")]
pub(crate) fn fired() -> bool {
    current().is_some_and(|scope| !scope.settling && scope.fired())
}

/// Reports that the call being polled leaves changes of its own staged and unsettled (nic.ru:
/// its mark is still in the context). Outside a view nothing happens.
pub(crate) fn report_unsettled(unsettled: bool) {
    if let Some(scope) = current() {
        scope.record.unsettled.store(unsettled, Ordering::SeqCst);
    }
}

/// The result of a call as its caller gets it, once the call's `maybe_applied` is decided
/// (`operation::Call::observe`): an error of a call that observed a stop is `Error::Stopped`,
/// whatever error the code between the safe point and the end of the call made of it (rule 5;
/// no client maps a stop to another kind, and this holds them to it). The error keeps its
/// `maybe_applied`; its detail is the error's own text when it has one (the failure that ended
/// the settling), else where the call stopped. A success, and the error of a call that observed
/// no stop, are returned unchanged.
pub(crate) fn conclude<T>(result: Result<T, Error>) -> Result<T, Error> {
    let Err(error) = result else {
        return result;
    };
    let Some(scope) = current() else {
        return Err(error);
    };
    let cause = match scope.record.observed.load(Ordering::SeqCst) {
        1 => StopCause::Signal,
        2 => StopCause::Deadline,
        _ => return Err(error),
    };
    let detail = error.detail().cloned().unwrap_or_else(|| {
        Detail::constant(scope.record.first.get().copied().unwrap_or(at::REQUEST))
    });
    Err(Error::Stopped {
        cause,
        unsettled: scope.record.unsettled.load(Ordering::SeqCst),
        detail,
        maybe_applied: error.maybe_applied(),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;
    use crate::error::ErrorKind;

    const SECOND: Duration = Duration::from_secs(1);

    /// Runs `make`'s future under `stop` as a view's call would, with the result as a call of a
    /// client of the crate reports it.
    async fn call<T, M, F>(stop: &StopSignal, make: M) -> Result<T, Error>
    where
        M: FnOnce() -> F,
        F: Future<Output = Result<T, Error>>,
    {
        run(stop, || async { conclude(make().await) }).await
    }

    #[tokio::test(start_paused = true)]
    async fn a_signal_fires_once_and_for_every_clone() {
        let stop = StopSignal::new();
        let clone = stop.clone();
        let derived = stop.within(SECOND * 60).with_grace(SECOND);
        assert!(!stop.is_stopped() && !clone.is_stopped() && !derived.is_stopped());
        assert_eq!(stop.remaining(), None);
        assert_eq!(derived.remaining(), Some(SECOND * 60));
        assert_eq!(derived.grace(), Some(SECOND));
        clone.stop();
        clone.stop();
        assert!(stop.is_stopped() && derived.is_stopped());
        // A deadline alone fires when it passes.
        let budget = StopSignal::after(SECOND * 5);
        tokio::time::advance(SECOND * 4).await;
        assert!(!budget.is_stopped());
        assert_eq!(budget.remaining(), Some(SECOND));
        tokio::time::advance(SECOND).await;
        assert!(budget.is_stopped());
        assert_eq!(budget.remaining(), Some(Duration::ZERO));
        // `within` keeps the earlier deadline, and a budget past the clock is none.
        let early = StopSignal::after(SECOND).within(SECOND * 10);
        assert_eq!(early.remaining(), Some(SECOND));
        assert_eq!(StopSignal::after(Duration::MAX).remaining(), None);
        assert_eq!(StopSignal::default().grace(), None);
    }

    #[test]
    fn the_handle_says_nothing_but_its_state() {
        let stop = StopSignal::new().with_grace(SECOND);
        assert_eq!(
            format!("{stop:?}"),
            "StopSignal { stopped: false, remaining: None, grace: Some(1s) }"
        );
        fn assert_traits<T: Send + Sync + Clone + 'static>() {}
        assert_traits::<StopSignal>();
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_view_nothing_is_observed() {
        assert!(point(at::STEP).is_ok());
        assert!(before_request().is_ok());
        assert!(!cuts_reads());
        let value = interruptible(at::LOCK, async { 7 }).await.unwrap();
        assert_eq!(value, 7);
        pause(at::PAUSE, SECOND).await.unwrap();
        assert_eq!(observed(), None);
        assert_eq!(
            conclude::<()>(Err(Error::transient("t")))
                .unwrap_err()
                .kind(),
            ErrorKind::Transient
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_call_stopped_before_it_starts_runs_nothing() {
        let stop = StopSignal::new();
        stop.stop();
        let ran = AtomicUsize::new(0);
        let e = call(&stop, || async {
            ran.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await
        .unwrap_err();
        assert_eq!(ran.load(Ordering::SeqCst), 0);
        assert_eq!(e.stop_cause(), Some(StopCause::Signal));
        assert_eq!(e.detail().unwrap().as_str(), at::START);
        // A deadline that has passed is the cause when nothing stopped the signal.
        let passed = StopSignal::after(Duration::ZERO);
        let e = call(&passed, || async { Ok(()) }).await.unwrap_err();
        assert_eq!(e.stop_cause(), Some(StopCause::Deadline));
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_ends_within_one_poll_of_the_stop() {
        let stop = StopSignal::new();
        let fire = stop.clone();
        let start = Instant::now();
        let (result, ()) = tokio::join!(
            call(&stop, || async {
                pause(at::PAUSE, SECOND * 3600).await?;
                Ok(())
            }),
            async {
                tokio::time::sleep(SECOND * 2).await;
                fire.stop();
            }
        );
        let e = result.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Stopped);
        assert_eq!(e.detail().unwrap().as_str(), at::PAUSE);
        assert!(!e.maybe_applied());
        assert_eq!(start.elapsed(), SECOND * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_deadline_ends_a_wait_when_it_passes() {
        let stop = StopSignal::after(SECOND * 5);
        let start = Instant::now();
        let e = call(&stop, || async {
            pause(at::PAUSE, SECOND * 3600).await?;
            Ok(())
        })
        .await
        .unwrap_err();
        assert_eq!(e.stop_cause(), Some(StopCause::Deadline));
        assert_eq!(start.elapsed(), SECOND * 5);
    }

    #[tokio::test(start_paused = true)]
    async fn a_settling_section_hides_the_stop_until_its_grace_has_passed() {
        // Without a grace period the section runs to its end.
        let inner = StopSignal::new();
        let start = Instant::now();
        let result: Result<u32, Error> = call(&inner, || async {
            inner.stop();
            settling(|| async {
                assert!(point(at::STEP).is_ok());
                assert!(before_request().is_ok());
                assert!(!cuts_reads());
                pause(at::PAUSE, SECOND * 10).await?;
                Ok(1)
            })
            .await
        })
        .await;
        assert_eq!(result.unwrap(), 1);
        assert_eq!(start.elapsed(), SECOND * 10);

        // With one, waits end at the stop plus the grace, and no request starts after it.
        let stop = StopSignal::new().with_grace(SECOND * 3);
        let fire = stop.clone();
        let start = Instant::now();
        let (result, ()) = tokio::join!(
            call(&stop, || async {
                settling(|| async {
                    pause(at::PAUSE, SECOND * 100).await?;
                    Ok::<(), Error>(())
                })
                .await
            }),
            async {
                tokio::time::sleep(SECOND * 2).await;
                fire.stop();
            }
        );
        let e = result.unwrap_err();
        assert_eq!(e.detail().unwrap().as_str(), at::GRACE);
        assert_eq!(start.elapsed(), SECOND * 5);
        // The grace period has passed: no request starts, and the section's points still
        // do not stop the call.
        let e = call(&stop, || async {
            settling(|| async {
                assert!(point(at::STEP).is_ok());
                before_request()
            })
            .await
        })
        .await;
        // Stopped at the view's start: the signal fired before the call.
        assert_eq!(e.unwrap_err().detail().unwrap().as_str(), at::START);
    }

    #[tokio::test(start_paused = true)]
    async fn an_error_after_an_observed_stop_is_a_stop() {
        // A client that turned the stop into another kind.
        let stop = StopSignal::new();
        let fire = stop.clone();
        let e = call(&stop, || async {
            fire.stop();
            report_unsettled(true);
            let mapped = point(at::STEP).map_err(|_| Error::transient("mapped"));
            mapped.map_err(|e| e.with_maybe_applied(true))
        })
        .await
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Stopped);
        assert!(e.maybe_applied());
        assert!(matches!(
            e,
            Error::Stopped {
                unsettled: true,
                ..
            }
        ));
        assert_eq!(e.detail().unwrap().as_str(), "mapped");
        // An error of a call that observed nothing is its own.
        let e = call(&StopSignal::new(), || async {
            Err::<(), _>(Error::conflict("c"))
        })
        .await
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Conflict);
    }

    #[tokio::test(start_paused = true)]
    async fn nested_views_observe_both_signals() {
        let outer = StopSignal::new();
        let inner = StopSignal::after(SECOND * 100).with_grace(SECOND * 9);
        let fire = outer.with_grace(SECOND * 4);
        let start = Instant::now();
        let (result, ()) = tokio::join!(
            run(&fire, || async {
                run(&inner, || async {
                    settling(|| async {
                        pause(at::PAUSE, SECOND * 1000).await?;
                        Ok::<(), Error>(())
                    })
                    .await
                })
                .await
            }),
            async {
                tokio::time::sleep(SECOND).await;
                outer.stop();
            }
        );
        // The outer signal, and the shorter of the two grace periods.
        assert_eq!(result.unwrap_err().detail().unwrap().as_str(), at::GRACE);
        assert_eq!(start.elapsed(), SECOND * 5);
    }

    #[tokio::test(start_paused = true)]
    async fn calls_polled_in_turn_keep_their_own_scopes() {
        let stopped = StopSignal::new();
        let running = StopSignal::new();
        let one = call(&stopped, || async {
            pause(at::PAUSE, SECOND * 10).await?;
            Ok(1)
        });
        let two = call(&running, || async {
            pause(at::PAUSE, SECOND * 10).await?;
            Ok(2)
        });
        let fire = async {
            tokio::time::sleep(SECOND).await;
            stopped.stop();
        };
        let (one, two, ()) = tokio::join!(one, two, fire);
        assert_eq!(one.unwrap_err().kind(), ErrorKind::Stopped);
        assert_eq!(two.unwrap(), 2);
    }

    /// The view forwards every method of the trait to the client, inside its scope.
    #[tokio::test(start_paused = true)]
    async fn the_view_forwards_every_method() {
        use std::sync::Mutex;

        use crate::id::ProviderId;
        use crate::provider::Provider;

        /// Records each method called, and whether the call ran under a view.
        #[derive(Default)]
        struct Counting(Mutex<Vec<(&'static str, bool)>>);

        impl Counting {
            fn seen(&self, method: &'static str) {
                self.0.lock().unwrap().push((method, current().is_some()));
            }
        }

        impl Provider for Counting {
            fn id(&self) -> ProviderId {
                ProviderId::Cloudflare
            }
            async fn check<'a>(
                &self,
                _zones: impl IntoIterator<Item = &'a DomainName> + Send,
            ) -> Result<CheckReport, Error> {
                self.seen("check");
                Ok(CheckReport::new(true, Vec::new()))
            }
            async fn list_zones(&self) -> Result<Vec<ZoneInfo>, Error> {
                self.seen("list_zones");
                Ok(Vec::new())
            }
            async fn list_rrsets(&self, _: &DomainName) -> Result<ZoneListing, Error> {
                self.seen("list_rrsets");
                Ok(ZoneListing::new(Vec::new(), Vec::new()))
            }
            async fn get_rrset(
                &self,
                _: &DomainName,
                _: &DomainName,
                _: RecordType,
            ) -> Result<Option<RrSet>, Error> {
                self.seen("get_rrset");
                Ok(None)
            }
            async fn set_rrset(
                &self,
                _: &DomainName,
                _: &RrSet,
                _: Expect<'_>,
            ) -> Result<SetOutcome, Error> {
                self.seen("set_rrset");
                Ok(SetOutcome::Unchanged)
            }
            async fn delete_rrset(
                &self,
                _: &DomainName,
                _: &DomainName,
                _: RecordType,
                _: Expect<'_>,
            ) -> Result<DeleteOutcome, Error> {
                self.seen("delete_rrset");
                Ok(DeleteOutcome::NotPresent)
            }
            async fn add_txt_value(
                &self,
                _: &DomainName,
                _: &DomainName,
                _: &Txt,
                _: Option<RrsetTtl>,
            ) -> Result<AddOutcome, Error> {
                self.seen("add_txt_value");
                Ok(AddOutcome::AlreadyPresent)
            }
            async fn remove_txt_value(
                &self,
                _: &DomainName,
                _: &DomainName,
                _: &Txt,
            ) -> Result<RemoveOutcome, Error> {
                self.seen("remove_txt_value");
                Ok(RemoveOutcome::NotPresent)
            }
            async fn staged_state(&self, zone: &DomainName) -> Result<StagedState, Error> {
                self.seen("staged_state");
                Ok(StagedState::new(zone.clone(), false, None))
            }
            async fn settle_staged(
                &self,
                _: &DomainName,
                _: Resolution<'_>,
            ) -> Result<Settled, Error> {
                self.seen("settle_staged");
                Ok(Settled::NothingStaged)
            }
            async fn list_rrsets_with(
                &self,
                _: &DomainName,
                _: TxtBoundaries,
            ) -> Result<ZoneListing, Error> {
                self.seen("list_rrsets_with");
                Ok(ZoneListing::new(Vec::new(), Vec::new()))
            }
            async fn get_rrset_with(
                &self,
                _: &DomainName,
                _: &DomainName,
                _: RecordType,
                _: TxtBoundaries,
            ) -> Result<Option<RrSet>, Error> {
                self.seen("get_rrset_with");
                Ok(None)
            }
            async fn get_soa(&self, _: &DomainName) -> Result<SoaFields, Error> {
                self.seen("get_soa");
                Ok(SoaFields::default())
            }
            async fn update_soa(&self, _: &DomainName, _: &SoaFields) -> Result<SetOutcome, Error> {
                self.seen("update_soa");
                Ok(SetOutcome::Unchanged)
            }
        }

        let client = Counting::default();
        let view = Stoppable::new(&client, StopSignal::new());
        assert_eq!(view.id(), ProviderId::Cloudflare);
        assert!(std::ptr::eq(view.capabilities(), client.capabilities()));
        assert!(std::ptr::eq(view.client(), &client));
        assert!(!view.stop_signal().is_stopped());
        let zone = DomainName::parse("example.org").unwrap();
        let rrset = RrSet::new(
            zone.clone(),
            RecordType::TXT,
            None,
            [crate::record::RecordData::parse(RecordType::TXT, "\"v\"").unwrap()],
        )
        .unwrap();
        let value = Txt::new("v").unwrap();
        view.check([&zone]).await.unwrap();
        view.list_zones().await.unwrap();
        view.list_rrsets(&zone).await.unwrap();
        view.get_rrset(&zone, &zone, RecordType::TXT).await.unwrap();
        view.set_rrset(&zone, &rrset, Expect::Any).await.unwrap();
        view.delete_rrset(&zone, &zone, RecordType::TXT, Expect::Any)
            .await
            .unwrap();
        view.add_txt_value(&zone, &zone, &value, None)
            .await
            .unwrap();
        view.remove_txt_value(&zone, &zone, &value).await.unwrap();
        view.staged_state(&zone).await.unwrap();
        view.settle_staged(&zone, Resolution::Rollback)
            .await
            .unwrap();
        view.list_rrsets_with(&zone, TxtBoundaries::Kept)
            .await
            .unwrap();
        view.get_rrset_with(&zone, &zone, RecordType::TXT, TxtBoundaries::Kept)
            .await
            .unwrap();
        view.get_soa(&zone).await.unwrap();
        view.update_soa(&zone, &SoaFields::default()).await.unwrap();
        let seen = client.0.lock().unwrap().clone();
        assert_eq!(
            seen.iter().map(|(m, _)| *m).collect::<Vec<_>>(),
            [
                "check",
                "list_zones",
                "list_rrsets",
                "get_rrset",
                "set_rrset",
                "delete_rrset",
                "add_txt_value",
                "remove_txt_value",
                "staged_state",
                "settle_staged",
                "list_rrsets_with",
                "get_rrset_with",
                "get_soa",
                "update_soa"
            ]
        );
        assert!(seen.iter().all(|(_, scoped)| *scoped));
        // A view whose stop has fired calls nothing.
        view.stop_signal().stop();
        assert_eq!(
            view.list_zones().await.unwrap_err().kind(),
            ErrorKind::Stopped
        );
        assert_eq!(client.0.lock().unwrap().len(), 14);
    }

    /// The explicit safe points of the crate, file by file. Each file's points are stopped at one
    /// by one by its matrix test (`values.rs`, `rrsets.rs`, `soa.rs`, and the `stop_tests` modules
    /// of nic.ru, Timeweb Cloud, acme-dns and the inspector), which fails for a point no scenario
    /// reaches; this list fails when a point is removed or added anywhere, so that the matrices and
    /// the documented list of safe points (design section 3.9) are looked at again.
    #[test]
    fn every_explicit_point_is_on_the_list() {
        const LISTED: &[(&str, usize)] = &[
            ("inspector/chain.rs", 1),
            ("inspector/mod.rs", 1),
            ("inspector/wait.rs", 1),
            ("providers/acme_dns/client.rs", 1),
            ("providers/nicru/client.rs", 3),
            ("providers/timeweb_cloud/subdomains.rs", 1),
            ("rrsets.rs", 8),
            ("soa.rs", 2),
            ("values.rs", 12),
        ];
        fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    files(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut all = Vec::new();
        files(&src, &mut all);
        let mut found = Vec::new();
        for path in all {
            let relative = path
                .strip_prefix(&src)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if relative == "stop.rs" {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let count = points_in("", &text).len();
            if count > 0 {
                found.push((relative, count));
            }
        }
        found.sort();
        let listed: Vec<(String, usize)> =
            LISTED.iter().map(|(f, n)| ((*f).to_owned(), *n)).collect();
        assert_eq!(found, listed, "the explicit points of the crate changed");
    }

    #[test]
    fn the_futures_are_send() {
        fn assert_send<T: Send>(_: &T) {}
        let stop = StopSignal::new();
        assert_send(&run(&stop, || async { Ok::<(), Error>(()) }));
        assert_send(&settling(|| async {}));
        assert_send(&interruptible(at::LOCK, async {}));
        assert_send(&pause(at::PAUSE, SECOND));
    }
}
