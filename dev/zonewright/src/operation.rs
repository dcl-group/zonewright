//! The operation event: one `tracing` event per call of a [`Provider`] method of a client of this
//! crate (design section 5.6).
//!
//! Every client's implementation of the trait runs the work of each method through
//! [`Call::observe`], and answers a method it does not support through [`Call::unsupported`], so
//! that every call of every method is reported once. [`AnyProvider`](crate::AnyProvider) forwards
//! to the client and emits nothing of its own. A method's body names its call with the
//! constructor of the same name (`Call::add_txt_value` in `add_txt_value`); a source scan of the
//! conformance tests holds every client to that.
//!
//! The event names the provider, the operation, the zone (for `check`, the number of zones), the
//! owner name and the record type where the operation has them, the outcome (`ok`, the error's
//! kind, or `canceled` for a call whose future was dropped before it completed) and the wall
//! time. It never carries a record value, a TTL, the text of an error, the
//! provider's error code (it is read from a response body; the caller has it on the error), or
//! anything else from a request, a response or the configuration.

// Design section 9.2: only the clients that leave an operation out call `Call::unsupported`, and
// with `__provider` enabled without a provider nothing here has a caller, so builds without
// `all-providers` allow unused code; the build with all providers does not.
#![cfg_attr(not(feature = "all-providers"), allow(dead_code))]

use std::future::Future;
use std::time::Instant;

use tracing::field;

use crate::admission::Admitted;
use crate::error::{Error, Operation, OperationPart};
use crate::name::DomainName;
use crate::provider::Provider;
use crate::record::{RecordType, RrSet, TxtBoundaries};

/// The target of the operation event.
const TARGET: &str = "zonewright::operation";

/// The outcome of a call whose future was dropped before it completed. Not the identifier of an
/// error kind: there is no error, because nothing was returned.
const CANCELED: &str = "canceled";

/// What an operation is about: the names the event reports.
#[derive(Clone, Copy)]
enum Subject<'a> {
    /// No zone (`list_zones`).
    Account,
    /// The number of zones of a `check`.
    Zones(usize),
    /// One zone (`list_rrsets`).
    Zone(&'a DomainName),
    /// One rrset of a zone: the zone, the owner name and the type.
    Rrset(&'a DomainName, &'a DomainName, RecordType),
}

/// One call of a `Provider` method, as the operation event reports it. Built by the constructor
/// named like the method; holds only borrowed names, never a value or a TTL.
#[derive(Clone, Copy)]
pub(crate) struct Call<'a> {
    operation: Operation,
    subject: Subject<'a>,
}

impl<'a> Call<'a> {
    /// `check` with `zones` zones.
    pub(crate) fn check(zones: usize) -> Call<'a> {
        Call {
            operation: Operation::Check,
            subject: Subject::Zones(zones),
        }
    }

    /// `list_zones`.
    pub(crate) fn list_zones() -> Call<'a> {
        Call {
            operation: Operation::ListZones,
            subject: Subject::Account,
        }
    }

    /// `list_rrsets` of `zone`.
    pub(crate) fn list_rrsets(zone: &'a DomainName) -> Call<'a> {
        Call {
            operation: Operation::ListRrsets,
            subject: Subject::Zone(zone),
        }
    }

    /// `get_rrset` of `name` and `rtype` in `zone`.
    pub(crate) fn get_rrset(
        zone: &'a DomainName,
        name: &'a DomainName,
        rtype: RecordType,
    ) -> Call<'a> {
        Call {
            operation: Operation::GetRrset,
            subject: Subject::Rrset(zone, name, rtype),
        }
    }

    /// `set_rrset` of `rrset` in `zone`: its name and type, not its records.
    pub(crate) fn set_rrset(zone: &'a DomainName, rrset: &'a RrSet) -> Call<'a> {
        Call {
            operation: Operation::SetRrset,
            subject: Subject::Rrset(zone, rrset.name(), rrset.rtype()),
        }
    }

    /// `delete_rrset` of `name` and `rtype` in `zone`.
    pub(crate) fn delete_rrset(
        zone: &'a DomainName,
        name: &'a DomainName,
        rtype: RecordType,
    ) -> Call<'a> {
        Call {
            operation: Operation::DeleteRrset,
            subject: Subject::Rrset(zone, name, rtype),
        }
    }

    /// `add_txt_value` at `name` in `zone`; the value is not part of the call.
    pub(crate) fn add_txt_value(zone: &'a DomainName, name: &'a DomainName) -> Call<'a> {
        Call {
            operation: Operation::AddTxtValue,
            subject: Subject::Rrset(zone, name, RecordType::TXT),
        }
    }

    /// `remove_txt_value` at `name` in `zone`; the value is not part of the call.
    pub(crate) fn remove_txt_value(zone: &'a DomainName, name: &'a DomainName) -> Call<'a> {
        Call {
            operation: Operation::RemoveTxtValue,
            subject: Subject::Rrset(zone, name, RecordType::TXT),
        }
    }

    /// `staged_state` of `zone`.
    pub(crate) fn staged_state(zone: &'a DomainName) -> Call<'a> {
        Call {
            operation: Operation::StagedState,
            subject: Subject::Zone(zone),
        }
    }

    /// `settle_staged` of `zone`; the resolution is not part of the call.
    pub(crate) fn settle_staged(zone: &'a DomainName) -> Call<'a> {
        Call {
            operation: Operation::SettleStaged,
            subject: Subject::Zone(zone),
        }
    }

    /// `get_soa` of `zone`: the SOA rrset at the zone's name.
    pub(crate) fn get_soa(zone: &'a DomainName) -> Call<'a> {
        Call {
            operation: Operation::GetSoa,
            subject: Subject::Rrset(zone, zone, RecordType::SOA),
        }
    }

    /// `update_soa` of `zone`: the SOA rrset at the zone's name; the fields are not part of the
    /// call.
    pub(crate) fn update_soa(zone: &'a DomainName) -> Call<'a> {
        Call {
            operation: Operation::UpdateSoa,
            subject: Subject::Rrset(zone, zone, RecordType::SOA),
        }
    }

    /// The method of this call in the TXT reading `txt`, at a client that reads only the joined
    /// one (`get_rrset_with`, `list_rrsets_with` of a client whose `txt_boundaries` is not
    /// `Kept`). The joined reading, and for `get_rrset_with` a type other than TXT, is the
    /// method without the reading, which `read` builds and which reports itself. The kept
    /// reading is `Error::Unsupported` (with the part where the operation is offered),
    /// reported as this call, before any request.
    pub(crate) async fn joined<P, T, M, F>(
        self,
        client: &P,
        txt: TxtBoundaries,
        read: M,
    ) -> Result<T, Error>
    where
        P: Provider + Admitted + ?Sized,
        M: FnOnce() -> F,
        F: Future<Output = Result<T, Error>>,
    {
        let reading = match self.subject {
            Subject::Rrset(_, _, rtype) => txt.for_type(rtype),
            Subject::Account | Subject::Zones(_) | Subject::Zone(_) => txt,
        };
        if reading == TxtBoundaries::Joined {
            return read().await;
        }
        let provider = client.id();
        let operation = self.operation;
        let part = client
            .capabilities()
            .supports(operation)
            .then_some(OperationPart::TxtBoundariesKept);
        self.observe(client, move || async move {
            Err(Error::unsupported_for(provider, operation, part))
        })
        .await
    }

    /// Runs the future `work` builds, the body of this method of `client`, and emits the
    /// operation event when it completes. A success is returned unchanged; an error is returned
    /// with what the whole call knows about its writes ([`Call::settle`]).
    ///
    /// `work` is called once, at the first poll, and the future it returns is held once, inside
    /// the innermost layer (`scoped::run`): the layers between take what builds the future, not
    /// the future, so that each adds a few words to the call's future instead of a copy of the
    /// work. `work` only builds the future; it sends nothing and reports nothing itself, because
    /// it runs after the event's clock has started and before the record of applied writes is
    /// entered.
    ///
    /// A call whose future is dropped after its first poll and before it completes emits the
    /// event too, with the outcome `canceled` and the time up to the drop: a write may have
    /// been sent by then, and without the event nothing at the level of operations would say
    /// that the call was ever made. A future that is never polled has not started and emits
    /// nothing.
    ///
    /// Before the work, the call takes its place under the client's cap on calls at a time
    /// (`ContextOptions::max_concurrent_calls`, `crate::admission`) and holds it until the work
    /// returns; the wait is a safe point of a stop, and its time is part of `elapsed_ms`.
    ///
    /// Nothing is allocated for the event, and besides the work only the borrowed names, the
    /// start time, the permit and two flags are held across the `.await`, so the future is
    /// `Send` whenever `work` and its future are.
    pub(crate) async fn observe<P, T, M, F>(self, client: &P, work: M) -> Result<T, Error>
    where
        P: Provider + Admitted + ?Sized,
        M: FnOnce() -> F,
        F: Future<Output = Result<T, Error>>,
    {
        let mut unfinished = Unfinished {
            call: self,
            provider: client.id().as_str(),
            start: Instant::now(),
            armed: true,
        };
        // The one admission point of every call (`crate::admission`): the permit of the
        // client's cap, held until the work has returned. Taken before the work starts, so
        // before every lock the work takes; a call stopped in the queue sent nothing.
        let (result, applied) = match client.admission().admit().await {
            Ok(_permit) => crate::applied::track(work).await,
            Err(stopped) => (Err(stopped), false),
        };
        unfinished.armed = false;
        let result = result.map_err(|error| Call::settle(error, applied));
        // A call that observed a stop ends with `Error::Stopped` (design section 3.9).
        let result = crate::stop::conclude(result);
        if tracing::enabled!(target: TARGET, tracing::Level::DEBUG) {
            let outcome = match &result {
                Ok(_) => "ok",
                Err(error) => error.kind().as_str(),
            };
            self.emit(unfinished.provider, unfinished.start, outcome);
        }
        result
    }

    /// The error of this call as the caller gets it: `error`, with `Error::maybe_applied`
    /// decided for the call as a whole. `applied` says that a request of the call that changes
    /// the provider's state may have been applied (`crate::applied`).
    ///
    /// An error of any kind keeps a flag its origin set (a poll of an accepted write, a
    /// refresh that failed after the record changes were stored) and gains it when a request
    /// of the call may have been applied, also when the request that failed was certainly
    /// never sent, only read, or was refused: a refusal says what became of the request it
    /// answers, not of the requests before it. `Error::NotCompiled`, which no call returns,
    /// has no flag.
    ///
    /// The rule does not ask which method was called: an operation that only reads sends no
    /// request that changes state, so nothing is reported for it and its errors have no flag.
    /// The one read that does send such requests, nic.ru's settling of what an unfinished write
    /// left staged, is then reported like any write.
    fn settle(error: Error, applied: bool) -> Error {
        let known = error.maybe_applied();
        error.with_maybe_applied(known || applied)
    }

    /// This method of `client`, which the client does not support: `Error::Unsupported` for the
    /// operation, reported like any other call.
    pub(crate) async fn unsupported<P, T>(self, client: &P) -> Result<T, Error>
    where
        P: Provider + Admitted + ?Sized,
    {
        let provider = client.id();
        let operation = self.operation;
        self.observe(client, move || async move {
            Err(Error::unsupported(provider, operation))
        })
        .await
    }

    /// Emits the operation event of a call that ended with `outcome`.
    fn emit(self, provider: &str, start: Instant, outcome: &'static str) {
        let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (zones, zone, name, rtype) = match self.subject {
            Subject::Account => (None, None, None, None),
            Subject::Zones(count) => (Some(count), None, None, None),
            Subject::Zone(zone) => (None, Some(zone.as_str()), None, None),
            Subject::Rrset(zone, name, rtype) => (
                None,
                Some(zone.as_str()),
                Some(name.as_str()),
                Some(field::display(rtype)),
            ),
        };
        tracing::debug!(
            target: TARGET,
            provider,
            operation = self.operation.as_str(),
            zones,
            zone,
            name,
            rtype,
            outcome,
            elapsed_ms,
            "provider operation"
        );
    }
}

/// A call that has started and not completed. Dropped while armed, which is what dropping the
/// call's future does, it emits the operation event with the outcome [`CANCELED`];
/// [`Call::observe`] disarms it when the work returns.
struct Unfinished<'a> {
    call: Call<'a>,
    provider: &'static str,
    start: Instant,
    armed: bool,
}

impl Drop for Unfinished<'_> {
    fn drop(&mut self) {
        // A panic that unwinds through the call is not a cancellation, and an event emitted
        // while unwinding could panic again.
        if self.armed
            && !std::thread::panicking()
            && tracing::enabled!(target: TARGET, tracing::Level::DEBUG)
        {
            self.call.emit(self.provider, self.start, CANCELED);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::error::ErrorKind;
    use crate::id::ProviderId;
    use crate::provider::CheckReport;
    use crate::redact::Detail;

    /// A client that does nothing: `Call::observe` only asks it for its ID.
    struct Double;

    /// No cap: `Call::observe` admits every call at once.
    static UNCAPPED: std::sync::LazyLock<crate::admission::Admission> =
        std::sync::LazyLock::new(|| {
            crate::admission::Admission::with(
                None,
                Duration::from_secs(30),
                Duration::from_secs(10),
            )
        });

    impl crate::admission::Admitted for Double {
        fn admission(&self) -> &crate::admission::Admission {
            &UNCAPPED
        }

        fn timing(&self) -> crate::bounds::Timing {
            crate::bounds::Timing::new(&UNCAPPED)
        }
    }

    impl Provider for Double {
        fn id(&self) -> ProviderId {
            ProviderId::Cloudflare
        }

        async fn check<'a>(
            &self,
            _zones: impl IntoIterator<Item = &'a DomainName> + Send,
        ) -> Result<CheckReport, Error> {
            Err(Error::unsupported(self.id(), Operation::Check))
        }
    }

    fn transient(maybe_applied: bool) -> Error {
        Error::Transient {
            detail: Detail::constant("no answer"),
            maybe_applied,
        }
    }

    fn protocol(maybe_applied: bool) -> Error {
        Error::Protocol {
            detail: Detail::constant("not the expected form"),
            maybe_applied,
        }
    }

    #[test]
    fn the_call_adds_what_it_did_to_an_open_outcome() {
        for build in [transient as fn(bool) -> Error, protocol] {
            let kind = build(false).kind();
            // Nothing that changes state may have been applied: the error is as its origin
            // built it.
            assert!(!Call::settle(build(false), false).maybe_applied());
            assert!(Call::settle(build(true), false).maybe_applied());
            // A request of the call may have been applied: the error says so, whatever the
            // request that failed did.
            assert!(Call::settle(build(false), true).maybe_applied());
            assert!(Call::settle(build(true), true).maybe_applied());
            // The kind and the text stay.
            let settled = Call::settle(build(false), true);
            assert_eq!(settled.kind(), kind);
            assert_eq!(settled.to_string(), build(false).to_string());
        }
    }

    /// Every kind a call can end with says what the call did: a refusal, or an error decided
    /// on this side, after a request that may have been applied is not "certainly nothing".
    #[test]
    fn every_kind_says_what_the_call_did() {
        let zone = DomainName::parse("example.org").unwrap();
        let errors = [
            Error::rejected(Some(400), "refused"),
            Error::rate_limited(Some(Duration::from_secs(7))),
            Error::conflict("changed"),
            Error::forbidden("denied"),
            Error::auth("denied"),
            Error::invalid_input("bad"),
            Error::precondition_failed("differs"),
            Error::config("bad"),
            Error::proxy_auth(),
            Error::zone_not_found(zone.clone()),
            Error::name_outside_zone(zone.clone(), zone.clone()),
            Error::unsupported(ProviderId::Cloudflare, Operation::SetRrset),
            Error::unsupported_record_type(ProviderId::Cloudflare, RecordType::TXT),
            transient(false),
            protocol(false),
            Error::stopped(crate::error::StopCause::Signal, false, "stopped"),
        ];
        // One of each kind but `NotCompiled`.
        let mut kinds: Vec<ErrorKind> = errors.iter().map(Error::kind).collect();
        kinds.push(ErrorKind::NotCompiled);
        kinds.sort_unstable_by_key(|kind| kind.as_str());
        let mut all = ErrorKind::ALL.to_vec();
        all.sort_unstable_by_key(|kind| kind.as_str());
        assert_eq!(kinds, all);
        for error in errors {
            assert!(!error.maybe_applied(), "{error}");
            // Nothing that changes state may have been applied: as the origin built it.
            let settled = Call::settle(error.clone(), false);
            assert!(!settled.maybe_applied(), "{error}");
            assert_eq!(format!("{settled:?}"), format!("{error:?}"));
            // A request of the call may have been applied: the error says so and is otherwise
            // the same.
            let settled = Call::settle(error.clone(), true);
            assert!(settled.maybe_applied(), "{error}");
            assert_eq!(settled.kind(), error.kind());
            assert_eq!(settled.to_string(), error.to_string());
            assert_eq!(settled.retry_after(), error.retry_after());
            assert_eq!(
                format!("{:?}", settled.with_maybe_applied(false)),
                format!("{error:?}")
            );
            // A flag the origin set stays.
            let known = error.clone().with_maybe_applied(true);
            assert!(Call::settle(known, false).maybe_applied(), "{error}");
        }
        // The one error no call returns has no flag.
        let not_compiled = Error::not_compiled(ProviderId::Cloudflare);
        assert!(!Call::settle(not_compiled, true).maybe_applied());
    }

    #[tokio::test(start_paused = true)]
    async fn observe_reads_what_the_call_reported() {
        let zone = DomainName::parse("example.org").unwrap();
        let name = DomainName::parse("_acme-challenge.example.org").unwrap();
        let call = Call::add_txt_value(&zone, &name);

        // The failed request was certainly not sent, and nothing was sent before it.
        let e = call
            .observe(&Double, || async { Err::<(), _>(transient(false)) })
            .await
            .unwrap_err();
        assert!(!e.maybe_applied());

        // The same failure after a request of the same call that may have been applied.
        let e = call
            .observe(&Double, || async {
                crate::applied::note();
                tokio::time::sleep(Duration::from_secs(1)).await;
                Err::<(), _>(transient(false))
            })
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient);
        assert!(e.maybe_applied());

        // An answer that cannot be interpreted keeps its kind and gains the flag.
        let e = call
            .observe(&Double, || async {
                crate::applied::note();
                Err::<(), _>(protocol(false))
            })
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol);
        assert!(e.maybe_applied());

        // So does a refusal: of a later request of the call, or of a repeat of the request
        // whose first attempt got no answer.
        let e = call
            .observe(&Double, || async {
                crate::applied::note();
                Err::<(), _>(Error::rejected(Some(422), "refused"))
            })
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected);
        assert!(e.maybe_applied());
        // The refusal of the only request that changes state: nothing was reported.
        let e = call
            .observe(&Double, || async {
                Err::<(), _>(Error::rejected(Some(422), "refused"))
            })
            .await
            .unwrap_err();
        assert!(!e.maybe_applied());

        // What one call reported does not reach the next.
        let e = call
            .observe(&Double, || async { Err::<(), _>(transient(false)) })
            .await
            .unwrap_err();
        assert!(!e.maybe_applied());

        // The rule is the same for every method: a read that reported nothing has no flag, and
        // one that did report has it.
        let e = Call::list_zones()
            .observe(&Double, || async { Err::<(), _>(transient(false)) })
            .await
            .unwrap_err();
        assert!(!e.maybe_applied());
        let e = Call::list_zones()
            .observe(&Double, || async {
                crate::applied::note();
                Err::<(), _>(transient(false))
            })
            .await
            .unwrap_err();
        assert!(e.maybe_applied());

        // A success is returned unchanged.
        let value = call
            .observe(&Double, || async {
                crate::applied::note();
                Ok(7)
            })
            .await
            .unwrap();
        assert_eq!(value, 7);
    }

    /// The operation events captured so far.
    #[cfg(feature = "__http")]
    fn events(
        capture: &crate::http::testing::echo::LogCapture,
    ) -> Vec<crate::http::testing::echo::Captured> {
        capture
            .entries()
            .into_iter()
            .filter(|e| e.target == TARGET && !e.span)
            .collect()
    }

    /// A call whose future is dropped while its work waits emits the event with the outcome
    /// `canceled` and the time up to the drop; a call that completes emits its own outcome and
    /// nothing more when its future is dropped afterwards; a future that is never polled emits
    /// nothing.
    #[cfg(feature = "__http")]
    #[tokio::test(start_paused = true)]
    async fn a_dropped_call_emits_the_event_as_canceled() {
        let (capture, _guard) = crate::http::testing::echo::LogCapture::install();
        let zone = DomainName::parse("example.org").unwrap();
        let name = DomainName::parse("_acme-challenge.example.org").unwrap();
        let call = Call::add_txt_value(&zone, &name);

        // The work would take a minute; the caller gives up after five seconds.
        let work = async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok::<(), Error>(())
        };
        let dropped = tokio::time::timeout(Duration::from_secs(5), call.observe(&Double, || work));
        assert!(dropped.await.is_err());
        let seen = events(&capture);
        assert_eq!(seen.len(), 1, "{}", capture.text());
        let event = &seen[0];
        assert_eq!(event.level, tracing::Level::DEBUG, "{event}");
        assert_eq!(event.field("message"), Some("provider operation"));
        assert_eq!(event.field("provider"), Some("cloudflare"), "{event}");
        assert_eq!(event.field("operation"), Some("add_txt_value"), "{event}");
        assert_eq!(event.field("zone"), Some("example.org."), "{event}");
        assert_eq!(
            event.field("name"),
            Some("_acme-challenge.example.org."),
            "{event}"
        );
        assert_eq!(event.field("rtype"), Some("TXT"), "{event}");
        assert_eq!(event.field("outcome"), Some("canceled"), "{event}");
        // `elapsed_ms` is wall time, which a paused clock does not move: a number is all that
        // can be asserted here.
        assert!(
            event
                .field("elapsed_ms")
                .is_some_and(|ms| ms.parse::<u64>().is_ok()),
            "{event}"
        );
        // The same fields as the event of a call that completes.
        let mut names = event.names();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "elapsed_ms",
                "message",
                "name",
                "operation",
                "outcome",
                "provider",
                "rtype",
                "zone"
            ]
        );

        // A call that completes: one event with its outcome, for a success and for an error,
        // and none when the finished future goes away.
        call.observe(&Double, || async { Ok::<(), Error>(()) })
            .await
            .unwrap();
        call.observe(&Double, || async { Err::<(), _>(transient(false)) })
            .await
            .unwrap_err();
        let outcomes: Vec<String> = events(&capture)
            .iter()
            .map(|e| e.field("outcome").unwrap_or_default().to_owned())
            .collect();
        assert_eq!(outcomes, ["canceled", "ok", "transient"]);

        // A future that is never polled has not started.
        drop(call.observe(&Double, || async { Ok::<(), Error>(()) }));
        assert_eq!(events(&capture).len(), 3, "{}", capture.text());

        // Every operation reports its own names when it is dropped: `check` the number of
        // zones.
        let pending = std::future::pending::<Result<(), Error>>();
        let dropped = tokio::time::timeout(
            Duration::from_secs(1),
            Call::check(3).observe(&Double, || pending),
        );
        assert!(dropped.await.is_err());
        let seen = events(&capture);
        let event = seen.last().unwrap();
        assert_eq!(event.field("operation"), Some("check"), "{event}");
        assert_eq!(event.field("zones"), Some("3"), "{event}");
        assert_eq!(event.field("outcome"), Some("canceled"), "{event}");
        assert_eq!(event.field("zone"), None, "{event}");
    }

    /// The future of a call holds its work once: the layers that run it (this one, the record
    /// of applied writes and the scope that record lives in) add a few words each, not a copy of
    /// the work. The work here holds 4 KiB across an await point. Measured on
    /// aarch64-apple-darwin with rustc 1.100.0 and 1.99.1, debug and release: the layers add 208
    /// bytes; in 0.3.0, where each layer took the work by value, they added three copies of it.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn the_layers_hold_the_work_once() {
        /// Most bytes the layers may add: room over the 208 measured, far below one copy.
        const LAYERS: usize = 512;
        let zone = DomainName::parse("example.org").unwrap();
        let name = DomainName::parse("_acme-challenge.example.org").unwrap();
        let call = Call::add_txt_value(&zone, &name);
        let work = || async {
            let buffer = std::hint::black_box([0u8; 4096]);
            tokio::task::yield_now().await;
            Ok::<usize, Error>(buffer.len())
        };
        let alone = size_of_val(&work());
        let called = size_of_val(&call.observe(&Double, work));
        assert!(alone >= 4096, "{alone}");
        assert!(
            called <= alone + LAYERS,
            "{called} bytes for a call whose work is {alone} bytes"
        );
    }

    /// A call that a stop ended reports the outcome `stopped`, also when the code after the
    /// safe point made another error of the stop.
    #[cfg(feature = "__http")]
    #[tokio::test(start_paused = true)]
    async fn a_stopped_call_reports_the_outcome_stopped() {
        let (capture, _guard) = crate::http::testing::echo::LogCapture::install();
        let zone = DomainName::parse("example.org").unwrap();
        let name = DomainName::parse("_acme-challenge.example.org").unwrap();
        let stop = crate::StopSignal::new();
        let e = crate::stop::run(&stop, || {
            Call::add_txt_value(&zone, &name).observe(&Double, || async {
                stop.stop();
                crate::stop::point(crate::stop::at::WRITE)
                    .map_err(|_| transient(true))
                    .map(|()| 0)
            })
        })
        .await
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Stopped);
        assert!(e.maybe_applied());
        let outcomes: Vec<String> = events(&capture)
            .iter()
            .map(|e| e.field("outcome").unwrap_or_default().to_owned())
            .collect();
        assert_eq!(outcomes, ["stopped"]);
    }

    /// With no subscriber interested in the event, dropping a call does nothing.
    #[tokio::test(start_paused = true)]
    async fn a_dropped_call_without_a_subscriber_is_silent() {
        let zone = DomainName::parse("example.org").unwrap();
        let call = Call::list_rrsets(&zone);
        let pending = std::future::pending::<Result<(), Error>>();
        let dropped =
            tokio::time::timeout(Duration::from_secs(1), call.observe(&Double, || pending));
        assert!(dropped.await.is_err());
    }
}
