//! The time bounds of a call (design section 3.7): the public answer to "how long can this call
//! take after a stop, and in all" ([`Provider::time_bound`](crate::Provider::time_bound)), and
//! the primitives every client's figures are built from, read from the constants the transport
//! uses, so that a change to a retry rule changes the bound.
//!
//! The terms, as design section 3.7 names them:
//!
//! - `T`: the longest single attempt of a request: the context's `request_timeout`, and
//!   `connect_timeout + request_timeout` for RFC 2136;
//! - `I`: the client's pacing interval (zero for a client that does not pace), and `N` the
//!   client's cap on the calls that run at a time (`ContextOptions::max_concurrent_calls`);
//! - `a = T + N × I`: one attempt with its wait at the pacing gate behind at most `N − 1` other
//!   calls of the client (`T + P` in isolation, `P = I`);
//! - `w`: the waits between the attempts of a request the transport repeats: the longest
//!   back-off of each, or, when the provider states waits, the longest stated wait the transport
//!   sleeps through (`MAX_INLINE_WAIT`);
//! - `A = MAX_ATTEMPTS × a + w`: a request the transport repeats, with a static credential;
//! - `F = A`: a token exchange, which is such a request.
//!
//! The figures depend on the crate's algorithm (attempts, waits, settling sections) and the
//! application's settings, never on how fast a provider answers: every attempt is bounded by the
//! timeout, every wait by a constant or a setting.

use std::time::Duration;

/// The guaranteed upper bounds of the time of one call, as
/// [`Provider::time_bound`](crate::Provider::time_bound) gives them for an operation of a client
/// and a grace period (design section 3.7).
///
/// The bounds follow from the crate's own algorithm (attempts, waits, settling sections) and the
/// application's settings: `ContextOptions::request_timeout` (and `connect_timeout` for RFC
/// 2136), the client's pacing interval, [`ContextOptions::max_concurrent_calls`] and the grace
/// period of the [`StopSignal`](crate::StopSignal). How fast the provider answers does not enter:
/// every attempt is bounded by the timeout and every wait by a constant or a setting.
///
/// [`ContextOptions::max_concurrent_calls`]: crate::ContextOptions::max_concurrent_calls
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TimeBound {
    /// From the instant the stop fires (by [`StopSignal::stop`](crate::StopSignal::stop) or by
    /// its deadline) to the call's return, for a call made through
    /// [`Stoppable`](crate::Stoppable) under a signal with the grace period the bound was asked
    /// for. A call that waits in the cap's queue when the stop fires returns at once.
    pub after_stop: Bound,
    /// From the instant the call is admitted (past the queue of
    /// [`ContextOptions::max_concurrent_calls`](crate::ContextOptions::max_concurrent_calls)) to
    /// its return, without a stop. The time in that queue depends on how many calls the
    /// application starts at once, and the crate does not bound it; a deadline does
    /// ([`TimeBound::under_deadline`]).
    pub whole_call: Bound,
}

impl TimeBound {
    /// The bound of an implementation of [`Provider`](crate::Provider) that states none: the
    /// default of [`Provider::time_bound`](crate::Provider::time_bound).
    pub const NOT_STATED: TimeBound = TimeBound {
        after_stop: Bound::Unbounded(Unbounded::NotStated),
        whole_call: Bound::Unbounded(Unbounded::NotStated),
    };

    /// A bound from its fields, for an implementation of [`Provider`](crate::Provider) outside
    /// the crate (a test double) that states one.
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use zonewright::{Bound, TimeBound, Unbounded};
    ///
    /// let bound = TimeBound::new(
    ///     Bound::Within(Duration::from_secs(5)),
    ///     Bound::Unbounded(Unbounded::StepsNotCounted),
    /// );
    /// assert_eq!(bound.after_stop.duration(), Some(Duration::from_secs(5)));
    /// ```
    #[must_use]
    pub const fn new(after_stop: Bound, whole_call: Bound) -> TimeBound {
        TimeBound {
            after_stop,
            whole_call,
        }
    }

    /// The bound of the whole call, from its start (the queue of the cap included), under a
    /// signal whose deadline is at most `budget` after the call starts
    /// ([`StopSignal::within`](crate::StopSignal::within)): `budget` plus
    /// [`after_stop`](TimeBound::after_stop), or [`whole_call`](TimeBound::whole_call) when that
    /// is shorter and the queue is empty.
    #[must_use]
    pub fn under_deadline(&self, budget: Duration) -> Bound {
        match self.after_stop {
            Bound::Within(after) => Bound::Within(budget.saturating_add(after)),
            unbounded @ Bound::Unbounded(_) => unbounded,
        }
    }
}

/// An upper bound of a time, or the reason there is none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Bound {
    /// At most this long. A figure beyond what `Duration` holds is `Duration::MAX`.
    Within(Duration),
    /// No bound follows from the settings.
    Unbounded(Unbounded),
}

impl Bound {
    /// The duration of a [`Bound::Within`]; `None` when unbounded.
    #[must_use]
    pub fn duration(&self) -> Option<Duration> {
        match self {
            Bound::Within(duration) => Some(*duration),
            Bound::Unbounded(_) => None,
        }
    }
}

/// Why a [`Bound`] is unbounded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unbounded {
    /// The client has no cap on the calls that run at a time
    /// ([`ContextOptions::max_concurrent_calls`](crate::ContextOptions::max_concurrent_calls) is
    /// `None`), and the time includes a wait the stop does not cut behind the client's other
    /// calls: at its request pacing, or for a token another call is exchanging. Setting a cap
    /// makes it bounded.
    NoConcurrencyCap,
    /// The call can wait for the lock of its name or zone behind the client's other calls (at
    /// most `N − 1` of them under a cap of `N`), and how long those take depends on what they
    /// are. A cap of one removes the wait.
    BehindOtherCalls,
    /// The number of requests of the operation depends on the zone and the records (the pages
    /// of a listing, the records a value or a set touches, the looks at a provider-side
    /// operation), and the crate counts it only by the general formula of design section 3.7,
    /// `steps × (attempts × (pacing + request_timeout) + back-off)`. A deadline bounds it
    /// ([`TimeBound::under_deadline`]).
    StepsNotCounted,
    /// The implementation of [`Provider`](crate::Provider) states no bound: one outside the
    /// crate.
    NotStated,
}

// ---- What the clients describe, and the computation ---------------------------------------------

// Used by the clients and the admission; with `__provider` enabled alone, by none of them.
#[cfg(feature = "__provider")]
#[cfg_attr(not(feature = "all-providers"), allow(unused_imports))]
pub(crate) use computed::{Timing, time_bound};

#[cfg(feature = "nicru")]
pub(crate) use computed::{Settings, Terms};

#[cfg(all(test, feature = "nicru"))]
pub(crate) use computed::seconds;

#[cfg(feature = "__provider")]
mod computed {
    // Each client uses what it needs; with only some providers enabled, part is unused.
    #![cfg_attr(not(feature = "all-providers"), allow(dead_code))]

    use std::num::NonZeroUsize;
    use std::time::Duration;

    use super::{Bound, TimeBound, Unbounded};
    use crate::admission::Admission;
    use crate::error::Operation;

    /// The number of attempts of a request the transport repeats, and the waits between them
    /// when the provider states waits: the longest the transport sleeps through
    /// (`MAX_INLINE_WAIT`) or the back-off, whichever is longer, for each repeat.
    #[cfg(feature = "__http")]
    fn repeats(stated_waits: bool) -> (u32, Duration) {
        use crate::http::retry::{MAX_ATTEMPTS, MAX_INLINE_WAIT, backoff_bound};
        let waits = (1..MAX_ATTEMPTS)
            .map(|n| {
                let backoff = backoff_bound(n);
                if stated_waits {
                    backoff.max(MAX_INLINE_WAIT)
                } else {
                    backoff
                }
            })
            .fold(Duration::ZERO, Duration::saturating_add);
        (MAX_ATTEMPTS, waits)
    }

    /// Without the HTTP transport (an RFC 2136 build) there is no repeated request in a section
    /// to count: the RFC 2136 client has no settling section (design section 3.9).
    #[cfg(not(feature = "__http"))]
    fn repeats(_stated_waits: bool) -> (u32, Duration) {
        (1, Duration::ZERO)
    }

    /// The settings a bound is computed for.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Settings {
        /// `T`: the longest single attempt (the context's `request_timeout`).
        pub(crate) request_timeout: Duration,
        /// `I`: the client's request pacing; zero for an unpaced client.
        pub(crate) pacing: Duration,
        /// Every repeat waits the longest wait a provider can state and the transport sleeps
        /// through, instead of the back-off.
        pub(crate) stated_waits: bool,
        /// Other calls of the client that may be queued ahead of an attempt at the pacing gate
        /// and ahead of a request at the token cache: `N − 1` under a cap of `N`, zero in
        /// isolation.
        pub(crate) contenders: u32,
    }

    /// The primitives of design section 3.7 for one [`Settings`].
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Terms {
        /// `a`: one attempt with its pacing wait, behind the contenders.
        pub(crate) attempt: Duration,
        /// `w`: the waits between the attempts of a repeated request.
        pub(crate) waits: Duration,
        /// The attempts of a repeated request.
        attempts: u32,
    }

    impl Terms {
        pub(crate) fn new(settings: Settings) -> Terms {
            let (attempts, waits) = repeats(settings.stated_waits);
            let pacing = settings
                .pacing
                .saturating_mul(settings.contenders.saturating_add(1));
            Terms {
                attempt: settings.request_timeout.saturating_add(pacing),
                waits,
                attempts,
            }
        }

        /// `A`: a request the transport repeats, with a static credential.
        pub(crate) fn repeated(&self) -> Duration {
            self.attempt
                .saturating_mul(self.attempts)
                .saturating_add(self.waits)
        }

        /// `F`: a token exchange.
        pub(crate) fn exchange(&self) -> Duration {
            self.repeated()
        }
    }

    /// How the calls of a client are bounded.
    #[derive(Clone, Copy, Debug)]
    enum Shape {
        /// The general formula (design section 3.7): the attempt in flight, the settling
        /// sections of the writes and the single-record replacement, counted in requests.
        General {
            /// Requests of the longest settling section a write of the client can be in when
            /// the stop fires, after the attempt in flight.
            settling: u32,
            /// Requests of a single-record replacement from its delete on, which run past the
            /// grace period (`stop::finishing`).
            finishing: u32,
        },
        /// nic.ru's chains (`providers/nicru/bounds.rs`).
        #[cfg(feature = "nicru")]
        Nicru,
    }

    /// What the time bounds of a client's calls are computed from: the context's timeouts and
    /// cap (from the client's [`Admission`]), the client's pacing and token use, and the shape
    /// of its settling sections. Every client builds one (`admission::Admitted::timing`).
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Timing {
        attempt: Duration,
        pacing: Duration,
        cap: Option<NonZeroUsize>,
        tokens: bool,
        shape: Shape,
    }

    impl Timing {
        /// A client that does not pace, exchanges no token and has no settling section: every
        /// stop returns within the attempt in flight.
        pub(crate) fn new(admission: &Admission) -> Timing {
            Timing {
                attempt: admission.request_timeout(),
                pacing: Duration::ZERO,
                cap: admission.cap(),
                tokens: false,
                shape: Shape::General {
                    settling: 0,
                    finishing: 0,
                },
            }
        }

        /// An attempt also connects within `connect_timeout` (RFC 2136).
        #[must_use]
        pub(crate) fn connecting(mut self, admission: &Admission) -> Timing {
            self.attempt = admission
                .connect_timeout()
                .saturating_add(admission.request_timeout());
            self
        }

        /// The client spaces its requests by `interval` (deSEC: its writes, per domain).
        #[must_use]
        pub(crate) fn paced(mut self, interval: Duration) -> Timing {
            self.pacing = interval;
            self
        }

        /// The client exchanges credentials for tokens through the transport's token cache.
        #[must_use]
        pub(crate) fn tokens(mut self) -> Timing {
            self.tokens = true;
            self
        }

        /// The longest settling section of a write runs `requests` requests after the attempt
        /// in flight; a single-record replacement runs `finishing` of them past the grace
        /// period.
        #[must_use]
        pub(crate) fn sections(mut self, requests: u32, finishing: u32) -> Timing {
            self.shape = Shape::General {
                settling: requests,
                finishing,
            };
            self
        }

        /// nic.ru's chains.
        #[cfg(feature = "nicru")]
        #[must_use]
        pub(crate) fn nicru(mut self) -> Timing {
            self.shape = Shape::Nicru;
            self
        }

        /// The settings of the bound: the worst case, stated waits and every contender.
        fn settings(&self) -> Option<Settings> {
            let contenders = match self.cap {
                Some(cap) => u32::try_from(cap.get() - 1).unwrap_or(u32::MAX),
                None if self.contended() => return None,
                None => 0,
            };
            Some(Settings {
                request_timeout: self.attempt,
                pacing: self.pacing,
                stated_waits: true,
                contenders,
            })
        }

        /// An uncut request waits behind the client's other calls: at the pacing gate or for a
        /// token.
        fn contended(&self) -> bool {
            !self.pacing.is_zero() || self.tokens
        }

        /// A request inside a section the stop does not cut, with every wait behind the
        /// client's other calls: `None` when those waits have no bound (no cap).
        fn uncut_request(&self) -> Option<Duration> {
            let settings = self.settings()?;
            let terms = Terms::new(settings);
            // Each attempt: its own exchange and those of the contenders ahead of it at the
            // token cache, each a repeated request paced the same way.
            let exchanges = if self.tokens {
                terms
                    .exchange()
                    .saturating_mul(settings.contenders.saturating_add(1))
            } else {
                Duration::ZERO
            };
            Some(
                Terms {
                    attempt: terms.attempt.saturating_add(exchanges),
                    ..terms
                }
                .repeated(),
            )
        }

        /// The cap that bounds the waits of a whole call behind other calls: `Err` with the
        /// reason when there is none, or more than one call can run.
        #[cfg(feature = "nicru")]
        fn alone(&self) -> Result<(), Unbounded> {
            match self.cap.map(NonZeroUsize::get) {
                None => Err(Unbounded::NoConcurrencyCap),
                Some(1) => Ok(()),
                Some(_) => Err(Unbounded::BehindOtherCalls),
            }
        }
    }

    /// A write: the operations that settling sections and single-record replacements are part
    /// of.
    fn writes(operation: Operation) -> bool {
        matches!(
            operation,
            Operation::SetRrset
                | Operation::DeleteRrset
                | Operation::AddTxtValue
                | Operation::RemoveTxtValue
                | Operation::UpdateSoa
        )
    }

    /// An operation that can replace a record of a single-record type (CNAME, DNAME, SOA).
    fn replaces(operation: Operation) -> bool {
        matches!(operation, Operation::SetRrset | Operation::UpdateSoa)
    }

    /// The smaller of two bounds that both hold.
    fn shorter(a: Option<Duration>, b: Option<Duration>) -> Option<Duration> {
        match (a, b) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// The bounds of a call of `operation` at a client with `timing`, under a stop with
    /// `grace` (design section 3.7).
    ///
    /// After a stop: without a grace period, the attempt in flight `T` and then the longest
    /// settling section the call can be in, each of its requests uncut; with one, `g + T`, or
    /// `g` and a single-record replacement that has started its delete, whichever is longer.
    /// The smaller of the two holds in either case.
    pub(crate) fn time_bound(
        timing: Timing,
        operation: Operation,
        grace: Option<Duration>,
    ) -> TimeBound {
        let (no_grace, finishing) = match timing.shape {
            Shape::General {
                settling,
                finishing,
            } => {
                let uncut = |requests: u32| {
                    if requests == 0 {
                        Some(Duration::ZERO)
                    } else {
                        timing.uncut_request().map(|r| r.saturating_mul(requests))
                    }
                };
                let settling = if writes(operation) { settling } else { 0 };
                let finishing = if replaces(operation) { finishing } else { 0 };
                (
                    uncut(settling).map(|tail| timing.attempt.saturating_add(tail)),
                    uncut(finishing),
                )
            }
            #[cfg(feature = "nicru")]
            Shape::Nicru => {
                use crate::providers::nicru::bounds as chains;
                let settings = timing.settings();
                let (tails, finishing) = chains::after_stop(operation);
                let no_grace = if tails.is_empty() {
                    Some(timing.attempt)
                } else {
                    settings.map(|s| timing.attempt.max(chains::worst(s, &tails)))
                };
                let finishing = match finishing {
                    None => Some(Duration::ZERO),
                    Some(chain) => settings.map(|s| chains::worst(s, &[chain])),
                };
                (no_grace, finishing)
            }
        };
        let with_grace = grace.and_then(|g| {
            finishing.map(|finishing| g.saturating_add(timing.attempt.max(finishing)))
        });
        let after_stop = match shorter(no_grace, with_grace) {
            Some(bound) => Bound::Within(bound),
            None => Bound::Unbounded(Unbounded::NoConcurrencyCap),
        };
        TimeBound {
            after_stop,
            whole_call: whole_call(timing, operation),
        }
    }

    /// The whole call, from its admission, without a stop.
    fn whole_call(timing: Timing, operation: Operation) -> Bound {
        // Read by nic.ru's chains only.
        let _ = operation;
        match timing.shape {
            Shape::General { .. } => Bound::Unbounded(Unbounded::StepsNotCounted),
            #[cfg(feature = "nicru")]
            Shape::Nicru => {
                use crate::providers::nicru::bounds as chains;
                let Some(chain) = chains::whole(operation) else {
                    return Bound::Unbounded(Unbounded::StepsNotCounted);
                };
                // `list_zones` and `check` take no lock: only the pacing and the token cache
                // stand between them and the other calls, and the cap bounds those.
                let locks = !matches!(operation, Operation::ListZones | Operation::Check);
                if locks && let Err(reason) = timing.alone() {
                    return Bound::Unbounded(reason);
                }
                match timing.settings() {
                    Some(settings) => Bound::Within(chains::worst(settings, &[chain])),
                    None => Bound::Unbounded(Unbounded::NoConcurrencyCap),
                }
            }
        }
    }

    /// Seconds as the table prints them: one decimal, and minutes and seconds from a minute on.
    #[cfg(test)]
    pub(crate) fn seconds(value: f64) -> String {
        let tenths = (value * 10.0).round();
        let text = format!("{:.1} s", tenths / 10.0);
        if value < 60.0 {
            return text;
        }
        let whole = (tenths / 10.0).round();
        let minutes = (whole / 60.0).floor();
        let rest = whole - minutes * 60.0;
        format!("{text} ({minutes:.0} min {rest:.0} s)")
    }
}

#[cfg(all(test, feature = "__http", feature = "__provider"))]
mod tests {
    use std::num::NonZeroUsize;
    use std::time::Duration;

    use super::computed::{Settings, Terms, Timing, time_bound};
    use super::{Bound, TimeBound, Unbounded};
    use crate::admission::Admission;
    use crate::error::Operation;

    const SECOND: Duration = Duration::from_secs(1);

    #[test]
    fn the_primitives_follow_the_transport() {
        let settings = Settings {
            request_timeout: SECOND * 30,
            pacing: Duration::from_millis(500),
            stated_waits: false,
            contenders: 0,
        };
        let terms = Terms::new(settings);
        assert_eq!(terms.attempt, Duration::from_millis(30_500));
        // 625 ms and 1250 ms.
        assert_eq!(terms.waits, Duration::from_millis(1875));
        assert_eq!(terms.repeated(), Duration::from_millis(93_375));
        let stated = Terms::new(Settings {
            stated_waits: true,
            ..settings
        });
        assert_eq!(stated.repeated(), Duration::from_millis(151_500));
        // Two contenders ahead at the gate: three intervals per attempt.
        let queued = Terms::new(Settings {
            contenders: 2,
            ..settings
        });
        assert_eq!(queued.attempt, Duration::from_millis(31_500));
    }

    fn admission(cap: usize) -> Admission {
        Admission::with(NonZeroUsize::new(cap), SECOND * 30, SECOND * 10)
    }

    /// A client without a section: the attempt in flight, with or without a cap or a grace
    /// period; no whole-call figure.
    #[test]
    fn without_a_section_the_attempt_in_flight() {
        for cap in [0, 1, 4] {
            let admission = admission(cap);
            let timing = Timing::new(&admission).paced(SECOND).tokens();
            for grace in [None, Some(SECOND * 5)] {
                let bound = time_bound(timing, Operation::SetRrset, grace);
                assert_eq!(
                    bound.after_stop,
                    Bound::Within(SECOND * 30),
                    "{cap} {grace:?}"
                );
                assert_eq!(
                    bound.whole_call,
                    Bound::Unbounded(Unbounded::StepsNotCounted)
                );
                assert_eq!(
                    bound.under_deadline(SECOND * 60),
                    Bound::Within(SECOND * 90)
                );
            }
        }
        let rfc2136 = admission(0);
        let timing = Timing::new(&rfc2136).connecting(&rfc2136);
        assert_eq!(
            time_bound(timing, Operation::AddTxtValue, None).after_stop,
            Bound::Within(SECOND * 40)
        );
    }

    /// A paced client with a section: unbounded without a cap, unless a grace period applies
    /// to an operation that replaces no single-record type; with a cap, the formula.
    #[test]
    fn a_section_needs_a_cap_where_the_client_paces() {
        let open = admission(0);
        let timing = Timing::new(&open).paced(SECOND * 3).sections(4, 4);
        let unbounded = Bound::Unbounded(Unbounded::NoConcurrencyCap);
        assert_eq!(
            time_bound(timing, Operation::SetRrset, None).after_stop,
            unbounded
        );
        assert_eq!(
            time_bound(timing, Operation::SetRrset, Some(SECOND)).after_stop,
            unbounded
        );
        assert_eq!(
            time_bound(timing, Operation::AddTxtValue, Some(SECOND)).after_stop,
            Bound::Within(SECOND * 31)
        );
        assert_eq!(
            time_bound(timing, Operation::GetRrset, None).after_stop,
            Bound::Within(SECOND * 30)
        );
        assert_eq!(
            time_bound(timing, Operation::SetRrset, None).under_deadline(SECOND),
            unbounded
        );
        // A cap of two: each attempt `T + 2I` = 36 s, a request `3 × 36 + 60` = 168 s.
        let capped = admission(2);
        let timing = Timing::new(&capped).paced(SECOND * 3).sections(4, 4);
        let request = SECOND * 168;
        assert_eq!(
            time_bound(timing, Operation::SetRrset, None).after_stop,
            Bound::Within(SECOND * 30 + request * 4)
        );
        assert_eq!(
            time_bound(timing, Operation::SetRrset, Some(SECOND * 10)).after_stop,
            Bound::Within(SECOND * 10 + request * 4)
        );
        // A grace period longer than the section: the bound without it is the smaller.
        assert_eq!(
            time_bound(timing, Operation::DeleteRrset, Some(SECOND * 10_000)).after_stop,
            Bound::Within(SECOND * 30 + request * 4)
        );
        // A client that exchanges tokens: each attempt also waits for two exchanges, each a
        // repeated request of such attempts (`3 × 30 + 60` = 150 s without pacing).
        let timing = Timing::new(&capped).tokens().sections(1, 0);
        let attempt = SECOND * 30 + SECOND * 150 * 2;
        assert_eq!(
            time_bound(timing, Operation::AddTxtValue, None).after_stop,
            Bound::Within(SECOND * 30 + attempt * 3 + SECOND * 60)
        );
    }

    #[test]
    fn the_default_states_nothing() {
        assert_eq!(
            TimeBound::NOT_STATED.under_deadline(SECOND),
            Bound::Unbounded(Unbounded::NotStated)
        );
        assert_eq!(Bound::Within(SECOND).duration(), Some(SECOND));
        assert_eq!(TimeBound::NOT_STATED.after_stop.duration(), None);
    }
}
