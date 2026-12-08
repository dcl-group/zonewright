//! Bounded polling of provider-side operations (design section 3.7).

use std::cell::Cell;
use std::future::Future;
use std::time::Duration;

use crate::error::Error;
use crate::redact::Detail;
use crate::scoped;

use super::retry::MAX_INLINE_WAIT;

thread_local! {
    /// The wait that a 503 answer stated to the look being made, when the transport returned
    /// that answer as an error instead of waiting it out ([`unavailable_for`]).
    static UNAVAILABLE: Cell<Option<Option<Duration>>> = const { Cell::new(None) };
}

/// Reports to the look at a provider-side operation that is being made that the provider
/// answered a request of it with 503 and stated `wait` in `Retry-After`, and that the transport
/// returns that answer as `Error::Transient`: the request is not repeated, or the wait is longer
/// than the transport sleeps. `Transient` carries no wait, so this is how the wait reaches the
/// poller, which treats it as it treats the wait of a rate-limit answer. Outside a look nothing
/// happens, and neither does it for the exchange for a new token that a look makes
/// ([`beside_the_look`]): the poller reads the wait as the status request's.
pub(super) fn unavailable_for(wait: Duration) {
    scoped::update(&UNAVAILABLE, |_| Some(wait));
}

/// Runs `work`, a request a look makes besides its status request (the exchange for a new
/// token), so that a wait a 503 answer stated to it is not reported to the look: that wait is
/// another endpoint's, and the poller reads a reported wait as the status request's.
///
/// The work is boxed: it is a request of its own, it runs inside every request that carries a
/// token, and held inline in the scope's future it made the future of a call large enough to
/// overflow the stack of a test thread in a debug build. It is built here, from `make`, rather
/// than passed in, because an argument of an `async fn` stays in its future: a future passed in
/// by value would be held inline next to its box. `make` only builds the future and does no work
/// itself: it runs before the scope is entered.
pub(super) async fn beside_the_look<M, F>(make: M) -> F::Output
where
    M: FnOnce() -> F,
    F: Future,
{
    scoped::run(&UNAVAILABLE, None, || Box::pin(make())).await.0
}

/// Floor of every polling interval: a configured value below it would turn the wait into a hot
/// loop against the provider's API.
pub(crate) const MIN_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// The polling interval: the configured value or `default_ms`, at least [`MIN_POLL_INTERVAL`].
pub(crate) fn poll_interval(configured_ms: Option<u64>, default_ms: u64) -> Duration {
    Duration::from_millis(configured_ms.unwrap_or(default_ms)).max(MIN_POLL_INTERVAL)
}

/// One look at a provider-side operation.
#[derive(Debug)]
pub(crate) enum PollStep<T> {
    /// The operation finished; polling ends with this value.
    Done(T),
    /// Still running; poll again after the interval.
    Pending,
    /// The operation finished with an error (the provider's refusal, or a failed condition the
    /// client handles); polling ends with this error as it is.
    Failed(Error),
}

/// Polls an operation the provider completes asynchronously: at most `max_polls` looks,
/// `interval` apart. The first look is made at once.
///
/// - [`PollStep::Done`] and [`PollStep::Failed`] end the polling with their value.
/// - An operation still running after the last look is `Error::Transient`: the write was
///   accepted and its outcome is unknown.
/// - A look that fails (its future returns `Err`) with `Error::RateLimited` or
///   `Error::Transient` does not end the polling while looks remain: the provider throttling
///   the status request, or one status request lost on the network, says nothing about the
///   write. The next look is made after the interval, or after the wait the answer states when
///   that is longer: the wait of a rate-limit answer, which the error carries, or the
///   `Retry-After` of a 503 answer to the status request, which the transport reports to the
///   look ([`unavailable_for`]). A stated wait over [`MAX_INLINE_WAIT`] ends the polling, whichever
///   of the two answers states it: the poller does not sleep longer than the transport would,
///   and it does not look again sooner than the provider asked.
/// - A look that fails in any other way, or the failure of the last look, is
///   `Error::Transient`, for the same reason as an operation still running, whatever the kind
///   of the failure; its detail is kept.
///
/// A failed look counts as a look, so the total time stays bounded: at most `max_polls − 1`
/// waits, each the interval or, after a look whose answer stated a wait, at most the longer of
/// the interval and [`MAX_INLINE_WAIT`], plus the looks themselves. For the bound to be the
/// poller's, a look sends its status request with `Request::look`, which the transport sends
/// once: a request it repeated would be up to three requests and two waits of its own inside
/// one look. A look whose client has to renew its token (the token is due for renewal, or the
/// status request of the look before was answered `401`) also makes the token exchange, which the transport
/// repeats like any idempotent request: up to three requests at the transport's timeouts and two
/// waits of up to [`MAX_INLINE_WAIT`] each, before the status request is sent.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Poller {
    interval: Duration,
    max_polls: u32,
}

impl Poller {
    /// A poller with `interval` (raised to [`MIN_POLL_INTERVAL`]) and at most `max_polls` looks
    /// (at least one).
    pub(crate) fn new(interval: Duration, max_polls: u32) -> Poller {
        Poller {
            interval: interval.max(MIN_POLL_INTERVAL),
            max_polls: max_polls.max(1),
        }
    }

    /// The interval and the largest number of looks, for the tests that check how a client
    /// built its poller.
    #[cfg(test)]
    pub(crate) fn bounds(&self) -> (Duration, u32) {
        (self.interval, self.max_polls)
    }

    /// Runs `look` until the operation is done, failed, or the polls are used up.
    pub(crate) async fn run<T, F, Fut>(&self, mut look: F) -> Result<T, Error>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<PollStep<T>, Error>>,
    {
        let mut wait = self.interval;
        for poll in 1..=self.max_polls {
            if poll > 1 {
                // A safe point (design section 3.9): the write was accepted before the first
                // look, so a stop here may leave it applied.
                crate::stop::pause(crate::stop::at::POLL, wait)
                    .await
                    .map_err(|e| e.with_maybe_applied(true))?;
            }
            wait = self.interval;
            let (step, unavailable) = scoped::run(&UNAVAILABLE, None, &mut look).await;
            match step {
                Ok(PollStep::Done(value)) => return Ok(value),
                Ok(PollStep::Failed(e)) => return Err(e),
                Ok(PollStep::Pending) => {}
                // A look stopped in flight or before its request: the stop is final, never a
                // failed look to follow with another.
                Err(e @ Error::Stopped { .. }) => return Err(e.with_maybe_applied(true)),
                Err(e) => match self.wait_after(&e, unavailable) {
                    Some(next) if poll < self.max_polls => wait = next,
                    _ => return Err(as_transient(e)),
                },
            }
        }
        Err(Error::Transient {
            detail: Detail::constant(
                "the provider accepted the change, but its operation was still running after the last poll",
            ),
            maybe_applied: true,
        })
    }

    /// The wait before the next look when a look failed with `e`, or `None` when the failure
    /// ends the polling: only a rate-limit answer and a transient failure are worth another
    /// look, and an answer that asks for more than [`MAX_INLINE_WAIT`] is not waited out.
    /// `unavailable` is the wait a 503 answer stated to the look ([`unavailable_for`]); it
    /// counts for a transient failure, which is what the transport makes of such an answer.
    fn wait_after(&self, e: &Error, unavailable: Option<Duration>) -> Option<Duration> {
        let stated = match e {
            Error::RateLimited { retry_after, .. } => *retry_after,
            Error::Transient { .. } => unavailable,
            _ => return None,
        }
        .unwrap_or_default();
        (stated <= MAX_INLINE_WAIT).then(|| self.interval.max(stated))
    }
}

/// A failed look as `Error::Transient`, keeping the detail where the error has one. The write
/// was accepted before the first look, so the error says that it may have been applied
/// whatever the look itself did. A stop stays a stop.
fn as_transient(e: Error) -> Error {
    if let Error::Stopped { .. } = e {
        return e.with_maybe_applied(true);
    }
    let detail = match e {
        Error::Transient { detail, .. }
        | Error::Config { detail, .. }
        | Error::InvalidInput { detail, .. }
        | Error::Auth { detail, .. }
        | Error::Forbidden { detail, .. }
        | Error::PreconditionFailed { detail, .. }
        | Error::Conflict { detail, .. }
        | Error::Rejected { detail, .. }
        | Error::Protocol { detail, .. } => detail,
        _ => Detail::constant("the provider accepted the change, but polling its operation failed"),
    };
    Error::Transient {
        detail,
        maybe_applied: true,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use tokio::time::Instant;

    use super::*;
    use crate::error::ErrorKind;

    /// The exchange for a token runs boxed, and `beside_the_look` builds it from the closure:
    /// its future is the same few words whatever the size of the exchange. The work here holds
    /// 4 KiB across an await point. Measured on aarch64-apple-darwin with rustc 1.100.0 and
    /// 1.99.1, debug and release: 96 bytes; taken by value, the work stayed in the future next
    /// to its box.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn the_token_exchange_is_held_behind_its_box() {
        /// Most bytes of the layer's future: room over what was measured, far below the work.
        const BESIDE: usize = 512;
        let work = || async {
            let buffer = std::hint::black_box([0u8; 4096]);
            tokio::task::yield_now().await;
            buffer.len()
        };
        let alone = size_of_val(&work());
        let beside = size_of_val(&beside_the_look(work));
        assert!(alone >= 4096, "{alone}");
        assert!(beside <= BESIDE, "{beside} bytes for a work of {alone}");
    }

    #[test]
    fn intervals_have_a_floor() {
        assert_eq!(poll_interval(Some(1), 1000), MIN_POLL_INTERVAL);
        assert_eq!(poll_interval(Some(0), 1000), Duration::from_millis(250));
        assert_eq!(poll_interval(None, 2000), Duration::from_millis(2000));
        assert_eq!(poll_interval(Some(5000), 1000), Duration::from_millis(5000));
        assert_eq!(Poller::new(Duration::ZERO, 0).max_polls, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn done_after_some_pending_looks() {
        let looks = AtomicU32::new(0);
        let start = Instant::now();
        let poller = Poller::new(Duration::from_millis(1000), 60);
        let value = poller
            .run(|| async {
                let n = looks.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(if n < 4 {
                    PollStep::Pending
                } else {
                    PollStep::Done(n)
                })
            })
            .await
            .unwrap();
        assert_eq!(value, 4);
        assert_eq!(start.elapsed(), Duration::from_millis(3000));
    }

    #[tokio::test(start_paused = true)]
    async fn attempts_and_time_are_bounded() {
        let looks = AtomicU32::new(0);
        let start = Instant::now();
        let poller = Poller::new(Duration::from_millis(2000), 60);
        let e = poller
            .run(|| async {
                looks.fetch_add(1, Ordering::SeqCst);
                Ok(PollStep::<()>::Pending)
            })
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient);
        assert_eq!(looks.load(Ordering::SeqCst), 60);
        assert_eq!(start.elapsed(), Duration::from_millis(2000 * 59));
    }

    #[tokio::test(start_paused = true)]
    async fn failures_end_the_polling() {
        let poller = Poller::new(Duration::from_millis(250), 10);
        let rejected = poller
            .run(|| async { Ok(PollStep::<()>::Failed(Error::rejected(None, "refused"))) })
            .await
            .unwrap_err();
        assert_eq!(rejected.kind(), ErrorKind::Rejected);
        // A look that fails with a kind another look cannot cure ends the polling at once.
        for failure in [
            Error::forbidden("poll denied"),
            Error::auth("poll denied"),
            Error::protocol("poll denied"),
            Error::conflict("poll denied"),
            Error::rejected(Some(400), "poll denied"),
        ] {
            let looks = AtomicU32::new(0);
            let start = Instant::now();
            let failed = poller
                .run(|| async {
                    looks.fetch_add(1, Ordering::SeqCst);
                    Err::<PollStep<()>, _>(failure.clone())
                })
                .await
                .unwrap_err();
            assert_eq!(failed.kind(), ErrorKind::Transient, "{failure}");
            assert!(failed.to_string().contains("poll denied"));
            assert_eq!(looks.load(Ordering::SeqCst), 1, "{failure}");
            assert_eq!(start.elapsed(), Duration::ZERO);
        }
    }

    /// Runs a poller of `interval` and `max_polls` whose looks answer from `script`, one entry
    /// per look, and returns the result, the number of looks and the time each was made at.
    async fn scripted(
        interval: Duration,
        max_polls: u32,
        script: Vec<Result<PollStep<u32>, Error>>,
    ) -> (Result<u32, Error>, Vec<Duration>) {
        let script = script.into_iter().map(|step| (step, None)).collect();
        scripted_with_503(interval, max_polls, script).await
    }

    /// What one look of a script answers, and the wait the transport reports to the look
    /// before that, as it does for a 503 answer with a `Retry-After`.
    type Scripted = (Result<PollStep<u32>, Error>, Option<Duration>);

    /// [`scripted`], where a look can also be answered 503 with a `Retry-After`.
    async fn scripted_with_503(
        interval: Duration,
        max_polls: u32,
        script: Vec<Scripted>,
    ) -> (Result<u32, Error>, Vec<Duration>) {
        let start = Instant::now();
        let script = std::sync::Mutex::new(script.into_iter());
        let times = std::sync::Mutex::new(Vec::new());
        let result = Poller::new(interval, max_polls)
            .run(|| {
                times.lock().unwrap().push(start.elapsed());
                let (step, unavailable) = script
                    .lock()
                    .unwrap()
                    .next()
                    .expect("more looks than the script has");
                async move {
                    // As the transport does it: while the request of the look is under way.
                    tokio::task::yield_now().await;
                    if let Some(wait) = unavailable {
                        unavailable_for(wait);
                    }
                    step
                }
            })
            .await;
        (result, times.into_inner().unwrap())
    }

    /// What the transport makes of a 503 answer it does not repeat.
    fn unavailable() -> Result<PollStep<u32>, Error> {
        Err(Error::Transient {
            detail: Detail::constant("status 503"),
            maybe_applied: false,
        })
    }

    const SECOND: Duration = Duration::from_secs(1);

    #[tokio::test(start_paused = true)]
    async fn a_throttled_or_lost_look_is_followed_by_another() {
        // The provider throttles one status request and one is lost; the operation is found
        // done by the look after them.
        let (result, times) = scripted(
            SECOND,
            60,
            vec![
                Ok(PollStep::Pending),
                Err(Error::rate_limited(None)),
                Err(Error::transient("no answer")),
                Ok(PollStep::Done(7)),
            ],
        )
        .await;
        assert_eq!(result.unwrap(), 7);
        assert_eq!(times, [Duration::ZERO, SECOND, SECOND * 2, SECOND * 3]);
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_after_a_throttled_look_is_the_longer_of_interval_and_stated_wait() {
        let (result, times) = scripted(
            SECOND * 2,
            60,
            vec![
                // Longer than the interval: the stated wait.
                Err(Error::rate_limited(Some(SECOND * 5))),
                // Shorter than the interval: the interval.
                Err(Error::rate_limited(Some(SECOND))),
                // The longest wait the poller sleeps through.
                Err(Error::rate_limited(Some(MAX_INLINE_WAIT))),
                // The wait of a failed look does not carry over to the next one.
                Ok(PollStep::Pending),
                Ok(PollStep::Done(1)),
            ],
        )
        .await;
        assert_eq!(result.unwrap(), 1);
        assert_eq!(
            times,
            [
                Duration::ZERO,
                SECOND * 5,
                SECOND * 7,
                SECOND * 37,
                SECOND * 39
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stated_wait_over_the_inline_limit_ends_the_polling() {
        let (result, times) = scripted(
            SECOND,
            60,
            vec![
                Ok(PollStep::Pending),
                Err(Error::rate_limited(Some(MAX_INLINE_WAIT + SECOND))),
            ],
        )
        .await;
        let e = result.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient);
        assert!(e.maybe_applied(), "{e:?}");
        // Ended at the look that failed, without the wait.
        assert_eq!(times, [Duration::ZERO, SECOND]);
    }

    /// A 503 answer with a `Retry-After` is one rule with a rate-limit answer: a stated wait up
    /// to the inline limit is waited when it is longer than the interval, and a longer one
    /// ends the polling instead of being undercut by a look after the interval.
    #[tokio::test(start_paused = true)]
    async fn a_503_that_states_a_wait_is_treated_like_a_rate_limit_answer() {
        let (result, times) = scripted_with_503(
            SECOND * 2,
            60,
            vec![
                // Longer than the interval: the stated wait.
                (unavailable(), Some(SECOND * 5)),
                // Shorter than the interval: the interval.
                (unavailable(), Some(SECOND)),
                // The longest wait the poller sleeps through.
                (unavailable(), Some(MAX_INLINE_WAIT)),
                // No wait stated, and a look lost on the network: the interval. What one look
                // was told does not carry over to the next.
                (unavailable(), None),
                (Err(Error::transient("no answer")), None),
                (Ok(PollStep::Done(1)), None),
            ],
        )
        .await;
        assert_eq!(result.unwrap(), 1);
        assert_eq!(
            times,
            [
                Duration::ZERO,
                SECOND * 5,
                SECOND * 7,
                SECOND * 37,
                SECOND * 39,
                SECOND * 41
            ]
        );

        // More than the inline limit: the polling ends at that look, as it does for a
        // rate-limit answer, and the error says that the accepted write may have been applied.
        let (result, times) = scripted_with_503(
            SECOND,
            60,
            vec![
                (Ok(PollStep::Pending), None),
                (unavailable(), Some(MAX_INLINE_WAIT + SECOND)),
            ],
        )
        .await;
        let e = result.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient);
        assert!(e.maybe_applied(), "{e:?}");
        assert!(e.to_string().contains("status 503"), "{e}");
        assert_eq!(times, [Duration::ZERO, SECOND]);

        // A wait that was stated to a look which did not fail, or which failed in a way the
        // poller does not follow with another look, changes nothing.
        let (result, times) = scripted_with_503(
            SECOND,
            60,
            vec![
                (Ok(PollStep::Pending), Some(MAX_INLINE_WAIT * 4)),
                (Ok(PollStep::Done(2)), Some(MAX_INLINE_WAIT * 4)),
            ],
        )
        .await;
        assert_eq!(result.unwrap(), 2);
        assert_eq!(times, [Duration::ZERO, SECOND]);

        // Outside a look the report goes nowhere.
        unavailable_for(MAX_INLINE_WAIT * 4);
        let (result, times) = scripted_with_503(
            SECOND,
            60,
            vec![(unavailable(), None), (Ok(PollStep::Done(3)), None)],
        )
        .await;
        assert_eq!(result.unwrap(), 3);
        assert_eq!(times, [Duration::ZERO, SECOND]);
    }

    /// A stop in a wait between two looks, or in a look, ends the polling with
    /// `Error::Stopped`, never `Transient`, and says that the accepted write may have been
    /// applied.
    #[tokio::test(start_paused = true)]
    async fn a_stop_ends_the_polling_as_a_stop() {
        let stop = crate::StopSignal::new();
        let fire = stop.clone();
        let looks = AtomicU32::new(0);
        let start = Instant::now();
        let poller = Poller::new(SECOND * 10, 60);
        let (result, ()) = tokio::join!(
            crate::stop::run(&stop, || poller.run(|| async {
                looks.fetch_add(1, Ordering::SeqCst);
                Ok(PollStep::<()>::Pending)
            })),
            async {
                tokio::time::sleep(SECOND * 15).await;
                fire.stop();
            }
        );
        let e = result.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Stopped);
        assert!(e.maybe_applied());
        assert_eq!(looks.load(Ordering::SeqCst), 2);
        assert_eq!(start.elapsed(), SECOND * 15);

        // A look that the stop ended: the polling ends at once.
        let looks = AtomicU32::new(0);
        let late = crate::StopSignal::new();
        let poller = Poller::new(SECOND, 60);
        let e = crate::stop::run(&late, || {
            poller.run(|| async {
                looks.fetch_add(1, Ordering::SeqCst);
                late.stop();
                crate::stop::point(crate::stop::at::READ)?;
                Ok(PollStep::<()>::Pending)
            })
        })
        .await
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Stopped);
        assert!(e.maybe_applied());
        assert_eq!(looks.load(Ordering::SeqCst), 1);
        // And `as_transient` keeps a stop as it is.
        let kept = as_transient(Error::stopped(crate::StopCause::Signal, false, "s"));
        assert_eq!(kept.kind(), ErrorKind::Stopped);
        assert!(kept.maybe_applied());
    }

    #[tokio::test(start_paused = true)]
    async fn failed_looks_count_toward_the_bound() {
        // Every look is throttled: the polling ends with the failure of the last look, after
        // exactly the looks it has and one wait between each two.
        let looks = AtomicU32::new(0);
        let start = Instant::now();
        let poller = Poller::new(SECOND * 2, 5);
        let e = poller
            .run(|| async {
                looks.fetch_add(1, Ordering::SeqCst);
                Err::<PollStep<()>, _>(Error::rate_limited(Some(SECOND * 10)))
            })
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient);
        assert!(
            e.to_string().contains("polling its operation failed"),
            "{e}"
        );
        assert_eq!(looks.load(Ordering::SeqCst), 5);
        assert_eq!(start.elapsed(), SECOND * 10 * 4);

        // A transient failure of every look: the detail of the last one is kept.
        let looks = AtomicU32::new(0);
        let start = Instant::now();
        let e = poller
            .run(|| async {
                let n = looks.fetch_add(1, Ordering::SeqCst) + 1;
                Err::<PollStep<()>, _>(Error::transient(&format!("lost look {n}")))
            })
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient);
        assert!(e.to_string().contains("lost look 5"), "{e}");
        assert_eq!(start.elapsed(), SECOND * 2 * 4);

        // A failed look in the last position ends the polling like a look that finds the
        // operation still running would.
        let (result, times) = scripted(
            SECOND,
            3,
            vec![
                Ok(PollStep::Pending),
                Ok(PollStep::Pending),
                Err(Error::transient("lost")),
            ],
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Transient);
        assert_eq!(times.len(), 3);
    }
}
