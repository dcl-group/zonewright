//! Bounded polling of provider-side operations (design section 3.7).

use std::future::Future;
use std::time::Duration;

use crate::error::Error;
use crate::redact::Detail;

use super::retry::MAX_INLINE_WAIT;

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
///   write. The next look is made after the interval, or after the wait a rate-limit answer
///   states when that is longer. A stated wait over [`MAX_INLINE_WAIT`] ends the polling: the
///   poller does not sleep longer than the transport would.
/// - A look that fails in any other way, or the failure of the last look, is
///   `Error::Transient`, for the same reason as an operation still running, whatever the kind
///   of the failure; its detail is kept.
///
/// A failed look counts as a look, so the total time stays bounded: at most `max_polls − 1`
/// waits, each the interval or, after a rate-limited look, at most the longer of the interval
/// and [`MAX_INLINE_WAIT`], plus the looks themselves, each of which is bounded by the
/// transport's timeouts.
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
                tokio::time::sleep(wait).await;
            }
            wait = self.interval;
            match look().await {
                Ok(PollStep::Done(value)) => return Ok(value),
                Ok(PollStep::Failed(e)) => return Err(e),
                Ok(PollStep::Pending) => {}
                Err(e) => match self.wait_after(&e) {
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
    /// look, and a rate-limit answer that asks for more than [`MAX_INLINE_WAIT`] is not
    /// waited out.
    fn wait_after(&self, e: &Error) -> Option<Duration> {
        match e {
            Error::RateLimited { retry_after, .. } => {
                let stated = retry_after.unwrap_or_default();
                (stated <= MAX_INLINE_WAIT).then(|| self.interval.max(stated))
            }
            Error::Transient { .. } => Some(self.interval),
            _ => None,
        }
    }
}

/// A failed look as `Error::Transient`, keeping the detail where the error has one. The write
/// was accepted before the first look, so the error says that it may have been applied
/// whatever the look itself did.
fn as_transient(e: Error) -> Error {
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
        let start = Instant::now();
        let script = std::sync::Mutex::new(script.into_iter());
        let times = std::sync::Mutex::new(Vec::new());
        let result = Poller::new(interval, max_polls)
            .run(|| {
                times.lock().unwrap().push(start.elapsed());
                let step = script
                    .lock()
                    .unwrap()
                    .next()
                    .expect("more looks than the script has");
                async move { step }
            })
            .await;
        (result, times.into_inner().unwrap())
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
        // Ended at the look that failed, without the wait.
        assert_eq!(times, [Duration::ZERO, SECOND]);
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
