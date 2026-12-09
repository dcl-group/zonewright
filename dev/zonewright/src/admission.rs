//! The cap on the calls of one client that run at a time (design section 3.9, rule 13;
//! [`ContextOptions::max_concurrent_calls`](crate::ContextOptions::max_concurrent_calls)).
//!
//! Every call of a client of the crate passes one admission point, `operation::Call::observe`,
//! before its work starts: it takes a permit of the client's [`Admission`] and holds it until the
//! work returns or the call's future is dropped. Without a cap the admission is a no-op.
//!
//! Order of the waits of a call, outermost first: the admission, the per-name lock, nic.ru's
//! zone lock, then the token cache's slot and the pacing gate around each request. The
//! admission is taken first and before any lock, and a call holds at most one permit of a
//! client, so a call never waits for a permit while it holds a lock, and no cycle of waits runs
//! through the permits. No public call of a client of the crate makes another observed call of a
//! client (the default bodies of `get_rrset_with` and `list_rrsets_with`, and `Call::joined`,
//! call the method they stand for without being observed themselves), so a call never waits for
//! a second permit of its own client; `tests/stop_admission.rs` runs every operation of every
//! client at a cap of one to hold that.

// Design section 9.2: with `__provider` enabled without a provider nothing here has a caller.
#![cfg_attr(not(feature = "all-providers"), allow(dead_code))]

use std::num::NonZeroUsize;
use std::time::Duration;

use tokio::sync::{Semaphore, SemaphorePermit};

use crate::bounds::Timing;
use crate::context::Context;
use crate::error::Error;
use crate::stop;

/// The admission state of one client: a FIFO semaphore of `max_concurrent_calls` permits, or
/// nothing without a cap; and the context's timeouts, which the client's [`Timing`] reads.
#[derive(Debug)]
pub(crate) struct Admission {
    permits: Option<Semaphore>,
    cap: Option<NonZeroUsize>,
    request_timeout: Duration,
    connect_timeout: Duration,
}

impl Admission {
    /// The admission of a new client of `ctx`: its own permits, `max_concurrent_calls` of them.
    pub(crate) fn new(ctx: &Context) -> Admission {
        Admission::with(
            ctx.options().max_concurrent_calls,
            ctx.options().request_timeout,
            ctx.options().connect_timeout,
        )
    }

    /// An admission with `cap` permits and the given timeouts.
    pub(crate) fn with(
        cap: Option<NonZeroUsize>,
        request_timeout: Duration,
        connect_timeout: Duration,
    ) -> Admission {
        Admission {
            // `ContextOptions::validate` refuses a cap above `Semaphore::MAX_PERMITS`.
            permits: cap.map(|cap| Semaphore::new(cap.get().min(Semaphore::MAX_PERMITS))),
            cap,
            request_timeout,
            connect_timeout,
        }
    }

    /// The cap; `None` without one.
    pub(crate) fn cap(&self) -> Option<NonZeroUsize> {
        self.cap
    }

    /// The context's `request_timeout`.
    pub(crate) fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// The context's `connect_timeout`.
    pub(crate) fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// Waits for a permit, in the order the calls asked (tokio's semaphore is fair), and
    /// returns it; `None` without a cap. The wait is a safe point of a stop
    /// ([`stop::at::ADMISSION`]): a call stopped in the queue has sent nothing and leaves the
    /// queue. The permit is released when it is dropped, with the call's future or when the
    /// work returns.
    pub(crate) async fn admit(&self) -> Result<Option<SemaphorePermit<'_>>, Error> {
        let Some(permits) = &self.permits else {
            return Ok(None);
        };
        // The semaphore is never closed, so `acquire` fails never; were it closed, the call
        // would run without a permit rather than fail.
        Ok(stop::interruptible(stop::at::ADMISSION, permits.acquire())
            .await?
            .ok())
    }
}

/// A client of the crate: what `Call::observe` needs of it besides `Provider`. Crate-private,
/// so that every client has to provide its admission state and its timing, and nothing outside
/// the crate can.
pub(crate) trait Admitted {
    /// The client's admission state.
    fn admission(&self) -> &Admission;

    /// What the time bounds of the client's calls are computed from (`crate::bounds`).
    fn timing(&self) -> Timing;
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::StopSignal;
    use crate::error::ErrorKind;

    const SECOND: Duration = Duration::from_secs(1);

    fn capped(n: usize) -> Admission {
        Admission::with(NonZeroUsize::new(n), SECOND * 30, SECOND * 10)
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_cap_nothing_waits() {
        let admission = capped(0);
        assert_eq!(admission.cap(), None);
        let a = admission.admit().await.unwrap();
        let b = admission.admit().await.unwrap();
        assert!(a.is_none() && b.is_none());
    }

    /// At most `n` holders at a time, admitted in the order they asked, and a permit is
    /// released when its holder goes away.
    #[tokio::test(start_paused = true)]
    async fn the_cap_holds_and_the_queue_is_fifo() {
        let admission = Arc::new(capped(2));
        let running = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..6 {
            let (admission, running, most, order) = (
                Arc::clone(&admission),
                Arc::clone(&running),
                Arc::clone(&most),
                Arc::clone(&order),
            );
            tasks.spawn(async move {
                let _permit = admission.admit().await.unwrap();
                order.lock().unwrap().push(i);
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                most.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(SECOND).await;
                running.fetch_sub(1, Ordering::SeqCst);
            });
            // The tasks ask in the order of `i`.
            tokio::task::yield_now().await;
        }
        while let Some(done) = tasks.join_next().await {
            done.unwrap();
        }
        assert_eq!(most.load(Ordering::SeqCst), 2);
        assert_eq!(*order.lock().unwrap(), [0, 1, 2, 3, 4, 5]);
        // Three rounds of one second.
        assert_eq!(admission.permits.as_ref().unwrap().available_permits(), 2);
    }

    /// A waiter whose future is dropped leaves the queue; a holder's drop releases its permit.
    #[tokio::test(start_paused = true)]
    async fn a_dropped_waiter_or_holder_releases() {
        let admission = capped(1);
        let held = admission.admit().await.unwrap();
        let waiting = tokio::time::timeout(SECOND, admission.admit()).await;
        assert!(waiting.is_err(), "the one permit is held");
        drop(held);
        let again = admission.admit().await.unwrap();
        assert!(again.is_some());
    }

    /// The wait is a safe point: a stop ends it with `Stopped`, naming the admission.
    #[tokio::test(start_paused = true)]
    async fn a_stop_ends_the_wait() {
        let admission = capped(1);
        let _held = admission.admit().await.unwrap();
        let stop = StopSignal::after(SECOND);
        let e = stop::run(&stop, || admission.admit()).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Stopped);
        assert_eq!(e.detail().unwrap().as_str(), stop::at::ADMISSION);
    }
}
