//! What a call did before it failed: whether a request that changes the provider's state may
//! have been applied (design section 5.3, `Error::maybe_applied`).
//!
//! The fact belongs to the whole call of a `Provider` method, not to the request that failed: a
//! write of several requests can fail on a request that was certainly never sent after another
//! one was applied. The places that send requests therefore report to the call instead of to
//! each other. [`track`] runs the work of one call, [`note`] is what a transport calls when a
//! request that changes state may have been applied, and the call reads the answer when the
//! work is done (`operation::Call::observe`).
//!
//! The record of a call is a value of the call's future (`scoped`): nothing is shared between
//! calls, nothing is allocated, and a call polled on several threads in turn keeps one record.
//! Work that a call hands to another task would report to nobody; no client does that.

// Design section 9.2: with a private layer feature enabled by itself there is a transport and
// no call, or the reverse, so builds without `all-providers` allow unused code here; the build
// with all providers does not.
#![cfg_attr(not(feature = "all-providers"), allow(dead_code))]

use std::cell::Cell;
use std::future::Future;

use crate::scoped;

thread_local! {
    /// Whether the call being polled has reported a request that may have been applied.
    static REPORTED: Cell<Option<bool>> = const { Cell::new(None) };
}

/// Reports to the call being polled that a request that changes the provider's state may have
/// been applied: it may have reached the provider, and the provider did not refuse it. Outside
/// a tracked call nothing happens.
pub(crate) fn note() {
    scoped::update(&REPORTED, |_| true);
}

/// Runs the future `make` builds, the work of one call, and returns its output together with
/// whether [`note`] was called while it ran.
///
/// The work is built inside the scope's future (`scoped::run`), so that it is held once: taken
/// by value, it would be held here and again where it is pinned. `make` only builds the future
/// and reports nothing itself: it runs before the record is entered.
///
/// The future is `Send` whenever `make` and the work are: between polls it holds them and one
/// flag.
pub(crate) async fn track<M, F>(make: M) -> (F::Output, bool)
where
    M: FnOnce() -> F,
    F: Future,
{
    scoped::run(&REPORTED, false, make).await
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_note_reaches_the_call_that_is_running() {
        let ((), noted) = track(|| async {}).await;
        assert!(!noted);
        // Before and after an await point, and from a nested future.
        let (value, noted) = track(|| async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            async { note() }.await;
            7
        })
        .await;
        assert_eq!(value, 7);
        assert!(noted);
        // The record is the call's: the next call starts without it.
        let ((), noted) = track(|| async {}).await;
        assert!(!noted);
        // Outside a call a note goes nowhere.
        note();
        let ((), noted) = track(|| async {}).await;
        assert!(!noted);
    }

    #[tokio::test(start_paused = true)]
    async fn calls_polled_in_turn_keep_their_own_records() {
        // Two calls interleaved on one thread: only the one that notes has the record.
        let quiet = track(|| async {
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let loud = track(|| async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            note();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let (((), quiet), ((), loud)) = tokio::join!(quiet, loud);
        assert!(!quiet);
        assert!(loud);
    }

    #[tokio::test(start_paused = true)]
    async fn a_nested_call_does_not_report_to_the_outer_one() {
        let (inner, outer) = track(|| async {
            let ((), inner) = track(|| async { note() }).await;
            inner
        })
        .await;
        assert!(inner);
        assert!(!outer);
        // And the outer record survives a nested call.
        let ((), outer) = track(|| async {
            note();
            let ((), inner) = track(|| async {}).await;
            assert!(!inner);
        })
        .await;
        assert!(outer);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_record_follows_the_call_across_threads() {
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..64u32 {
            tasks.spawn(async move {
                let ((), noted) = track(|| async move {
                    for _ in 0..8 {
                        tokio::task::yield_now().await;
                    }
                    if i % 2 == 0 {
                        note();
                    }
                    for _ in 0..8 {
                        tokio::task::yield_now().await;
                    }
                })
                .await;
                assert_eq!(noted, i % 2 == 0, "call {i}");
            });
        }
        while let Some(done) = tasks.join_next().await {
            done.unwrap();
        }
    }

    #[test]
    fn the_tracked_future_is_send() {
        fn assert_send<T: Send>(_: &T) {}
        assert_send(&track(|| async {}));
    }
}
