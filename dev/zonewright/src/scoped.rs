//! A value that belongs to one future and that the code the future calls can reach without being
//! handed it.
//!
//! Some facts are collected at the bottom of a call and wanted at its top, with every client in
//! between: whether a request that changes state may have been applied (`applied`), how much a
//! listing has read (`http::pager`). Passing them through every client would make each client
//! responsible for not dropping them. Instead the value lives in a thread-local slot while its
//! future is being polled, and in the future between polls: [`run`] puts it there and takes it
//! back around every poll, also when the poll panics, and [`update`] changes the value of the
//! future being polled, or does nothing when there is none.
//!
//! Nothing is shared between futures and nothing is allocated. A future polled on several
//! threads in turn keeps one value, and of two nested futures on the same slot each has its own:
//! the inner one hides the outer one while it runs. Work handed to another task has no slot to
//! report to.

// Design section 9.2: with a private layer feature enabled by itself only part of the code that
// reports and reads is compiled, so builds without `all-providers` allow unused code here; the
// build with all providers does not.
#![cfg_attr(not(feature = "all-providers"), allow(dead_code))]

use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::thread::LocalKey;

/// The slot of one kind of value: `Some` while a future that carries such a value is being
/// polled on this thread. Declared with `thread_local!` by the module that owns the value.
pub(crate) type Slot<T> = LocalKey<Cell<Option<T>>>;

/// Changes the value of the future being polled, if there is one; otherwise nothing happens.
pub(crate) fn update<T: Copy>(slot: &'static Slot<T>, change: impl FnOnce(T) -> T) {
    slot.with(|current| {
        if let Some(value) = current.get() {
            current.set(Some(change(value)));
        }
    });
}

/// Runs the future `make` builds with a value of its own in `slot`, starting at `initial`, and
/// returns its output together with the value as [`update`] left it.
///
/// The future is built here, not passed in: an `async fn` keeps each argument in its state for
/// the whole call, apart from the places the argument is moved to, so a future taken by value
/// and pinned would be held twice. Built in place and pinned once, it is held once, and the
/// layer adds only `make` (the references it captures), the value and the poll state. The work
/// is built before its first poll, outside the scope, as a future passed in would be; `make`
/// therefore only builds the future and does no work itself.
///
/// The future is `Send` whenever `make`, the work and the value are: between polls it holds
/// only them.
pub(crate) async fn run<T, M, F>(slot: &'static Slot<T>, initial: T, make: M) -> (F::Output, T)
where
    T: Copy + 'static,
    M: FnOnce() -> F,
    F: Future,
{
    let mut work = pin!(make());
    let mut value = initial;
    let output = poll_fn(|cx| {
        let _scope = Scope::enter(slot, &mut value);
        work.as_mut().poll(cx)
    })
    .await;
    (output, value)
}

/// One poll of a future that carries a value: the value is in the slot from `enter` to the
/// drop, also when the poll panics, and the value of an enclosing future is put back afterwards.
struct Scope<'a, T: Copy + 'static> {
    slot: &'static Slot<T>,
    value: &'a mut T,
    outer: Option<T>,
}

impl<'a, T: Copy + 'static> Scope<'a, T> {
    fn enter(slot: &'static Slot<T>, value: &'a mut T) -> Scope<'a, T> {
        let outer = slot.with(|current| current.replace(Some(*value)));
        Scope { slot, value, outer }
    }
}

impl<T: Copy + 'static> Drop for Scope<'_, T> {
    fn drop(&mut self) {
        let inner = self.slot.with(|current| current.replace(self.outer));
        *self.value = inner.unwrap_or(*self.value);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    thread_local! {
        static COUNT: Cell<Option<u32>> = const { Cell::new(None) };
    }

    fn add(n: u32) {
        update(&COUNT, |count| count + n);
    }

    #[tokio::test(start_paused = true)]
    async fn the_value_is_the_futures_own() {
        // Updates before and after an await point, and from a nested future.
        let (output, count) = run(&COUNT, 10, || async {
            add(1);
            tokio::time::sleep(Duration::from_secs(1)).await;
            async { add(2) }.await;
            "done"
        })
        .await;
        assert_eq!((output, count), ("done", 13));
        // The next future starts at its own initial value.
        let ((), count) = run(&COUNT, 0, || async {}).await;
        assert_eq!(count, 0);
        // Outside a future an update goes nowhere.
        add(5);
        let ((), count) = run(&COUNT, 0, || async {}).await;
        assert_eq!(count, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn futures_polled_in_turn_keep_their_own_values() {
        let one = run(&COUNT, 0, || async {
            add(1);
            tokio::time::sleep(Duration::from_secs(2)).await;
            add(1);
        });
        let two = run(&COUNT, 100, || async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            add(7);
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let (((), one), ((), two)) = tokio::join!(one, two);
        assert_eq!((one, two), (2, 107));
    }

    #[tokio::test(start_paused = true)]
    async fn a_nested_future_hides_the_outer_value_while_it_runs() {
        let (inner, outer) = run(&COUNT, 0, || async {
            add(1);
            let ((), inner) = run(&COUNT, 0, || async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                add(10);
            })
            .await;
            add(1);
            inner
        })
        .await;
        assert_eq!((inner, outer), (10, 2));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_value_follows_its_future_across_threads() {
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..64u32 {
            tasks.spawn(async move {
                let ((), count) = run(&COUNT, i, || async move {
                    for _ in 0..8 {
                        tokio::task::yield_now().await;
                        add(1);
                    }
                })
                .await;
                assert_eq!(count, i + 8, "future {i}");
            });
        }
        while let Some(done) = tasks.join_next().await {
            done.unwrap();
        }
    }

    #[test]
    fn the_future_is_send() {
        fn assert_send<T: Send>(_: &T) {}
        assert_send(&run(&COUNT, 0, || async {}));
    }
}
