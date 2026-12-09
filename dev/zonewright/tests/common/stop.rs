//! The harness of the stop tests (design section 3.9, section 12): a stop fired while each
//! request of an operation is in flight, and the judgment of what the call returned.
//!
//! A test runs the operation once without a stop and counts the requests the mock received,
//! `n`. For each `k` in `0..n` it starts afresh, has the mock fire the stop when request `k + 1`
//! arrives ([`fire_on`]: the hook runs before the mock answers, so the request is in flight),
//! runs the operation through `Stoppable`, and hands the result to [`judge`]. A stop fired
//! before the call ([`fire_on`] is not used, the signal is stopped first) is the case `k = None`.

use std::fmt::Debug;
use std::future::Future;
use std::time::{Duration, Instant};

use zonewright::{Bound, Error, ErrorKind, Operation, Provider, StopSignal};
use zonewright_mock::{Fault, Faults, LoggedRequest};

/// Runs `attempt` with each of `deadlines` in turn until it returns true; fails when none
/// does. For the tests whose subject is a deadline: a deadline is a clock, so whether it fires
/// at the point under test or before it, while the requests that lead there are still on their
/// way, is up to how loaded the machine is. Each attempt starts afresh, asserts what must hold
/// wherever the deadline fired, and returns whether it fired at the point under test; a loaded
/// machine moves the test on to a longer deadline instead of failing it.
pub async fn with_rising_deadline<F, Fut>(what: &str, deadlines: &[Duration], mut attempt: F)
where
    F: FnMut(Duration) -> Fut,
    Fut: Future<Output = bool>,
{
    for &deadline in deadlines {
        if attempt(deadline).await {
            return;
        }
    }
    panic!("{what}: none of the deadlines {deadlines:?} fired at the point under test");
}

/// Has `faults` fire `stop` when request number `k + 1` arrives, while it is in flight.
pub fn fire_on(faults: &Faults, k: usize, stop: &StopSignal) {
    let stop = stop.clone();
    let skip = u32::try_from(k).unwrap();
    faults.push(Fault::any().skip(skip).run(move || stop.stop()).pass());
}

/// What the zone may hold after a stopped call.
pub struct Allowed<'a, S> {
    /// The state before the call.
    pub before: &'a S,
    /// The state after the call without a stop.
    pub after: &'a S,
    /// Other states a prefix of the call's steps can leave.
    pub prefixes: &'a [S],
    /// The index of the first request that, in flight when the stop fires, no longer ends the
    /// call with `Error::Stopped`: the last write when nothing follows it but what completes
    /// with it (a settling section), else the number of requests. A call stopped while an
    /// earlier request is in flight must be stopped; a completed result for it fails.
    pub completes_from: usize,
}

/// The default [`Allowed::completes_from`] of a run without a stop whose requests are `log`:
/// the last request when it changes state (a stop with it in flight lets it complete), else
/// none.
pub fn completes_from(log: &[LoggedRequest]) -> usize {
    match log.last() {
        Some(last) if last.method != "GET" => log.len() - 1,
        _ => log.len(),
    }
}

/// Judges the result of a call stopped while request `k + 1` was in flight (`None`: stopped
/// before the call): the result is the normal one, or `Error::Stopped` after which no request
/// followed the one in flight; `maybe_applied` false means the zone is as before; the zone is
/// in an allowed state. `requests` is what the mock received, `held` what the zone holds now.
/// Returns whether the call was stopped.
pub fn judge<T: Debug, S: PartialEq + Debug>(
    label: &str,
    k: Option<usize>,
    result: &Result<T, Error>,
    requests: usize,
    held: &S,
    allowed: &Allowed<'_, S>,
) -> bool {
    let case = format!("{label}, stopped at request {k:?}");
    match result {
        Ok(_) => {
            assert!(
                k.is_some_and(|k| k >= allowed.completes_from),
                "{case}: completed, although a safe point followed the request in flight (the \
                 call completes from request {})",
                allowed.completes_from
            );
            assert_eq!(held, allowed.after, "{case}: a completed call");
            false
        }
        Err(e) => {
            assert_eq!(e.kind(), ErrorKind::Stopped, "{case}: {e:?}");
            assert!(e.detail().is_some(), "{case}");
            assert_eq!(
                requests,
                k.map_or(0, |k| k + 1),
                "{case}: a request after the one in flight"
            );
            if !e.maybe_applied() {
                assert_eq!(held, allowed.before, "{case}: nothing applied, yet changed");
            }
            assert!(
                held == allowed.before || held == allowed.after || allowed.prefixes.contains(held),
                "{case}: {held:?}"
            );
            true
        }
    }
}

/// Every operation of the trait, for the bound a client states for any of them.
pub const OPERATIONS: [Operation; 12] = [
    Operation::Check,
    Operation::ListZones,
    Operation::ListRrsets,
    Operation::GetRrset,
    Operation::SetRrset,
    Operation::DeleteRrset,
    Operation::AddTxtValue,
    Operation::RemoveTxtValue,
    Operation::StagedState,
    Operation::SettleStaged,
    Operation::GetSoa,
    Operation::UpdateSoa,
];

/// The longest time from a stop to the return of any call of `client` under a stop with
/// `grace`, as [`Provider::time_bound`] states it. Every client is bounded under a cap, which the
/// stop matrices set ([`capped_context`](super::capped_context)).
pub fn after_stop(client: &impl Provider, grace: Option<Duration>) -> Duration {
    OPERATIONS
        .iter()
        .map(
            |&operation| match client.time_bound(operation, grace).after_stop {
                Bound::Within(bound) => bound,
                other => panic!("{}: {operation} after a stop: {other:?}", client.id()),
            },
        )
        .max()
        .unwrap()
}

/// Asserts that a call that started at `started` and was stopped while it ran returned within
/// the bound `client` states ([`after_stop`]): the time since the call started is at least the
/// time since the stop.
pub fn returned_within(
    label: &str,
    k: Option<usize>,
    client: &impl Provider,
    grace: Option<Duration>,
    started: Instant,
) {
    let elapsed = started.elapsed();
    let bound = after_stop(client, grace);
    assert!(
        elapsed <= bound,
        "{label}, stopped at request {k:?}: returned after {elapsed:?}, the bound is {bound:?}"
    );
}
