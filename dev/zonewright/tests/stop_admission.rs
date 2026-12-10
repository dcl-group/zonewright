//! The cap on the calls of one client that run at a time (`ContextOptions::max_concurrent_calls`,
//! design section 3.9, rule 13) and the time bounds it gives (`Provider::time_bound`, design
//! section 3.7).
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::time::Duration;

use zonewright::{
    AnyProvider, Bound, Error, Expect, Operation, Provider, ProviderId, RecordType, Resolution,
    RrSet, SoaFields, StopSignal, Stoppable, TimeBound, Txt, TxtBoundaries, Unbounded,
};

use common::stop::OPERATIONS;
use common::{capped_context, context, dn};

#[cfg(feature = "nicru")]
#[tokio::test(start_paused = true)]
async fn nicru_clients_sharing_a_context_wait_on_the_same_zone_lock() {
    use std::future::Future;
    use std::task::{Context, Waker};

    let ctx = capped_context(1);
    let first = common::sample_client(ProviderId::Nicru, &ctx).unwrap();
    let second = common::sample_client(ProviderId::Nicru, &ctx).unwrap();
    let zone = dn("example.org");
    let first_owner = dn("first.example.org");
    let second_owner = dn("second.example.org");
    let value = Txt::new("admission-value").unwrap();

    let mut holding = std::pin::pin!(first.add_txt_value(&zone, &first_owner, &value, None));
    assert!(
        holding
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert_eq!(
        second.time_bound(Operation::AddTxtValue, None).whole_call,
        Bound::Unbounded(Unbounded::BehindOtherCalls)
    );
    let stopped = Stoppable::new(&second, StopSignal::after(Duration::from_secs(1)))
        .add_txt_value(&zone, &second_owner, &value, None)
        .await
        .unwrap_err();
    assert_eq!(stopped.kind(), zonewright::ErrorKind::Stopped);
    assert!(stopped.detail().unwrap().as_str().contains("lock"));
}

/// Calls `operation` of `client` with arguments that pass the checks made before a request.
async fn call(client: &impl Provider, operation: Operation) -> Result<(), Error> {
    let zone = dn("example.org");
    let name = dn("_acme-challenge.example.org");
    let value = Txt::new("admission-value").unwrap();
    let rrset = RrSet::new(
        name.clone(),
        RecordType::TXT,
        None,
        [value.to_data().unwrap()],
    )
    .unwrap();
    match operation {
        Operation::Check => client.check([&zone]).await.map(drop),
        Operation::ListZones => client.list_zones().await.map(drop),
        Operation::ListRrsets => client.list_rrsets(&zone).await.map(drop),
        Operation::GetRrset => client
            .get_rrset(&zone, &name, RecordType::TXT)
            .await
            .map(drop),
        Operation::SetRrset => client.set_rrset(&zone, &rrset, Expect::Any).await.map(drop),
        Operation::DeleteRrset => client
            .delete_rrset(&zone, &name, RecordType::TXT, Expect::Any)
            .await
            .map(drop),
        Operation::AddTxtValue => client
            .add_txt_value(&zone, &name, &value, None)
            .await
            .map(drop),
        Operation::RemoveTxtValue => client
            .remove_txt_value(&zone, &name, &value)
            .await
            .map(drop),
        Operation::StagedState => client.staged_state(&zone).await.map(drop),
        Operation::SettleStaged => client
            .settle_staged(&zone, Resolution::Rollback)
            .await
            .map(drop),
        Operation::GetSoa => client.get_soa(&zone).await.map(drop),
        Operation::UpdateSoa => client
            .update_soa(
                &zone,
                &SoaFields {
                    minimum: Some(300),
                    ..SoaFields::default()
                },
            )
            .await
            .map(drop),
        _ => panic!("unknown operation {operation}"),
    }
}

/// The reads in a reading of TXT data (`get_rrset_with`, `list_rrsets_with`), in both readings:
/// the joined one is the read without a reading, the kept one a refusal reported as the read.
async fn reads_with(client: &impl Provider) {
    let zone = dn("example.org");
    let name = dn("_acme-challenge.example.org");
    for txt in [TxtBoundaries::Joined, TxtBoundaries::Kept] {
        let _ = client
            .get_rrset_with(&zone, &name, RecordType::TXT, txt)
            .await;
        let _ = client.list_rrsets_with(&zone, txt).await;
    }
}

/// Every operation of `client`, directly, through a view and through a view of the view.
async fn surface(client: &AnyProvider) {
    for &operation in &OPERATIONS {
        let _ = call(client, operation).await;
        let view = Stoppable::new(client, StopSignal::new());
        let _ = call(&view, operation).await;
        let outer = Stoppable::new(&view, StopSignal::new());
        let _ = call(&outer, operation).await;
    }
    reads_with(client).await;
    let view = Stoppable::new(client, StopSignal::new());
    reads_with(&view).await;
}

/// Every operation of every client, at a cap of one: three callers at once, each through
/// `AnyProvider` and through `Stoppable` (with a signal that never fires, and nested in a
/// second view), so that every call waits for the others' permits. A call that took a second
/// permit of its own client, or waited for another call while holding its permit, would hang;
/// every call returns (with the error of the unreachable endpoint, or `Unsupported`).
///
/// The sample configurations point every endpoint at a closed loopback port, so the calls end
/// at their first request; the token exchanges, the zone lookups and nic.ru's settling of a
/// leftover start there. The stop matrices (`stop.rs`, `stop_clients_a.rs`, `stop_clients_b.rs`,
/// `stop_timeweb_cloud.rs`, `nicru_stop.rs`, `rfc2136_stop.rs`) run the deep paths against the
/// mocks at a cap of one as well.
#[tokio::test(start_paused = true)]
async fn every_operation_of_every_client_runs_at_a_cap_of_one() {
    let ctx = capped_context(1);
    for &id in ProviderId::ALL {
        let client = match common::sample_client(id, &ctx) {
            Ok(client) => client,
            Err(e) => {
                assert_eq!(e.kind(), zonewright::ErrorKind::NotCompiled, "{id}: {e}");
                continue;
            }
        };
        let all = async {
            tokio::join!(surface(&client), surface(&client), surface(&client));
        };
        tokio::time::timeout(Duration::from_secs(24 * 3600), all)
            .await
            .unwrap_or_else(|_| panic!("{id}: a call did not return at a cap of one"));
    }
}

#[cfg(feature = "cloudflare")]
mod cloudflare {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use secrecy::SecretString;
    use zonewright::providers::cloudflare::{Cloudflare, CloudflareConfig, CloudflareCredentials};
    use zonewright::{ErrorKind, Provider, RecordType, StopSignal, Stoppable};
    use zonewright_mock::Fault;
    use zonewright_mock::cloudflare::{CloudflareMock, Seed};

    use super::common::dn;

    const NAME: &str = "_acme-challenge.example.org";

    async fn setup(cap: usize) -> (CloudflareMock, Cloudflare) {
        let mock = CloudflareMock::start(Seed::standard()).await;
        let mut config = CloudflareConfig::default();
        config.base_url = mock.base_url();
        let credentials = CloudflareCredentials::new(SecretString::from("cf-test-token"));
        let ctx = if cap == 0 {
            super::context()
        } else {
            super::capped_context(cap)
        };
        let client = Cloudflare::new(config, credentials, &ctx).unwrap();
        (mock, client)
    }

    /// A call beyond the cap waits, sending nothing, until a running call returns; a stop ends
    /// the wait at once with `Stopped`, naming the cap, and nothing sent.
    #[tokio::test]
    async fn a_call_beyond_the_cap_waits_and_a_stop_ends_the_wait() {
        let (mock, client) = setup(1).await;
        let (zone, name) = (dn("example.org"), dn(NAME));
        // Warm the zone cache: every read after this is one request.
        client
            .get_rrset(&zone, &name, RecordType::TXT)
            .await
            .unwrap();
        let arrived = Arc::new(AtomicUsize::new(0));
        let seen = arrived.clone();
        mock.faults().push(
            Fault::any()
                .always()
                .run(move || {
                    seen.fetch_add(1, Ordering::SeqCst);
                })
                .delay(Duration::from_millis(600)),
        );
        let stop = StopSignal::new();
        let first = async { client.get_rrset(&zone, &name, RecordType::TXT).await };
        let second = async {
            // The first call holds the one permit by now: it has been polled to its request.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let started = Instant::now();
            let result = Stoppable::new(&client, stop.clone())
                .get_rrset(&zone, &name, RecordType::TXT)
                .await;
            (result, started.elapsed())
        };
        let fire = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            stop.stop();
        };
        let (first, (second, waited), ()) = tokio::join!(first, second, fire);
        first.unwrap();
        let e = second.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Stopped, "{e:?}");
        assert!(!e.maybe_applied());
        assert!(e.detail().unwrap().as_str().contains("cap on calls"), "{e}");
        // Ended at the stop, not when the first call returned.
        assert!(waited < Duration::from_millis(550), "{waited:?}");
        // Only the first call's request reached the provider.
        assert_eq!(arrived.load(Ordering::SeqCst), 1);
        // The permit is free again.
        client
            .get_rrset(&zone, &name, RecordType::TXT)
            .await
            .unwrap();
    }

    /// Four calls of one request each, every answer held 400 ms: under a cap of two, the last
    /// two start only when the first two have returned, so the four take two rounds; without a
    /// cap they take one.
    #[tokio::test]
    async fn at_most_the_cap_runs_at_a_time() {
        const HELD: Duration = Duration::from_millis(400);
        let (zone, name) = (dn("example.org"), dn(NAME));
        for (cap, rounds) in [(2, 2), (0, 1)] {
            let (mock, client) = setup(cap).await;
            client
                .get_rrset(&zone, &name, RecordType::TXT)
                .await
                .unwrap();
            mock.faults().push(Fault::any().always().delay(HELD));
            let one = || client.get_rrset(&zone, &name, RecordType::TXT);
            let started = Instant::now();
            let (a, b, c, d) = tokio::join!(one(), one(), one(), one());
            let elapsed = started.elapsed();
            for result in [a, b, c, d] {
                result.unwrap();
            }
            assert!(elapsed >= HELD * rounds, "cap {cap}: {elapsed:?}");
            if rounds == 1 {
                // Not a proof of overlap on a loaded machine, only a sanity check of the
                // measurement: four rounds would mean the calls ran one by one.
                assert!(elapsed < HELD * 4, "cap {cap}: {elapsed:?}");
            }
        }
    }
}

/// The bounds a client states follow its settings: without a cap, a client that paces and
/// settles has none after a stop, a client without a settling section has `T`; with a cap they
/// are figures, and grow with it.
#[test]
fn the_bounds_follow_the_settings() {
    let t = zonewright::ContextOptions::default().request_timeout;
    for (cap, ctx) in [(None, context()), (Some(1), capped_context(1))] {
        for &id in ProviderId::ALL {
            let Ok(client) = common::sample_client(id, &ctx) else {
                continue;
            };
            for operation in OPERATIONS {
                for grace in [None, Some(Duration::from_secs(20))] {
                    let bound = client.time_bound(operation, grace);
                    assert_ne!(bound, TimeBound::NOT_STATED, "{id} {operation}");
                    match (bound.after_stop, cap) {
                        (Bound::Within(after), _) => {
                            assert!(after >= t, "{id} {operation} {grace:?}: {after:?}");
                            assert_eq!(
                                bound.under_deadline(Duration::from_secs(60)),
                                Bound::Within(after + Duration::from_secs(60))
                            );
                        }
                        (Bound::Unbounded(Unbounded::NoConcurrencyCap), None) => {}
                        (Bound::Unbounded(Unbounded::StepsNotCounted), _)
                            if id == ProviderId::Nicru
                                && (operation == Operation::SetRrset
                                    || operation == Operation::DeleteRrset && grace.is_none()) =>
                        {
                            assert_eq!(
                                bound.under_deadline(Duration::from_secs(60)),
                                Bound::Unbounded(Unbounded::StepsNotCounted)
                            );
                        }
                        (other, _) => panic!("{id} {operation} {grace:?} cap {cap:?}: {other:?}"),
                    }
                }
            }
            // The view and the enum forward to the client.
            let view = Stoppable::new(&client, StopSignal::new());
            assert_eq!(
                view.time_bound(Operation::AddTxtValue, None),
                client.time_bound(Operation::AddTxtValue, None)
            );
        }
    }
}

/// The figures of design section 3.7 for a client of each shape, at the defaults
/// (`request_timeout` 30 s) and a cap of one.
#[cfg(feature = "all-providers")]
#[test]
fn the_figures_of_the_general_formula() {
    let ctx = capped_context(1);
    let after = |id: ProviderId, operation: Operation, grace: Option<Duration>| {
        let client = common::sample_client(id, &ctx).unwrap();
        client.time_bound(operation, grace).after_stop
    };
    let s = Duration::from_secs;
    // No settling section: the attempt in flight, whatever the grace period.
    #[cfg(feature = "cloud_ru")]
    {
        assert_eq!(
            after(ProviderId::CloudRu, Operation::AddTxtValue, None),
            Bound::Within(s(30))
        );
        assert_eq!(
            after(ProviderId::CloudRu, Operation::AddTxtValue, Some(s(5))),
            Bound::Within(s(30))
        );
    }
    // RFC 2136: `connect_timeout + request_timeout`.
    #[cfg(feature = "rfc2136")]
    assert_eq!(
        after(ProviderId::Rfc2136, Operation::SetRrset, None),
        Bound::Within(s(40))
    );
    // OVHcloud, a write without a grace period: the attempt in flight and five requests the
    // transport repeats, `T + 5(3T + w)`, w = 60 s; with a grace of 20 s: `g + 4(3T + w)`
    // for the single-record replacement past the grace period, and `g + T` for a read.
    #[cfg(feature = "ovh")]
    {
        let request = s(3 * 30 + 60);
        assert_eq!(
            after(ProviderId::Ovh, Operation::AddTxtValue, None),
            Bound::Within(s(30) + request * 5)
        );
        assert_eq!(
            after(ProviderId::Ovh, Operation::SetRrset, Some(s(20))),
            Bound::Within(s(20) + request * 4)
        );
        assert_eq!(
            after(ProviderId::Ovh, Operation::AddTxtValue, Some(s(20))),
            Bound::Within(s(50))
        );
        assert_eq!(
            after(ProviderId::Ovh, Operation::GetRrset, None),
            Bound::Within(s(30))
        );
    }
    // reg.ru, paced by 3 s: each attempt `T + N × I`.
    #[cfg(feature = "regru")]
    {
        let request = (s(30) + s(3)) * 3 + s(60);
        assert_eq!(
            after(ProviderId::Regru, Operation::SetRrset, None),
            Bound::Within(s(30) + request * 4)
        );
        let ctx = capped_context(3);
        let client = common::sample_client(ProviderId::Regru, &ctx).unwrap();
        let request = (s(30) + s(9)) * 3 + s(60);
        assert_eq!(
            client.time_bound(Operation::SetRrset, None).after_stop,
            Bound::Within(s(30) + request * 4)
        );
        assert_eq!(
            client.time_bound(Operation::GetRrset, None).after_stop,
            Bound::Within(s(30))
        );
    }
    // nic.ru at a cap of one: the strict, stated-waits column of the table.
    #[cfg(feature = "nicru")]
    {
        let ms = Duration::from_millis;
        assert_eq!(
            after(ProviderId::Nicru, Operation::AddTxtValue, None),
            Bound::Within(ms(2_487_200))
        );
        let client = common::sample_client(ProviderId::Nicru, &ctx).unwrap();
        assert_eq!(
            client.time_bound(Operation::AddTxtValue, None).whole_call,
            Bound::Unbounded(Unbounded::BehindOtherCalls)
        );
        assert_eq!(
            client.time_bound(Operation::ListZones, None).whole_call,
            Bound::Within(ms(606_000))
        );
        assert_eq!(
            client.time_bound(Operation::SetRrset, None).whole_call,
            Bound::Unbounded(Unbounded::StepsNotCounted)
        );
        for grace in [None, Some(s(2))] {
            assert_eq!(
                client.time_bound(Operation::SetRrset, grace).after_stop,
                Bound::Unbounded(Unbounded::StepsNotCounted),
            );
        }
        assert_eq!(
            client.time_bound(Operation::DeleteRrset, None).after_stop,
            Bound::Unbounded(Unbounded::StepsNotCounted),
        );
        assert_eq!(
            client
                .time_bound(Operation::DeleteRrset, Some(s(2)))
                .after_stop,
            Bound::Within(s(32)),
        );
        let wide = capped_context(2);
        let client = common::sample_client(ProviderId::Nicru, &wide).unwrap();
        assert_eq!(
            client.time_bound(Operation::AddTxtValue, None).whole_call,
            Bound::Unbounded(Unbounded::BehindOtherCalls)
        );
        assert!(matches!(
            client.time_bound(Operation::ListZones, None).whole_call,
            Bound::Within(_)
        ));
        let open = context();
        let client = common::sample_client(ProviderId::Nicru, &open).unwrap();
        assert_eq!(
            client.time_bound(Operation::AddTxtValue, None).after_stop,
            Bound::Unbounded(Unbounded::NoConcurrencyCap)
        );
    }
}
