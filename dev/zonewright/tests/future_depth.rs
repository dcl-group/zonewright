//! The futures of the operations compile in a crate that keeps the compiler's default
//! `recursion_limit`, as an application's crate does: an integration test is a crate of its
//! own, and this one does not raise the limit.
//!
//! The compiler computes the layout of an application's `async fn` that awaits a call by
//! descending through the type of every future it holds; past the limit, "queries overflow the
//! depth limit" is a hard error on stable compilers, not a warning. The nic.ru client, whose
//! layers nest deepest, ends that descent at a box around its work; without it, a nic.ru write
//! through the view awaited in one `async fn` of an application, and the reads and writes of a
//! nic.ru client called directly joined in a generic `async fn`, each exceeded the default
//! limit on stable 1.100.1 (the review of 2026-12-08, and a check made while fixing it), and
//! this file fails to compile. The view of a stop (`Stoppable`) boxes the client's future too;
//! `tests/future_size.rs` holds that box, which no test of depth can (see `stop::boxed`).
//!
//! For every provider compiled in, every read and write is awaited inside two `async fn` of the
//! test's own and a `join!`, through a view over the client, through a view over
//! `AnyProvider`, and on the client called directly. The calls through a view run: the stop has
//! fired before them, so each returns `Error::Stopped` at its start and nothing is sent. The
//! direct calls are awaited under a timeout of zero: each is polled once and dropped. A
//! request a first poll may start goes to port 9 of the loopback address, where every sample
//! configuration points, and reaches no provider. Awaited, not only built: a future that is
//! built and dropped, or held across another await, did not make the compiler reach the
//! depth that failed.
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
    AnyProvider, DomainName, Error, ErrorKind, Expect, Provider, ProviderId, RecordData,
    RecordType, Resolution, RrSet, SoaFields, StopSignal, Stoppable, Txt, TxtBoundaries,
};

/// The arguments of the calls.
struct Names {
    zone: DomainName,
    name: DomainName,
    value: Txt,
    rrset: RrSet,
    soa: SoaFields,
}

impl Names {
    fn new() -> Names {
        let name = common::dn("_acme-challenge.example.org");
        let data = RecordData::parse(RecordType::TXT, "\"v\"").unwrap();
        Names {
            zone: common::dn("example.org"),
            rrset: RrSet::new(name.clone(), RecordType::TXT, None, [data]).unwrap(),
            name,
            value: Txt::new("v").unwrap(),
            soa: SoaFields {
                minimum: Some(300),
                ..SoaFields::default()
            },
        }
    }
}

/// The kind of a call's error, or `None` for a success.
fn kind<T>(result: Result<T, Error>) -> Option<ErrorKind> {
    result.err().map(|e| e.kind())
}

/// Every method that only reads.
async fn reads<V: Provider>(view: &V, n: &Names) -> Vec<Option<ErrorKind>> {
    vec![
        kind(view.check([&n.zone]).await),
        kind(view.list_zones().await),
        kind(view.list_rrsets(&n.zone).await),
        kind(view.get_rrset(&n.zone, &n.name, RecordType::TXT).await),
        kind(view.staged_state(&n.zone).await),
        kind(view.list_rrsets_with(&n.zone, TxtBoundaries::Kept).await),
        kind(
            view.get_rrset_with(&n.zone, &n.name, RecordType::TXT, TxtBoundaries::Kept)
                .await,
        ),
        kind(view.get_soa(&n.zone).await),
    ]
}

/// Every method that writes.
async fn writes<V: Provider>(view: &V, n: &Names) -> Vec<Option<ErrorKind>> {
    vec![
        kind(view.set_rrset(&n.zone, &n.rrset, Expect::Any).await),
        kind(
            view.delete_rrset(&n.zone, &n.name, RecordType::TXT, Expect::Any)
                .await,
        ),
        kind(view.add_txt_value(&n.zone, &n.name, &n.value, None).await),
        kind(view.remove_txt_value(&n.zone, &n.name, &n.value).await),
        kind(view.settle_staged(&n.zone, Resolution::Rollback).await),
        kind(view.update_soa(&n.zone, &n.soa).await),
    ]
}

/// The application's first `async fn`: the reads and the writes of one view, joined.
async fn both<P: Provider>(client: &P, n: &Names) -> Vec<Option<ErrorKind>> {
    let stop = StopSignal::new();
    stop.stop();
    let view = Stoppable::new(client, stop);
    let (mut kinds, written) = tokio::join!(reads(&view, n), writes(&view, n));
    kinds.extend(written);
    kinds
}

/// The application's second `async fn`, around the first.
async fn outer<P: Provider>(client: &P, n: &Names) -> Vec<Option<ErrorKind>> {
    both(client, n).await
}

/// The application's first `async fn` for a client called directly: its reads and writes,
/// joined.
async fn direct<P: Provider>(client: &P, n: &Names) -> Vec<Option<ErrorKind>> {
    let (mut kinds, written) = tokio::join!(reads(client, n), writes(client, n));
    kinds.extend(written);
    kinds
}

/// The application's second `async fn`, around the first.
async fn outer_direct<P: Provider>(client: &P, n: &Names) -> Vec<Option<ErrorKind>> {
    direct(client, n).await
}

/// The calls of the client inside `any`, through a view over the client itself, and the
/// calls of the client called directly, built.
macro_rules! through_the_view {
    ($any:expr, $n:expr, $($feature:literal => $variant:ident),* $(,)?) => {
        match $any {
            $(
                #[cfg(feature = $feature)]
                AnyProvider::$variant(client) => {
                    // Awaited, polled once and dropped: see the header.
                    let direct = tokio::time::timeout(Duration::ZERO, outer_direct(client, $n));
                    drop(direct.await);
                    outer(client, $n).await
                }
            )*
            #[allow(unreachable_patterns)]
            _ => panic!("a variant the test does not list, for {}", $n.zone),
        }
    };
}

async fn client_through_the_view(any: &AnyProvider, n: &Names) -> Vec<Option<ErrorKind>> {
    through_the_view!(any, n,
        "acme_dns" => AcmeDns,
        "azure_dns" => AzureDns,
        "beget" => Beget,
        "cloud_ru" => CloudRu,
        "cloudflare" => Cloudflare,
        "desec" => Desec,
        "digitalocean" => DigitalOcean,
        "dnsimple" => Dnsimple,
        "edgecenter" => EdgeCenter,
        "gandi" => Gandi,
        "gcore" => Gcore,
        "godaddy" => GoDaddy,
        "google_cloud" => GoogleCloud,
        "hetzner" => Hetzner,
        "nicru" => Nicru,
        "ovh" => Ovh,
        "porkbun" => Porkbun,
        "regru" => Regru,
        "rfc2136" => Rfc2136,
        "route53" => Route53,
        "selectel_v2" => SelectelV2,
        "timeweb_cloud" => TimewebCloud,
        "vk_cloud" => VkCloud,
        "yandex_360" => Yandex360,
        "yandex_cloud" => YandexCloud,
    )
}

#[tokio::test]
async fn every_call_of_every_client_compiles_with_the_default_limit() {
    let ctx = common::context();
    let n = Names::new();
    for &id in ProviderId::ALL {
        let any = match common::sample_client(id, &ctx) {
            Ok(any) => any,
            // A provider whose feature is off in this build.
            Err(Error::NotCompiled { .. }) => continue,
            Err(e) => panic!("{id}: {e}"),
        };
        let kinds = client_through_the_view(&any, &n).await;
        assert_eq!(kinds.len(), 14, "{id}");
        for (at, kind) in kinds.into_iter().enumerate() {
            assert_eq!(kind, Some(ErrorKind::Stopped), "{id}, call {at}");
        }
        // The same calls through a view over `AnyProvider`, and on `AnyProvider` called directly.
        drop(tokio::time::timeout(Duration::ZERO, outer_direct(&any, &n)).await);
        let kinds = outer(&any, &n).await;
        assert!(
            kinds.iter().all(|k| *k == Some(ErrorKind::Stopped)),
            "{id}: {kinds:?}"
        );
    }
}
