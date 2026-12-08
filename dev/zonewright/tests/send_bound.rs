//! The futures of the operations are `Send` in a crate that keeps the compiler's default
//! `recursion_limit`, as an application's crate does: an integration test is a crate of its own
//! and this one does not raise the limit.
//!
//! Proving a future `Send` walks the types it holds. The future of a method of `AnyProvider`
//! holds the client's future behind a box whose declared bound is `Send`, so the proof for an
//! application's future stops there instead of descending through every layer of every client.
//! The calls below sit inside several `async fn` of the caller's own, a `join!` of them, and a
//! future with the bounds of `tokio::spawn`, the shapes an application wraps them in. A client
//! called directly has no box; the proof for its future goes through the client's layers. One
//! client, Selectel v2, is checked call by call and inside the deepest nesting of the caller's
//! own `async fn` that passes today (`typed_layer_7`). Everything is checked when this file
//! compiles; the test only builds the futures and drops them unpolled, which sends nothing.
//!
//! What a build proves depends on the compiler:
//!
//! - On a stable compiler (the one the gates use; 1.100.0 when this was written), the file proves
//!   that the futures are `Send`, and nothing about how deep the proof nests: a proof deeper than
//!   the limit is accepted without a word. Version 0.3.0 compiled here.
//! - On nightly (1.102.0-nightly of 2026-11-24 when this was written), a proof deeper than the
//!   limit raises `recursion_depth_exceeding_limit`, a future-incompatibility warning announced
//!   to become an error. The `deny` below makes it fail the build, so a nightly build also
//!   proves that the nesting fits the default limit. Version 0.3.0 failed it. Run it with
//!   `cargo +nightly test -p zonewright --all-features --test send_bound --no-run`.
//!
//! The lint is attached to the whole crate and cannot be allowed or denied for single items, so
//! the `deny` covers the shared helpers in `common` too; they raise no future-incompatibility
//! lint on the nightly named above.
#![deny(future_incompatible)]
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::future::Future;
use std::sync::Arc;

#[cfg(feature = "selectel_v2")]
use zonewright::providers::selectel_v2::SelectelV2;
use zonewright::{
    AnyProvider, DomainName, Error, Expect, Provider, ProviderId, RecordData, RecordType, RrSet,
    StopSignal, Stoppable, Txt,
};

fn assert_send<T: Send>(value: T) -> T {
    value
}

/// The bounds `tokio::spawn` puts on a task.
fn assert_spawnable<F>(task: F) -> F
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    task
}

/// The arguments of the calls.
struct Names {
    zone: DomainName,
    name: DomainName,
    value: Txt,
    rrset: RrSet,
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
        }
    }
}

/// Every operation of `$client`, each future checked by itself. A macro rather than a generic
/// function: inside a function generic over `P: Provider` the proof would rest on the trait's
/// declared `Send` bound instead of walking the client's actual future.
macro_rules! each_operation {
    ($client:expr, $n:expr) => {{
        let client = $client;
        let n: &Names = $n;
        drop(assert_send(client.check([&n.zone])));
        drop(assert_send(client.list_zones()));
        drop(assert_send(client.list_rrsets(&n.zone)));
        drop(assert_send(client.get_rrset(
            &n.zone,
            &n.name,
            RecordType::TXT,
        )));
        drop(assert_send(client.set_rrset(
            &n.zone,
            &n.rrset,
            Expect::Any,
        )));
        drop(assert_send(client.delete_rrset(
            &n.zone,
            &n.name,
            RecordType::TXT,
            Expect::Any,
        )));
        drop(assert_send(
            client.add_txt_value(&n.zone, &n.name, &n.value, None),
        ));
        drop(assert_send(
            client.remove_txt_value(&n.zone, &n.name, &n.value),
        ));
    }};
}

fn each_operation_of_any(client: &AnyProvider, n: &Names) {
    each_operation!(client, n);
}

/// The same operations through the view of a stop (design section 3.9).
fn each_operation_of_a_view(client: &Stoppable<'_, AnyProvider>, n: &Names) {
    each_operation!(client, n);
}

/// A task that owns the client, the names and a stop, and stops its call through the view.
async fn stoppable_task(
    client: Arc<AnyProvider>,
    n: Arc<Names>,
    stop: StopSignal,
) -> Result<(), Error> {
    let view = Stoppable::new(&*client, stop);
    view.add_txt_value(&n.zone, &n.name, &n.value, None)
        .await
        .map(drop)
}

/// The eight operations of a client called directly, in sequence, inside the caller's own
/// `async fn`; `typed_layer_7` nests it in six more.
#[cfg(feature = "selectel_v2")]
async fn typed_sequence(client: &SelectelV2, n: &Names) -> Result<(), Error> {
    client.check([&n.zone]).await?;
    client.list_zones().await?;
    client.list_rrsets(&n.zone).await?;
    client.get_rrset(&n.zone, &n.name, RecordType::TXT).await?;
    client.set_rrset(&n.zone, &n.rrset, Expect::Any).await?;
    client
        .delete_rrset(&n.zone, &n.name, RecordType::TXT, Expect::Any)
        .await?;
    client
        .add_txt_value(&n.zone, &n.name, &n.value, None)
        .await?;
    client.remove_txt_value(&n.zone, &n.name, &n.value).await?;
    Ok(())
}

#[cfg(feature = "selectel_v2")]
async fn typed_layer_2(client: &SelectelV2, n: &Names) -> Result<(), Error> {
    typed_sequence(client, n).await
}

#[cfg(feature = "selectel_v2")]
async fn typed_layer_3(client: &SelectelV2, n: &Names) -> Result<(), Error> {
    typed_layer_2(client, n).await
}

#[cfg(feature = "selectel_v2")]
async fn typed_layer_4(client: &SelectelV2, n: &Names) -> Result<(), Error> {
    typed_layer_3(client, n).await
}

#[cfg(feature = "selectel_v2")]
async fn typed_layer_5(client: &SelectelV2, n: &Names) -> Result<(), Error> {
    typed_layer_4(client, n).await
}

#[cfg(feature = "selectel_v2")]
async fn typed_layer_6(client: &SelectelV2, n: &Names) -> Result<(), Error> {
    typed_layer_5(client, n).await
}

/// The calls of a client called directly, inside seven `async fn` of the caller's own: the
/// deepest nesting of this shape whose `Send` proof fits the default limit on the nightly named
/// in the header. An eighth layer exceeds it there, and so does running `typed_sequence`
/// inside a `join!` within one more `async fn` (as `together` does with `AnyProvider`). The
/// case has no room to spare by design: it fails on nightly as soon as the client's future type
/// nests deeper.
#[cfg(feature = "selectel_v2")]
async fn typed_layer_7(client: &SelectelV2, n: &Names) -> Result<(), Error> {
    typed_layer_6(client, n).await
}

#[cfg(feature = "selectel_v2")]
fn each_operation_of_a_client(client: &SelectelV2, n: &Names) {
    each_operation!(client, n);
}

/// Every operation of `client` in sequence, inside the caller's own `async fn`.
async fn in_sequence(client: &AnyProvider, n: &Names) -> Result<(), Error> {
    client.check([&n.zone]).await?;
    client.list_zones().await?;
    client.list_rrsets(&n.zone).await?;
    client.get_rrset(&n.zone, &n.name, RecordType::TXT).await?;
    client.set_rrset(&n.zone, &n.rrset, Expect::Any).await?;
    client
        .delete_rrset(&n.zone, &n.name, RecordType::TXT, Expect::Any)
        .await?;
    client
        .add_txt_value(&n.zone, &n.name, &n.value, None)
        .await?;
    client.remove_txt_value(&n.zone, &n.name, &n.value).await?;
    Ok(())
}

/// The same calls run together.
async fn together(client: &AnyProvider, n: &Names) -> Result<(), Error> {
    let (listing, rrset, added, removed, sequence) = tokio::join!(
        client.list_rrsets(&n.zone),
        client.get_rrset(&n.zone, &n.name, RecordType::TXT),
        client.add_txt_value(&n.zone, &n.name, &n.value, None),
        client.remove_txt_value(&n.zone, &n.name, &n.value),
        in_sequence(client, n),
    );
    listing?;
    rrset?;
    added?;
    removed?;
    sequence
}

async fn layer_three(client: &AnyProvider, n: &Names) -> Result<(), Error> {
    together(client, n).await?;
    in_sequence(client, n).await
}

async fn layer_two(client: &AnyProvider, n: &Names) -> Result<(), Error> {
    layer_three(client, n).await
}

async fn layer_one(client: &AnyProvider, n: &Names) -> Result<(), Error> {
    let first = layer_two(client, n);
    let second = layer_two(client, n);
    let (first, second) = tokio::join!(first, second);
    first.and(second)
}

/// A task that owns the client and the names, as an application spawns one.
async fn task(client: Arc<AnyProvider>, n: Arc<Names>) -> Result<(), Error> {
    layer_one(&client, &n).await
}

#[test]
fn operation_futures_are_send() {
    let ctx = common::context();
    let names = Arc::new(Names::new());
    for &id in ProviderId::ALL {
        let client = match common::sample_client(id, &ctx) {
            Ok(client) => client,
            // A provider whose feature is off in this build.
            Err(Error::NotCompiled { .. }) => continue,
            Err(e) => panic!("{id}: {e}"),
        };
        each_operation_of_any(&client, &names);
        each_operation_of_a_view(&Stoppable::new(&client, StopSignal::new()), &names);
        drop(assert_send(layer_one(&client, &names)));
        let client = Arc::new(client);
        drop(assert_spawnable(stoppable_task(
            client.clone(),
            names.clone(),
            StopSignal::new(),
        )));
        drop(assert_spawnable(task(client, names.clone())));
    }
    #[cfg(feature = "selectel_v2")]
    {
        let AnyProvider::SelectelV2(client) =
            common::sample_client(ProviderId::SelectelV2, &ctx).unwrap()
        else {
            panic!("not the Selectel v2 client");
        };
        each_operation_of_a_client(&client, &names);
        drop(assert_send(typed_layer_7(&client, &names)));
    }
}
