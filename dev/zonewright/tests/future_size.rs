//! Upper bounds on the size of the future of every operation: through `AnyProvider` and of the
//! client of every provider called directly.
//!
//! A future is a value: an application that awaits it holds all of it in its own future or on
//! its stack, and in a build without optimizations every layer that awaits it reserves room for
//! it again in its poll frame. The bounds hold the two properties the crate's structure gives:
//!
//! - The future of a method of `AnyProvider` holds its arguments and one pointer to the client's
//!   future, which the dispatch boxes. Its size does not depend on the provider or on the number
//!   of providers compiled in.
//! - The future of a client's method holds the client's work once: the layers that run it
//!   (the operation event, the record of applied writes, the listing's byte count, the token
//!   exchange) take what builds a future rather than a future, so each adds a few words, not a
//!   copy of what it runs.
//!
//! Sizes depend on the target and the compiler, so the test runs on 64-bit targets only and the
//! bounds leave room over what was measured. Measured on aarch64-apple-darwin with rustc 1.100.0
//! and 1.99.1, debug and release alike: 32 to 64 bytes through `AnyProvider`; at most 4504 bytes
//! for a client (Selectel v2 `add_txt_value`). Version 0.3.0, where each layer held a copy of the
//! work and the dispatch awaited every client inline, measured 27952 to 52272 bytes through
//! `AnyProvider` and up to 52224 bytes for a client.
#![cfg(target_pointer_width = "64")]
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use zonewright::{
    AnyProvider, Expect, Provider, ProviderId, RecordData, RecordType, RrSet, SoaFields,
    StopSignal, Stoppable, Txt, TxtBoundaries,
};

/// Most bytes of the future of a method of `AnyProvider`: four times the 64 measured. It covers
/// the references the method takes, the pointer to the boxed future and the state of the
/// `async fn`; it would have to grow with the client to be passed.
const ANY_BOUND: usize = 256;

/// Most bytes of the future of a method of the view of a stop (`Stoppable`), over a client or
/// over `AnyProvider`: about 2.8 times the 184 measured (x86_64-unknown-linux-gnu, rustc
/// 1.100.1, debug). The view boxes the future it runs, as `AnyProvider` does, so its size does
/// not depend on the client; a view that held the client's future would take its few KiB
/// (`tests/future_depth.rs` says why the box is there).
const VIEW_BOUND: usize = 512;

/// Most bytes of the future of a method of a client: about 1.8 times the 4504 measured, for other
/// compilers and targets and for some growth of a client. A wrapper that holds a second copy of
/// the work, or a request future held twice, passes it.
const CLIENT_BOUND: usize = 8192;

/// The size of the future of each of the twelve methods of `client` that take arguments to
/// work on, never polled.
fn sizes<P: Provider>(client: &P) -> [(&'static str, usize); 12] {
    let zone = common::dn("example.org");
    let name = common::dn("_acme-challenge.example.org");
    let value = Txt::new("v").unwrap();
    let data = RecordData::parse(RecordType::TXT, "\"v\"").unwrap();
    let rrset = RrSet::new(name.clone(), RecordType::TXT, None, [data]).unwrap();
    let zones = vec![zone.clone()];
    let soa = SoaFields::default();
    [
        ("check", size_of_val(&client.check(&zones))),
        ("list_zones", size_of_val(&client.list_zones())),
        ("list_rrsets", size_of_val(&client.list_rrsets(&zone))),
        (
            "get_rrset",
            size_of_val(&client.get_rrset(&zone, &name, RecordType::TXT)),
        ),
        (
            "set_rrset",
            size_of_val(&client.set_rrset(&zone, &rrset, Expect::Any)),
        ),
        (
            "delete_rrset",
            size_of_val(&client.delete_rrset(&zone, &name, RecordType::TXT, Expect::Any)),
        ),
        (
            "add_txt_value",
            size_of_val(&client.add_txt_value(&zone, &name, &value, None)),
        ),
        (
            "remove_txt_value",
            size_of_val(&client.remove_txt_value(&zone, &name, &value)),
        ),
        (
            "list_rrsets_with",
            size_of_val(&client.list_rrsets_with(&zone, TxtBoundaries::Kept)),
        ),
        (
            "get_rrset_with",
            size_of_val(&client.get_rrset_with(&zone, &name, RecordType::TXT, TxtBoundaries::Kept)),
        ),
        ("get_soa", size_of_val(&client.get_soa(&zone))),
        ("update_soa", size_of_val(&client.update_soa(&zone, &soa))),
    ]
}

/// The sizes of the futures of a view of a stop over `client`.
fn view_sizes<P: Provider>(client: &P) -> [(&'static str, usize); 12] {
    sizes(&Stoppable::new(client, StopSignal::new()))
}

/// The sizes `$of` measures for the client inside `any`: `sizes` for the client called
/// directly, `view_sizes` for a view over it.
macro_rules! client_sizes {
    ($any:expr, $of:ident, $($feature:literal => $variant:ident),* $(,)?) => {
        match $any {
            $(
                #[cfg(feature = $feature)]
                AnyProvider::$variant(client) => $of(client),
            )*
            #[allow(unreachable_patterns)]
            _ => panic!("a variant the test does not list"),
        }
    };
}

fn client_of(any: &AnyProvider) -> [(&'static str, usize); 12] {
    client_sizes!(any, sizes,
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

/// The sizes of the futures of a view over the client inside `any`.
fn view_of(any: &AnyProvider) -> [(&'static str, usize); 12] {
    client_sizes!(any, view_sizes,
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

#[test]
fn operation_futures_are_small() {
    let ctx = common::context();
    let mut over = Vec::new();
    for &id in ProviderId::ALL {
        let any = match common::sample_client(id, &ctx) {
            Ok(any) => any,
            // A provider whose feature is off in this build.
            Err(zonewright::Error::NotCompiled { .. }) => continue,
            Err(e) => panic!("{id}: {e}"),
        };
        for (op, size) in sizes(&any) {
            if size > ANY_BOUND {
                over.push(format!(
                    "AnyProvider ({id}) {op}: {size} bytes, bound {ANY_BOUND}"
                ));
            }
        }
        for (op, size) in client_of(&any) {
            if size > CLIENT_BOUND {
                over.push(format!("{id} {op}: {size} bytes, bound {CLIENT_BOUND}"));
            }
        }
        for (op, size) in view_sizes(&any).into_iter().chain(view_of(&any)) {
            if size > VIEW_BOUND {
                over.push(format!(
                    "Stoppable ({id}) {op}: {size} bytes, bound {VIEW_BOUND}"
                ));
            }
        }
    }
    assert!(over.is_empty(), "{}", over.join("\n"));
}
