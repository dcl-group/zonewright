//! An add and a remove of a TXT value through `AnyProvider`, polled on a thread with a small
//! stack, against a mock.
//!
//! The futures of the operations are polled where the application polls them: on a runtime's
//! worker thread, whose stack tokio and the test harness make 2 MiB by default. In a build
//! without optimizations, the profile the tests run in, every `async fn` on the way reserves
//! room in its poll frame for the futures it awaits, so the stack an operation needs grows with
//! the size of its futures and with the number of layers that hold them.
//!
//! The thread here has [`STACK`], a quarter of the default. Measured on aarch64-apple-darwin with
//! rustc 1.100.0, the lowest stack on which the calls pass, in steps of 16 KiB: 336 KiB for
//! Selectel v2 (whose requests exchange the credentials for a token inside the first request)
//! and 272 KiB for OVHcloud in a debug build, 40 KiB for both in a release build. Version 0.3.0
//! needed 1872 and 1744 KiB in a debug build, 136 KiB in a release build. A little more than a
//! third of the bound is left for other targets and compilers; what remains below it is mostly
//! the HTTP stack's own frames and the clients' layers, each a few KiB.
#![cfg(any(feature = "selectel_v2", feature = "ovh"))]
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::future::Future;

use zonewright::{AnyProvider, Provider, Txt};

/// The stack of the thread that polls the calls: 512 KiB.
const STACK: usize = 512 * 1024;

/// Adds a value at the challenge name of `example.org` through `client` and removes it again,
/// on a thread of [`STACK`] bytes with a runtime of its own; `client` is built on that thread.
/// The mock keeps running on the caller's runtime.
fn add_and_remove(client: impl FnOnce() -> AnyProvider + Send + 'static) {
    let polled = std::thread::Builder::new()
        .name("small-stack".into())
        .stack_size(STACK)
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let client = client();
                let zone = common::dn("example.org");
                let name = common::dn("_acme-challenge.example.org");
                let value = Txt::new("small-stack").unwrap();
                client.add_txt_value(&zone, &name, &value, None).await?;
                client.remove_txt_value(&zone, &name, &value).await
            })
        })
        .unwrap();
    // A stack overflow does not unwind: it ends the test process with "has overflowed its
    // stack", which fails the test as well.
    polled.join().unwrap().unwrap();
}

/// Runs `start` (which starts a mock) on a multi-thread runtime of its own, so that the mock is
/// served by threads with the default stack while the small thread polls the client.
fn with_mock<M, F>(start: impl FnOnce() -> F, test: impl FnOnce(&M))
where
    F: Future<Output = M>,
{
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let mock = rt.block_on(start());
    test(&mock);
    drop(mock);
}

#[cfg(feature = "selectel_v2")]
#[test]
fn selectel_v2_add_and_remove_fit_a_small_stack() {
    use secrecy::SecretString;
    use zonewright::providers::selectel_v2::{SelectelV2, SelectelV2Config, SelectelV2Credentials};
    use zonewright_mock::selectel_v2::{Seed, SelectelV2Mock};

    with_mock(
        || SelectelV2Mock::start(Seed::standard()),
        |mock: &SelectelV2Mock| {
            let mut config = SelectelV2Config::new("123456".into(), "zw-test-user".into());
            config.project_id = Some("project-a".into());
            config.base_url = mock.base_url();
            config.auth_url = mock.auth_url();
            add_and_remove(move || {
                let credentials =
                    SelectelV2Credentials::new(SecretString::from("test-only-password".to_owned()));
                AnyProvider::SelectelV2(
                    SelectelV2::new(config, credentials, &common::context()).unwrap(),
                )
            });
        },
    );
}

#[cfg(feature = "ovh")]
#[test]
fn ovh_add_and_remove_fit_a_small_stack() {
    use secrecy::SecretString;
    use zonewright::providers::ovh::{Ovh, OvhConfig, OvhCredentials};
    use zonewright_mock::ovh::{OvhMock, Seed};

    with_mock(
        || OvhMock::start(Seed::standard()),
        |mock: &OvhMock| {
            let mut config = OvhConfig::new("test-only-ak".to_owned());
            config.base_url = Some(mock.base_url());
            // Reads of a record that is not readable yet are repeated without a noticeable wait.
            config.read_retry_ms = 1;
            add_and_remove(move || {
                let credentials = OvhCredentials::new(
                    SecretString::from("test-only-as".to_owned()),
                    SecretString::from("test-only-ck".to_owned()),
                );
                AnyProvider::Ovh(Ovh::new(config, credentials, &common::context()).unwrap())
            });
        },
    );
}
