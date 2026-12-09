//! The live helpers after a rate refusal (`TESTING_PROVIDERS.md`, section 4, rule 5): once the
//! provider refused a request of a live run for its rate, nothing more is sent, the cleanup
//! included, and the announced names are printed.
//!
//! This file is a test binary of its own: it starts the record of a live run
//! (`common::live::log`), which makes the process a live run for the helpers, against the OVHcloud
//! mock. No other test may share its process: the twins of the assumptions tests count on a
//! process that is not a live run.
#![cfg(feature = "ovh")]
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use secrecy::SecretString;
use zonewright::{
    AnyProvider, DomainName, ErrorKind, Expect, Provider as _, ProviderId, RecordData, RecordType,
    RrSet, SetOutcome,
};
use zonewright_mock::Fault;
use zonewright_mock::ovh::{OvhMock, Seed};

use common::{context, dn};

#[tokio::test]
async fn after_a_rate_refusal_a_live_run_sends_nothing_more() {
    common::live::log();
    assert!(common::live::is_live());
    let mock = OvhMock::start(Seed::standard()).await;
    let client = Arc::new(
        AnyProvider::from_json(
            ProviderId::Ovh,
            &serde_json::json!({ "application_key": "test-only-ak", "base_url": mock.base_url() })
                .to_string(),
            &SecretString::from(
                serde_json::json!({
                    "application_secret": "test-only-as",
                    "consumer_key": "test-only-ck",
                })
                .to_string(),
            ),
            &context(),
        )
        .unwrap(),
    );
    let zone = dn("example.org");
    let name = dn("zw-live-rate.example.org");
    let set = RrSet::new(
        name.clone(),
        RecordType::A,
        None,
        [RecordData::parse(RecordType::A, "192.0.2.1").unwrap()],
    )
    .unwrap();
    assert!(!common::live::rate_refused());
    let mut left = Vec::new();
    assert!(common::live::cleanup_may_send(&mut left, "before"));

    // The create is refused for its rate: answered as it is, and noted.
    mock.faults()
        .push(Fault::on("POST", "**").always().status(429));
    let outcome = common::live::settle_set(
        "rate",
        "create",
        &client,
        &zone,
        &set,
        SetOutcome::Created,
        || client.set_rrset(&zone, &set, Expect::Absent),
    )
    .await;
    assert!(
        matches!(&outcome, Err(e) if e.kind() == ErrorKind::RateLimited),
        "{outcome:?}"
    );
    mock.faults().clear();
    assert!(common::live::rate_refused());

    // A later write through the helpers is not sent: the call ends before it.
    let sent = Arc::new(AtomicUsize::new(0));
    let requests = mock.log().len();
    let later = {
        let (client, zone, set, sent) = (client.clone(), zone.clone(), set.clone(), sent.clone());
        tokio::spawn(async move {
            let _ = common::live::settle_set(
                "rate",
                "create",
                &client,
                &zone,
                &set,
                SetOutcome::Created,
                || {
                    sent.fetch_add(1, Ordering::SeqCst);
                    client.set_rrset(&zone, &set, Expect::Absent)
                },
            )
            .await;
        })
        .await
    };
    assert!(later.as_ref().is_err_and(tokio::task::JoinError::is_panic));
    assert_eq!(sent.load(Ordering::SeqCst), 0);
    assert_eq!(mock.log().len(), requests);

    // The end of a body: its cleanup is never reached, whether the body passed or not.
    let names: [&DomainName; 1] = [&name];
    let passed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        common::live::body_ended("rate", &names, Ok(()))
    }));
    assert!(passed.is_err());
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        common::live::body_ended::<()>("rate", &names, later)
    }));
    assert!(failed.is_err());
    // A cleanup that runs anyway sends nothing.
    assert!(!common::live::cleanup_may_send(&mut left, "zw-live-rate A"));
    assert_eq!(left, ["zw-live-rate A: not sent after a rate refusal"]);
    assert_eq!(mock.log().len(), requests);
}
