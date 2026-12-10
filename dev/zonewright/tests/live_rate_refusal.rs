//! The live helpers after a rate refusal (`TESTING_PROVIDERS.md`, section 4, rule 5): once the
//! provider refused a request of a live run for its rate, nothing more is sent, the cleanup
//! included, and the announced names are printed.
//!
//! This file is a test binary of its own: it starts the record of a live run
//! (`common::live::log`), which makes the process a live run for the helpers, against the OVHcloud
//! and Gcore mocks. Each scenario runs in its own process because the live request log is global
//! and retains rate refusals.
#![cfg(any(feature = "ovh", feature = "gcore"))]
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

#[cfg(feature = "ovh")]
use std::sync::Arc;
#[cfg(feature = "ovh")]
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(feature = "ovh")]
use secrecy::SecretString;
#[cfg(feature = "ovh")]
use zonewright::{
    AnyProvider, DomainName, ErrorKind, Expect, Provider as _, ProviderId, RecordData, RecordType,
    RrSet, SetOutcome,
};
#[cfg(feature = "ovh")]
use zonewright_mock::Fault;
#[cfg(feature = "ovh")]
use zonewright_mock::ovh::{OvhMock, Seed};

#[cfg(feature = "ovh")]
use common::{context, dn};

#[cfg(feature = "ovh")]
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

#[cfg(feature = "gcore")]
mod recovered {
    use std::process::Command;
    use std::sync::Arc;

    use secrecy::SecretString;
    use serde_json::json;
    use zonewright::{AnyProvider, ProviderId};
    use zonewright_mock::Fault;
    use zonewright_mock::gcore::{GcoreMock, Seed};

    use crate::common::{context, dn, gcore_shared, live};

    const CASE: &str = "ZONEWRIGHT_TEST_RECOVERED_RATE_CASE";
    const TEST: &str = "recovered::a_recovered_429_stops_the_live_path";
    const ZONES: &str = "/dns/v2/zones";
    const ZONE: &str = "/dns/v2/zones/example.org";
    const NS: &str = "/dns/v2/zones/example.org/example.org/NS";

    #[test]
    fn a_recovered_429_stops_the_live_path() {
        if let Ok(case) = std::env::var(CASE) {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(check_live_path(&case));
            return;
        }
        for case in ["add", "read_only", "apex_soa", "apex_ns"] {
            let result = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST])
                .env(CASE, case)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{case}: {} {}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr),
            );
        }
    }

    async fn check_live_path(case: &str) {
        let log = live::log();
        let mock = GcoreMock::start(Seed::standard()).await;
        let client = Arc::new(
            AnyProvider::from_json(
                ProviderId::Gcore,
                &json!({ "base_url": mock.base_url() }).to_string(),
                &SecretString::from(json!({ "api_token": "test-only-token" }).to_string()),
                &context(),
            )
            .unwrap(),
        );
        mock.control().insert_rrset(
            "example.org",
            "example.org",
            "NS",
            3600,
            &[json!(["ns1.example.net"]), json!(["ns2.example.net"])],
        );
        let (fault, expected) = match case {
            "add" | "read_only" => (ZONES, vec![(ZONES, 429), (ZONES, 200), (ZONE, 200)]),
            "apex_soa" => (ZONE, vec![(ZONE, 429), (ZONE, 200)]),
            "apex_ns" => (NS, vec![(ZONE, 200), (NS, 429), (NS, 200)]),
            _ => panic!("unknown rate regression case"),
        };
        mock.faults().push(
            Fault::on("GET", fault)
                .header("Retry-After", "0")
                .status(429),
        );
        // Even if a guard regresses, a write against the mock fails before a live DNS check.
        mock.faults()
            .push(Fault::on("POST", "**").always().status(400));
        mock.faults()
            .push(Fault::on("PUT", "**").always().status(400));
        let zone = dn("example.org");
        let adding = case == "add";
        let listing = case == "read_only";
        let outcome = tokio::task::LocalSet::new()
            .run_until(async move {
                tokio::task::spawn_local(async move {
                    if adding {
                        gcore_shared::live_add_and_remove_at(ProviderId::Gcore, client, zone).await;
                    } else if listing {
                        live::read_only_at(&*client, &zone, || log.mark()).await;
                    } else {
                        live::apex_at(client, zone).await;
                    }
                })
                .await
            })
            .await
            .unwrap_err();
        assert!(outcome.is_panic());
        let panic = outcome.into_panic();
        assert!(
            panic
                .downcast_ref::<String>()
                .is_some_and(|text| text.contains("RATE REFUSED"))
        );
        let sent = log.since(0);
        assert_eq!(sent.len(), expected.len(), "{sent:?}");
        for (request, (path, status)) in sent.iter().zip(expected) {
            assert_eq!(request.method, "GET");
            assert_eq!(request.path, path);
            assert_eq!(request.status, Some(status));
        }
    }
}
