//! The explicit safe points the nic.ru client passes, from the code's own list (design section
//! 3.9): every operation is stopped at each explicit point it passes, in turn, against the mock,
//! and the points stopped at cover every call of `stop::point` in the client's files.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::time::Duration;

use secrecy::SecretString;
use zonewright_mock::Fault;
use zonewright_mock::nicru::{NicruMock, Seed};

use crate::error::{Error, ErrorKind, Operation};
use crate::provider::{Expect, Provider};
use crate::providers::nicru::{Nicru, NicruConfig, NicruCredentials};
use crate::record::{RecordData, RecordType, RrSet, Txt};
use crate::staged::Resolution;
use crate::{Bound, Context, ContextOptions, DomainName, StopSignal, Stoppable, Unbounded};

const RECORDS: &str = "/dns-master/services/*/zones/*/records";
const RECORD: &str = "/dns-master/services/*/zones/*/records/*";

fn dn(name: &str) -> DomainName {
    DomainName::parse(name).unwrap()
}

fn a_set(values: &[&str]) -> RrSet {
    RrSet::new(
        dn("rec.example.org"),
        RecordType::A,
        None,
        values
            .iter()
            .map(|v| RecordData::parse(RecordType::A, v).unwrap()),
    )
    .unwrap()
}

fn fail_body(code: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<response><status>fail</status><errors>\
         <error code=\"{code}\">refused for the test</error></errors></response>"
    )
}

#[derive(Clone, Copy, Debug)]
enum Scenario {
    /// `add_txt_value` in a clean zone.
    Add,
    /// `remove_txt_value` of a value two records hold.
    Remove,
    /// `set_rrset` of two records in place of two.
    Set,
    /// `add_txt_value` after an earlier add left its edit under a confirmed `Commit` mark.
    AddAfterCommitLeftover,
    /// `set_rrset` after an earlier write left its edit under a confirmed `Rollback` mark.
    SetAfterRollbackLeftover,
    /// `settle_staged(Commit)` of another writer's staged record.
    Settle,
}

/// A mock and a client in the state the scenario starts from.
async fn prepare(scenario: Scenario) -> (NicruMock, Nicru) {
    prepare_with_cap(scenario, None).await
}

async fn prepare_with_cap(scenario: Scenario, cap: Option<NonZeroUsize>) -> (NicruMock, Nicru) {
    let seed = Seed::standard();
    let mock = NicruMock::start(seed.clone()).await;
    let options = ContextOptions {
        loopback_only: true,
        max_concurrent_calls: cap,
        ..ContextOptions::default()
    };
    let ctx = Context::new(options).unwrap();
    let mut config = NicruConfig::new(seed.username.clone());
    config.base_url = mock.base_url();
    config.token_url = mock.token_url();
    config.min_request_interval_ms = 0;
    let client = Nicru::new(
        config,
        NicruCredentials::new(
            SecretString::from(seed.password.clone()),
            SecretString::from(seed.client_id.clone()),
            SecretString::from(seed.client_secret.clone()),
        ),
        &ctx,
    )
    .unwrap();
    let control = mock.control();
    control.insert_record("example.org", "_acme-challenge", "TXT", "foreign", None);
    for value in ["192.0.2.1", "192.0.2.2"] {
        control.insert_record("example.org", "rec", "A", value, Some("600"));
    }
    let zone = dn("example.org");
    let name = dn("_acme-challenge.example.org");
    match scenario {
        Scenario::Remove => {
            for _ in 0..2 {
                control.insert_record("example.org", "_acme-challenge", "TXT", "ours", None);
            }
        }
        Scenario::AddAfterCommitLeftover => {
            mock.faults()
                .push(Fault::on("POST", "**/commit").times(3).status(429));
            let left = client
                .add_txt_value(&zone, &name, &Txt::new("left").unwrap(), None)
                .await;
            assert!(left.is_err());
            assert!(client.mark_of(&zone).is_some_and(|m| m.confirmed));
        }
        Scenario::SetAfterRollbackLeftover => {
            mock.faults().push(
                Fault::on("PUT", RECORDS)
                    .skip(1)
                    .respond(409, fail_body("4033")),
            );
            mock.faults()
                .push(Fault::on("POST", "**/rollback").times(3).status(429));
            let left = client
                .set_rrset(&zone, &a_set(&["192.0.2.5", "192.0.2.6"]), Expect::Any)
                .await;
            assert!(left.is_err());
            assert!(client.mark_of(&zone).is_some_and(|m| m.confirmed));
        }
        Scenario::Settle => {
            control.stage_record("example.org", "other", "TXT", "staged", None);
        }
        Scenario::Add | Scenario::Set => {}
    }
    mock.faults().clear();
    (mock, client)
}

#[tokio::test]
async fn surplus_singleton_edits_exceed_two_requests_after_a_stop() {
    let zone = dn("example.org");
    let owner = dn("single.example.org");
    let set = RrSet::new(
        owner.clone(),
        RecordType::CNAME,
        None,
        [RecordData::parse(RecordType::CNAME, "new.example.net.").unwrap()],
    )
    .unwrap();
    for operation in [Operation::SetRrset, Operation::DeleteRrset] {
        for grace in [None, Some(Duration::ZERO)] {
            let (mock, client) = prepare_with_cap(Scenario::Set, NonZeroUsize::new(1)).await;
            let control = mock.control();
            for value in ["one", "two", "three", "four"] {
                control.insert_record(
                    "example.org",
                    "single",
                    "CNAME",
                    &format!("{value}.example.net."),
                    None,
                );
            }
            let stop = StopSignal::new();
            let stop = grace.map_or_else(|| stop.clone(), |grace| stop.with_grace(grace));
            let fire = stop.clone();
            mock.faults()
                .push(Fault::on("DELETE", RECORD).run(move || fire.stop()));
            let bounded_delete = operation == Operation::DeleteRrset && grace.is_some();
            let expected = if bounded_delete {
                Bound::Within(ContextOptions::default().request_timeout)
            } else {
                Bound::Unbounded(Unbounded::StepsNotCounted)
            };
            assert_eq!(client.time_bound(operation, grace).after_stop, expected);

            let view = Stoppable::new(&client, stop.clone());
            let result = if operation == Operation::SetRrset {
                view.set_rrset(&zone, &set, Expect::Any).await.map(drop)
            } else {
                view.delete_rrset(&zone, &owner, RecordType::CNAME, Expect::Any)
                    .await
                    .map(drop)
            };
            assert!(stop.is_stopped());
            assert_eq!(
                mock.log().count(Some("DELETE"), RECORD),
                if bounded_delete { 1 } else { 4 },
                "{operation:?}, {grace:?}, {result:?}",
            );
            assert_eq!(
                mock.log().count(Some("PUT"), RECORDS),
                usize::from(operation == Operation::SetRrset),
            );
            if grace.is_some() {
                assert!(
                    matches!(
                        result,
                        Err(Error::Stopped {
                            unsettled: true,
                            ..
                        })
                    ),
                    "{result:?}"
                );
                assert_eq!(control.published("single", "CNAME").len(), 4);
            } else {
                assert_eq!(
                    control.published("single", "CNAME").len(),
                    usize::from(operation == Operation::SetRrset),
                );
            }
        }
    }
}

async fn run(client: &Nicru, scenario: Scenario) -> Result<(), Error> {
    let zone = dn("example.org");
    let name = dn("_acme-challenge.example.org");
    match scenario {
        Scenario::Add | Scenario::AddAfterCommitLeftover => client
            .add_txt_value(&zone, &name, &Txt::new("ours").unwrap(), None)
            .await
            .map(drop),
        Scenario::Remove => client
            .remove_txt_value(&zone, &name, &Txt::new("ours").unwrap())
            .await
            .map(drop),
        Scenario::Set | Scenario::SetAfterRollbackLeftover => client
            .set_rrset(&zone, &a_set(&["192.0.2.3", "192.0.2.4"]), Expect::Any)
            .await
            .map(drop),
        Scenario::Settle => client
            .settle_staged(&zone, Resolution::Commit)
            .await
            .map(drop),
    }
}

/// Every explicit point of every scenario: the call stops there with `Error::Stopped`, passes no
/// point after it, sends no edit, commit or rollback that it had not sent before the point
/// unless a settling section requires it (a record-level call rolls back the edits it staged),
/// leaves no mark of its own, and a repeat without a stop succeeds.
#[tokio::test]
async fn every_explicit_point_of_the_client_is_stopped_at() {
    let scenarios = [
        Scenario::Add,
        Scenario::Remove,
        Scenario::Set,
        Scenario::AddAfterCommitLeftover,
        Scenario::SetAfterRollbackLeftover,
        Scenario::Settle,
    ];
    let mut stopped_at = BTreeSet::new();
    for scenario in scenarios {
        let (_mock, client) = prepare(scenario).await;
        let (result, points) =
            crate::stop::run_probed(&StopSignal::new(), None, || run(&client, scenario)).await;
        result.unwrap();
        assert!(!points.is_empty(), "{scenario:?}");
        for j in 0..points.len() {
            let case = format!("{scenario:?}, stopped at point {j}");
            let (mock, client) = prepare(scenario).await;
            let mark = client.mark_of(&dn("example.org"));
            let (result, seen) =
                crate::stop::run_probed(&StopSignal::new(), Some(j), || run(&client, scenario))
                    .await;
            let e = result.unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Stopped, "{case}: {e:?}");
            assert_eq!(
                seen.len(),
                j + 1,
                "{case}: a point after the one stopped at"
            );
            assert_eq!(seen.last(), points.get(j), "{case}");
            assert!(
                !matches!(
                    e,
                    Error::Stopped {
                        unsettled: true,
                        ..
                    }
                ),
                "{case}: {e:?}"
            );
            stopped_at.insert(seen[j]);
            // A stop before the settling of what an earlier operation left, or before
            // `settle_staged`'s commit, leaves the mark and the staged changes as they were.
            if matches!(
                scenario,
                Scenario::AddAfterCommitLeftover
                    | Scenario::SetAfterRollbackLeftover
                    | Scenario::Settle
            ) && seen[j].0.ends_with("nicru/client.rs")
            {
                assert_eq!(client.mark_of(&dn("example.org")), mark, "{case}");
                assert!(mock.control().has_changes("example.org"), "{case}");
            }
            run(&client, scenario).await.unwrap();
        }
    }
    let mut points = BTreeSet::new();
    for (file, source) in [
        (file!(), include_str!("stop_tests.rs")),
        (
            file!().replace("stop_tests.rs", "client.rs").leak() as &'static str,
            include_str!("client.rs"),
        ),
        (
            file!().replace("stop_tests.rs", "txt.rs").leak() as &'static str,
            include_str!("txt.rs"),
        ),
        (
            file!().replace("stop_tests.rs", "records.rs").leak() as &'static str,
            include_str!("records.rs"),
        ),
        (
            file!().replace("stop_tests.rs", "api.rs").leak() as &'static str,
            include_str!("api.rs"),
        ),
    ] {
        points.extend(crate::stop::points_in(file, source));
    }
    let missed: Vec<_> = points.difference(&stopped_at).collect();
    assert!(
        missed.is_empty(),
        "points no scenario stopped at: {missed:?}"
    );
    // The layer points nic.ru passes are stopped at too: the point before each delete of a
    // removal and before each step of a replacement.
    for layer in ["values.rs", "rrsets.rs"] {
        assert!(
            stopped_at.iter().any(|(file, _)| file.ends_with(layer)),
            "no point of {layer}"
        );
    }
    let remove_points: BTreeSet<_> = crate::stop::points_in(
        file!()
            .replace("providers/nicru/stop_tests.rs", "values.rs")
            .leak(),
        include_str!("../../values.rs"),
    );
    let used: Vec<_> = remove_points.intersection(&stopped_at).collect();
    assert!(
        used.len() >= 2,
        "the add and the removal points of the value layer: {used:?}"
    );
}
