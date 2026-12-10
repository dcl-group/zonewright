//! A cooperative stop at nic.ru (design section 3.9, the nic.ru rows of section 11.3): the stop
//! fired while each request of an operation is in flight, the settling sections, the grace
//! period, `unsettled`, the recovery with `settle_staged`, and `maybe_applied` after a rollback
//! of the call's own edits (the maintainer's decision of 2026-12-08 on question 6).
#![cfg(feature = "nicru")]
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use secrecy::SecretString;
use zonewright::providers::nicru::{Nicru, NicruConfig, NicruCredentials};
use zonewright::{
    AddOutcome, Context, ContextOptions, DomainName, Error, ErrorKind, Expect, PendingResolution,
    Provider, RecordData, RecordType, RemoveOutcome, Resolution, RrSet, SetOutcome, Settled,
    StopSignal, Stoppable, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::nicru::{NicruMock, Seed};

use common::stop::fire_on;
use common::{capped_context, dn};

const NAME: &str = "_acme-challenge.example.org";
const REL: &str = "_acme-challenge";
const REC: &str = "rec.example.org";
const REC_REL: &str = "rec";

const ZONES: &str = "/dns-master/zones";
const RECORDS: &str = "/dns-master/services/*/zones/*/records";

fn zone() -> DomainName {
    dn("example.org")
}

async fn setup() -> (NicruMock, Nicru) {
    setup_with(None).await
}

/// [`setup`], with the context's `request_timeout` when one is given.
async fn setup_with(request_timeout: Option<Duration>) -> (NicruMock, Nicru) {
    let seed = Seed::standard();
    let mock = NicruMock::start(seed.clone()).await;
    let mut config = NicruConfig::new(seed.username.clone());
    config.base_url = mock.base_url();
    config.token_url = mock.token_url();
    config.min_request_interval_ms = 0;
    let credentials = NicruCredentials::new(
        SecretString::from(seed.password.clone()),
        SecretString::from(seed.client_id.clone()),
        SecretString::from(seed.client_secret.clone()),
    );
    let ctx = match request_timeout {
        Some(request_timeout) => {
            let mut options = options();
            options.request_timeout = request_timeout;
            Context::new(options).unwrap()
        }
        None => capped_context(1),
    };
    let client = Nicru::new(config, credentials, &ctx).unwrap();
    (mock, client)
}

/// The options of [`context`]: connections to loopback addresses only.
fn options() -> ContextOptions {
    let mut options = ContextOptions::default();
    options.loopback_only = true;
    options
}

fn fail_body(code: &str, text: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<response><status>fail</status><errors>\
         <error code=\"{code}\">{text}</error></errors></response>"
    )
}

/// The published TXT values of [`NAME`], sorted.
fn published_txt(mock: &NicruMock) -> Vec<String> {
    let mut values = mock.control().published_txt(REL);
    values.sort();
    values
}

/// The published A values of [`REC`], sorted.
fn published_a(mock: &NicruMock) -> Vec<String> {
    let mut values: Vec<String> = mock
        .control()
        .published(REC_REL, "A")
        .iter()
        .map(|r| r.strings.concat())
        .collect();
    values.sort();
    values
}

/// Edits (`PUT …/records`, `DELETE …/records/{id}`) among the requests after index `after`.
fn edits_after(mock: &NicruMock, after: usize) -> usize {
    mock.log()
        .entries()
        .iter()
        .skip(after)
        .filter(|e| {
            (e.method == "PUT" && e.path.ends_with("/records"))
                || (e.method == "DELETE" && e.path.contains("/records/"))
        })
        .count()
}

/// After a stop that settled what it staged: no staged changes at the provider, no mark in the
/// context.
async fn settled(label: &str, mock: &NicruMock, client: &Nicru) {
    assert!(!mock.control().has_changes("example.org"), "{label}");
    let state = client.staged_state(&zone()).await.unwrap();
    assert!(!state.staged && state.mark.is_none(), "{label}: {state:?}");
}

/// Judges a stopped or completed nic.ru call: the normal result or `Stopped` without
/// `unsettled`; no edit after the request in flight; the published state before or after, and
/// before when nothing may have been applied; nothing staged and no mark.
async fn judge<T: std::fmt::Debug>(
    label: &str,
    k: Option<usize>,
    result: &Result<T, Error>,
    mock: &NicruMock,
    client: &Nicru,
    published: (&[String], &[String], &[String]),
    completes_from: usize,
) {
    let (held, before, after) = published;
    let case = format!("{label}, stopped at request {k:?}");
    // With an earlier request in flight a safe point follows it: the call must be stopped.
    assert!(
        result.is_err() || k.is_some_and(|k| k >= completes_from),
        "{case}: completed, although the call completes only from request {completes_from}"
    );
    if let Err(e) = result {
        assert_eq!(e.kind(), ErrorKind::Stopped, "{case}: {e:?}");
        assert!(
            matches!(
                e,
                Error::Stopped {
                    unsettled: false,
                    ..
                }
            ),
            "{case}: {e:?}"
        );
        assert_eq!(
            edits_after(mock, k.map_or(0, |k| k + 1)),
            0,
            "{case}: an edit after the stop"
        );
        if !e.maybe_applied() {
            assert_eq!(held, before, "{case}");
        }
        assert!(held == before || held == after, "{case}: {held:?}");
    } else {
        assert_eq!(held, after, "{case}");
    }
    settled(&case, mock, client).await;
}

/// Check the finite bound for the particular TXT operation exercised by this matrix.
fn returned_within_txt_bound(client: &Nicru, operation: zonewright::Operation, started: Instant) {
    let bound = client
        .time_bound(operation, None)
        .after_stop
        .duration()
        .unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed <= bound,
        "{operation}: elapsed {elapsed:?}, bound {bound:?}"
    );
}

/// TXT add and remove: every edit is committed on its own, so a stop leaves the state before,
/// the state after, or (remove of a value two records hold) one of the two deletions published.
#[tokio::test]
async fn nicru_txt_operations_stop_at_every_safe_point_and_leave_nothing_staged() {
    let (zone, name, ours) = (zone(), dn(NAME), Txt::new("ours").unwrap());
    let seed_foreign = |mock: &NicruMock| {
        mock.control()
            .insert_record("example.org", REL, "TXT", "foreign", None);
    };
    // Add: the token, the zone listing, the record listing, the edit, the commit.
    let (mock, client) = setup().await;
    seed_foreign(&mock);
    let before = published_txt(&mock);
    client
        .add_txt_value(&zone, &name, &ours, None)
        .await
        .unwrap();
    let (after, n) = (published_txt(&mock), mock.log().len());
    assert_eq!(n, 5);
    for k in (0..n).map(Some).chain([None]) {
        let (mock, client) = setup().await;
        seed_foreign(&mock);
        let stop = StopSignal::new();
        match k {
            Some(k) => fire_on(mock.faults(), k, &stop),
            None => stop.stop(),
        }
        let started = std::time::Instant::now();
        let result = Stoppable::new(&client, stop)
            .add_txt_value(&zone, &name, &ours, None)
            .await;
        returned_within_txt_bound(&client, zonewright::Operation::AddTxtValue, started);
        // A stop that arrives with the edit or the commit in flight is inside the settling
        // section: the call completes.
        if k.is_some_and(|k| k >= 3) {
            assert_eq!(result.as_ref().unwrap(), &AddOutcome::Appended, "{k:?}");
        }
        let held = published_txt(&mock);
        // The edit (request 3) and its commit are one settling section.
        judge(
            "add",
            k,
            &result,
            &mock,
            &client,
            (&held, &before, &after),
            3,
        )
        .await;
        client
            .add_txt_value(&zone, &name, &ours, None)
            .await
            .unwrap();
        assert_eq!(published_txt(&mock), after);
    }

    // Remove a value two records hold: two edits, each committed.
    let prepare = || async {
        let (mock, client) = setup().await;
        seed_foreign(&mock);
        for _ in 0..2 {
            mock.control()
                .insert_record("example.org", REL, "TXT", "ours", None);
        }
        (mock, client)
    };
    let (mock, client) = prepare().await;
    let before = published_txt(&mock);
    client.remove_txt_value(&zone, &name, &ours).await.unwrap();
    let (after, n) = (published_txt(&mock), mock.log().len());
    let half = vec!["foreign".to_owned(), "ours".to_owned()];
    for k in (0..n).map(Some).chain([None]) {
        let (mock, client) = prepare().await;
        let stop = StopSignal::new();
        match k {
            Some(k) => fire_on(mock.faults(), k, &stop),
            None => stop.stop(),
        }
        let started = std::time::Instant::now();
        let result = Stoppable::new(&client, stop)
            .remove_txt_value(&zone, &name, &ours)
            .await;
        returned_within_txt_bound(&client, zonewright::Operation::RemoveTxtValue, started);
        let held = published_txt(&mock);
        if held == half {
            // The first deletion was committed and the stop came before the second.
            let e = result.as_ref().unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Stopped, "{k:?}");
            assert!(e.maybe_applied(), "{k:?}");
            assert_eq!(edits_after(&mock, k.unwrap() + 1), 0, "{k:?}");
            settled("remove half", &mock, &client).await;
        } else {
            // From the second deletion (request 5) on, the call completes.
            judge(
                "remove",
                k,
                &result,
                &mock,
                &client,
                (&held, &before, &after),
                5,
            )
            .await;
        }
        let repeat = client.remove_txt_value(&zone, &name, &ours).await;
        assert!(
            matches!(
                repeat,
                Ok(RemoveOutcome::RrsetDeleted
                    | RemoveOutcome::Removed
                    | RemoveOutcome::NotPresent)
            ),
            "{repeat:?}"
        );
        assert_eq!(published_txt(&mock), after);
    }
}

fn a_set(values: &[&str]) -> RrSet {
    RrSet::new(
        dn(REC),
        RecordType::A,
        None,
        values
            .iter()
            .map(|v| RecordData::parse(RecordType::A, v).unwrap()),
    )
    .unwrap()
}

/// A record-level replacement of four edits and one commit: a stop between two edits rolls the
/// call's edits back and returns `Stopped` with `maybe_applied` false (design section 3.9, rule
/// 9); a stop with the commit in flight completes the call. Nothing stays staged, no mark stays.
#[tokio::test]
async fn nicru_record_level_stop_rolls_back_its_own_edits() {
    let zone = zone();
    let wanted = a_set(&["192.0.2.3", "192.0.2.4"]);
    let prepare = || async {
        let (mock, client) = setup().await;
        for value in ["192.0.2.1", "192.0.2.2"] {
            mock.control()
                .insert_record("example.org", REC_REL, "A", value, Some("600"));
        }
        (mock, client)
    };
    let (mock, client) = prepare().await;
    let before = published_a(&mock);
    assert_eq!(
        client.set_rrset(&zone, &wanted, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    let (after, n) = (published_a(&mock), mock.log().len());
    // The token, the two listings, two creates, two deletes, the commit.
    assert_eq!(n, 8);
    let mut rolled_back = 0;
    for k in (0..n).map(Some).chain([None]) {
        let (mock, client) = prepare().await;
        let stop = StopSignal::new();
        match k {
            Some(k) => fire_on(mock.faults(), k, &stop),
            None => stop.stop(),
        }
        assert_eq!(
            client
                .time_bound(zonewright::Operation::SetRrset, None)
                .after_stop,
            zonewright::Bound::Unbounded(zonewright::Unbounded::StepsNotCounted),
        );
        let result = Stoppable::new(&client, stop)
            .set_rrset(&zone, &wanted, Expect::Any)
            .await;
        let held = published_a(&mock);
        if let Err(e) = &result {
            // Stopped between two edits: the edits are rolled back, and the call says that
            // it changed nothing.
            if k.is_some_and(|k| (3..7).contains(&k)) {
                assert!(!e.maybe_applied(), "{k:?}: {e:?}");
                assert!(mock.log().count(Some("POST"), "**/rollback") >= 1);
                rolled_back += 1;
            }
        }
        // From the last delete (request 6) on, only the commit follows.
        judge(
            "set_rrset",
            k,
            &result,
            &mock,
            &client,
            (&held, &before, &after),
            6,
        )
        .await;
        client.set_rrset(&zone, &wanted, Expect::Any).await.unwrap();
        assert_eq!(published_a(&mock), after);
    }
    assert_eq!(
        rolled_back, 3,
        "a stop with each of the first three edits in flight"
    );
}

/// With a grace period, a stop whose settling is slower than the grace period leaves the call's
/// edits staged: `Stopped` with `unsettled` true and a mark in the context; nothing is sent
/// after the grace period but the request then in flight. `settle_staged` from the
/// application's journal resolves the zone, and the mark goes with it.
#[tokio::test]
async fn nicru_a_grace_period_cuts_the_settling_and_settle_staged_recovers() {
    let (mock, client) = setup().await;
    let zone = zone();
    mock.control()
        .insert_record("example.org", REC_REL, "A", "192.0.2.1", Some("600"));
    let wanted = a_set(&["192.0.2.1", "192.0.2.2"]);
    let wanted_more = a_set(&["192.0.2.1", "192.0.2.2", "192.0.2.3"]);
    // The stop fires while the first create is in flight (request 4: token, zones, records,
    // create); the call stops before the second, and its rollback starts with a listing of
    // the zones that answers after the grace period.
    let stop = StopSignal::new().with_grace(Duration::from_millis(200));
    fire_on(mock.faults(), 3, &stop);
    mock.faults().push(
        Fault::on("GET", ZONES)
            .delay(Duration::from_millis(800))
            .pass(),
    );
    let result = Stoppable::new(&client, stop)
        .set_rrset(&zone, &wanted_more, Expect::Any)
        .await;
    let e = result.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Stopped, "{e:?}");
    assert!(
        matches!(
            e,
            Error::Stopped {
                unsettled: true,
                ..
            }
        ),
        "{e:?}"
    );
    assert!(e.maybe_applied());
    assert!(e.detail().unwrap().as_str().contains("grace period"), "{e}");
    // The listing in flight ran to its end; nothing was sent after it.
    let log = mock.log();
    assert_eq!(log.count(Some("POST"), "**/rollback"), 0);
    assert_eq!(log.count(Some("POST"), "**/commit"), 0);
    assert_eq!(log.count(Some("PUT"), RECORDS), 1);
    assert!(mock.control().has_changes("example.org"));
    let state = client.staged_state(&zone).await.unwrap();
    assert!(state.staged);
    let mark = state.mark.unwrap();
    assert_eq!(mark.pending, PendingResolution::Rollback);
    // In this process the zone is refused until it is settled.
    let refused = client.set_rrset(&zone, &wanted, Expect::Any).await;
    assert_eq!(refused.unwrap_err().kind(), ErrorKind::Rejected);
    // The application's journal says the write did not finish: roll it back.
    assert_eq!(
        client
            .settle_staged(&zone, Resolution::Rollback)
            .await
            .unwrap(),
        Settled::RolledBack
    );
    settled("after settle_staged", &mock, &client).await;
    assert_eq!(published_a(&mock), ["192.0.2.1"]);
    client.set_rrset(&zone, &wanted, Expect::Any).await.unwrap();
    assert_eq!(published_a(&mock), ["192.0.2.1", "192.0.2.2"]);
}

/// Without a stop: an error after a rollback that discarded every edit of the call says that
/// the call changed nothing (the maintainer's decision of 2026-12-08; 0.4.0 said `true`).
#[tokio::test]
async fn nicru_an_error_after_the_rollback_of_the_calls_own_edits_applied_nothing() {
    let (mock, client) = setup().await;
    let zone = zone();
    mock.control()
        .insert_record("example.org", REC_REL, "A", "192.0.2.1", Some("600"));
    // The first create is staged; the second is refused by the provider.
    mock.faults().push(
        Fault::on("PUT", RECORDS)
            .skip(1)
            .respond(409, fail_body("4033", "refused for the test")),
    );
    let e = client
        .set_rrset(&zone, &a_set(&["192.0.2.2", "192.0.2.3"]), Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!(mock.log().count(Some("POST"), "**/rollback"), 1);
    settled("after the rollback", &mock, &client).await;
    assert_eq!(published_a(&mock), ["192.0.2.1"]);

    // An edit of unknown outcome before the rollback keeps the flag set.
    mock.faults()
        .push(Fault::on("PUT", RECORDS).skip(1).status(502));
    let e = client
        .set_rrset(&zone, &a_set(&["192.0.2.2", "192.0.2.3"]), Expect::Any)
        .await
        .unwrap_err();
    assert!(e.maybe_applied(), "{e:?}");
}

/// A stop before the settling of what an earlier operation left staged: the leftover stays
/// under its confirmed mark, nothing is committed, and the next operation without a stop
/// commits it.
#[tokio::test]
async fn nicru_a_stop_before_the_leftover_settle_leaves_the_leftover_to_the_next_operation() {
    let (mock, client) = setup().await;
    let (zone, name) = (zone(), dn(NAME));
    // Three commits answered 503: the edit stays staged under a confirmed mark.
    mock.faults()
        .push(Fault::on("POST", "**/commit").times(3).status(503));
    let e = client
        .add_txt_value(&zone, &name, &Txt::new("first").unwrap(), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient);
    let mark = client.staged_state(&zone).await.unwrap().mark.unwrap();
    assert!(mark.confirmed);
    assert_eq!(mark.pending, PendingResolution::Commit);
    let commits = mock.log().count(Some("POST"), "**/commit");

    // The next operation is stopped while its zone listing is in flight.
    let stop = StopSignal::new();
    let k = mock.log().len();
    fire_on(mock.faults(), 0, &stop);
    let e = Stoppable::new(&client, stop)
        .add_txt_value(&zone, &name, &Txt::new("second").unwrap(), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Stopped);
    assert!(!e.maybe_applied());
    assert_eq!(mock.log().len(), k + 1);
    assert_eq!(mock.log().count(Some("POST"), "**/commit"), commits);
    let state = client.staged_state(&zone).await.unwrap();
    assert!(state.staged && state.mark.is_some_and(|m| m.confirmed));

    // Without a stop the leftover is committed first.
    client
        .add_txt_value(&zone, &name, &Txt::new("second").unwrap(), None)
        .await
        .unwrap();
    assert_eq!(published_txt(&mock), ["first", "second"]);
    settled("at the end", &mock, &client).await;
}

/// A slow token exchange of another call: two attempts answered 503 after 900 ms, the third
/// answered after 900 ms.
fn slow_token(mock: &NicruMock) {
    mock.faults().push(
        Fault::on("POST", "/oauth/token")
            .times(2)
            .delay(Duration::from_millis(900))
            .status(503),
    );
    mock.faults().push(
        Fault::on("POST", "/oauth/token")
            .delay(Duration::from_millis(900))
            .pass(),
    );
}

/// A stopped call does not wait for another call's token exchange (the review of 2026-12-08,
/// M1): a `check` queued behind another call's renewal returns within the stop plus one
/// attempt, and so does a write whose edit was answered with a rejected token while another
/// call renews, with a grace period of zero.
#[tokio::test]
async fn nicru_a_stopped_call_does_not_wait_for_another_calls_token_exchange() {
    let t = Duration::from_millis(1000);
    let (mock, client) = setup_with(Some(t)).await;
    let zone = zone();
    slow_token(&mock);
    let stop = StopSignal::new();
    let started = Instant::now();
    let fire_at = Duration::from_millis(300);
    let other = async { client.check([&zone]).await };
    let stopped = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let result = Stoppable::new(&client, stop.clone()).check([&zone]).await;
        (result, started.elapsed())
    };
    let fire = async {
        tokio::time::sleep(fire_at).await;
        stop.stop();
    };
    let (other, (result, returned), ()) = tokio::join!(other, stopped, fire);
    other.unwrap();
    assert_eq!(result.unwrap_err().kind(), ErrorKind::Stopped);
    // The bound is 1.3 s; the other call's exchange takes 2.7 s and more.
    assert!(returned < Duration::from_millis(2500), "{returned:?}");

    // A write in flight answered 401 with error 4097 while another call renews the token.
    let t = Duration::from_millis(1500);
    let (mock, client) = setup_with(Some(t)).await;
    let name = dn(NAME);
    client.list_zones().await.unwrap();
    mock.faults().push(
        Fault::on("PUT", RECORDS)
            .delay(Duration::from_millis(1000))
            .respond(401, fail_body("4097", "Access token expired or not found")),
    );
    slow_token(&mock);
    let stop = StopSignal::new().with_grace(Duration::ZERO);
    let started = Instant::now();
    let stopped = async {
        let result = Stoppable::new(&client, stop.clone())
            .add_txt_value(&zone, &name, &Txt::new("ours").unwrap(), None)
            .await;
        (result, started.elapsed())
    };
    let other = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        client.check([&zone]).await
    };
    let fire = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        stop.stop();
    };
    let ((result, returned), other, ()) = tokio::join!(stopped, other, fire);
    other.unwrap();
    assert!(result.is_err(), "{result:?}");
    // The bound is 2.0 s: the edit in flight, then nothing.
    assert!(returned < Duration::from_millis(3200), "{returned:?}");
    // The edit was refused: nothing staged, no mark.
    settled("after the rejected token", &mock, &client).await;
}

/// A foreign writer commits the zone, publishing the call's first create, and stages an edit
/// of its own while the call's second create is in flight; the stop fires then. The call rolls
/// back what is staged, and says `maybe_applied: true`: the published zone is not the one it
/// read (the review of 2026-12-08, S2).
#[tokio::test]
async fn nicru_a_foreign_commit_between_the_edits_keeps_maybe_applied() {
    let (mock, client) = setup().await;
    let zone = zone();
    for value in ["192.0.2.1", "192.0.2.2"] {
        mock.control()
            .insert_record("example.org", REC_REL, "A", value, Some("600"));
    }
    let stop = StopSignal::new();
    let (fire, control) = (stop.clone(), Arc::new(mock.control().clone()));
    mock.faults().push(
        Fault::on("PUT", RECORDS)
            .skip(1)
            .run(move || {
                control.commit("example.org");
                control.stage_record("example.org", "other", "TXT", "foreign", None);
                fire.stop();
            })
            .pass(),
    );
    let e = Stoppable::new(&client, stop)
        .set_rrset(&zone, &a_set(&["192.0.2.3", "192.0.2.4"]), Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Stopped);
    assert!(published_a(&mock).contains(&"192.0.2.3".to_owned()));
    assert!(e.maybe_applied(), "{e:?}");
}

/// A record-level write leaves a confirmed `Rollback` mark; `settle_staged(Commit)` then fails
/// after an attempt of unknown outcome, and another writer stages an edit. The mark no longer
/// stands for what is staged: it is unconfirmed, and the next operation refuses the zone
/// instead of rolling the other writer's edit back (the review of 2026-12-08, S1).
#[tokio::test]
async fn nicru_a_failed_settle_staged_leaves_no_mark_that_discards_a_foreign_edit() {
    let (mock, client) = setup().await;
    let zone = zone();
    mock.control()
        .insert_record("example.org", REC_REL, "A", "192.0.2.1", Some("600"));
    mock.faults().push(
        Fault::on("PUT", RECORDS)
            .skip(1)
            .respond(409, fail_body("4033", "refused for the test")),
    );
    mock.faults()
        .push(Fault::on("POST", "**/rollback").times(3).status(429));
    client
        .set_rrset(&zone, &a_set(&["192.0.2.2", "192.0.2.3"]), Expect::Any)
        .await
        .unwrap_err();
    let mark = client.staged_state(&zone).await.unwrap().mark.unwrap();
    assert!(mark.confirmed && !mark.unsure, "{mark:?}");

    let control = Arc::new(mock.control().clone());
    let stager = Arc::clone(&control);
    mock.faults().push(
        Fault::on("POST", "**/commit")
            .run(move || control.commit("example.org"))
            .status(502),
    );
    mock.faults().push(
        Fault::on("POST", "**/commit")
            .run(move || {
                stager.stage_record("example.org", "other", "TXT", "foreign", None);
            })
            .status(429),
    );
    mock.faults()
        .push(Fault::on("POST", "**/commit").status(429));
    assert!(
        client
            .settle_staged(&zone, Resolution::Commit)
            .await
            .is_err()
    );
    let state = client.staged_state(&zone).await.unwrap();
    assert!(state.staged);
    assert!(state.mark.is_some_and(|m| !m.confirmed), "{state:?}");

    let rollbacks = mock.log().count(Some("POST"), "**/rollback");
    let next = client
        .add_txt_value(&zone, &dn(NAME), &Txt::new("next").unwrap(), None)
        .await
        .unwrap_err();
    assert_eq!(
        next.rejection(),
        Some(zonewright::Rejection::OwnStagedChangesUnknown)
    );
    assert_eq!(mock.log().count(Some("POST"), "**/rollback"), rollbacks);
    assert_eq!(mock.control().staged_txt("other"), ["foreign"]);
}

/// A CNAME replaced at nic.ru (delete, then create) under a grace period of zero, stopped while
/// the delete is in flight: the create is staged all the same, the commit is cut by the grace
/// period, the call says `unsettled`, and nothing was published: the name keeps its CNAME, and
/// `settle_staged` publishes the replacement (the review of 2026-12-08, M2).
#[tokio::test]
async fn nicru_a_cname_replacement_cut_by_the_grace_period_is_unsettled_not_lost() {
    let (mock, client) = setup().await;
    let zone = zone();
    mock.control()
        .insert_record("example.org", "alias", "CNAME", "old.example.net.", None);
    let stop = StopSignal::new().with_grace(Duration::ZERO);
    let fire = stop.clone();
    mock.faults().push(
        Fault::on("DELETE", "/dns-master/services/*/zones/*/records/*")
            .run(move || fire.stop())
            .pass(),
    );
    let wanted = RrSet::new(
        dn("alias.example.org"),
        RecordType::CNAME,
        None,
        [RecordData::parse(RecordType::CNAME, "new.example.net.").unwrap()],
    )
    .unwrap();
    let e = Stoppable::new(&client, stop)
        .set_rrset(&zone, &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            Error::Stopped {
                unsettled: true,
                ..
            }
        ),
        "{e:?}"
    );
    assert_eq!(
        mock.log().count(Some("PUT"), RECORDS),
        1,
        "the create was staged"
    );
    let published = |mock: &NicruMock| -> Vec<String> {
        mock.control()
            .published("alias", "CNAME")
            .iter()
            .map(|r| r.strings.concat())
            .collect()
    };
    assert_eq!(published(&mock), ["old.example.net."]);
    assert_eq!(
        client
            .settle_staged(&zone, Resolution::Commit)
            .await
            .unwrap(),
        Settled::Committed
    );
    assert_eq!(published(&mock), ["new.example.net."]);
}

/// A grace period that ends the settling of an earlier operation's leftovers before the first
/// commit attempt was sent leaves the leftover's confirmed mark as it was: the zone stays
/// settleable, the call is not `unsettled`, and the next operation commits the leftover (the
/// review of 2026-12-08, N3).
#[tokio::test]
async fn nicru_a_grace_cut_before_the_leftover_commit_keeps_its_mark() {
    let seed = Seed::standard();
    let mock = NicruMock::start(seed.clone()).await;
    let ctx = capped_context(1);
    let client_with_pacing = |ms: u64| {
        let mut config = NicruConfig::new(seed.username.clone());
        config.base_url = mock.base_url();
        config.token_url = mock.token_url();
        config.min_request_interval_ms = ms;
        Nicru::new(
            config,
            NicruCredentials::new(
                SecretString::from(seed.password.clone()),
                SecretString::from(seed.client_id.clone()),
                SecretString::from(seed.client_secret.clone()),
            ),
            &ctx,
        )
        .unwrap()
    };
    let (zone, name) = (zone(), dn(NAME));
    // A leftover under a confirmed `Commit` mark, made by a client without pacing.
    let quick = client_with_pacing(0);
    mock.faults()
        .push(Fault::on("POST", "**/commit").times(3).status(429));
    quick
        .add_txt_value(&zone, &name, &Txt::new("left").unwrap(), None)
        .await
        .unwrap_err();
    let mark = quick.staged_state(&zone).await.unwrap().mark.unwrap();
    assert!(mark.confirmed);
    // A client of the same context with a pacing of a second: the leftover commit waits at the
    // pacing gate, and the stop with a grace period of zero fires while it waits.
    let paced = client_with_pacing(1000);
    let stop = StopSignal::new().with_grace(Duration::ZERO);
    let fire = stop.clone();
    mock.faults().push(
        Fault::on("GET", "/dns-master/zones")
            .run(move || {
                let fire = fire.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(500));
                    fire.stop();
                });
            })
            .pass(),
    );
    let commits = mock.log().count(Some("POST"), "**/commit");
    let e = Stoppable::new(&paced, stop)
        .add_txt_value(&zone, &name, &Txt::new("ours").unwrap(), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Stopped, "{e:?}");
    assert!(
        !matches!(
            e,
            Error::Stopped {
                unsettled: true,
                ..
            }
        ),
        "{e:?}"
    );
    assert_eq!(mock.log().count(Some("POST"), "**/commit"), commits);
    let after = quick.staged_state(&zone).await.unwrap().mark.unwrap();
    assert_eq!(after, mark);
    quick
        .add_txt_value(&zone, &name, &Txt::new("ours").unwrap(), None)
        .await
        .unwrap();
    assert_eq!(published_txt(&mock), ["left", "ours"]);
}
