//! A cooperative stop against the Timeweb Cloud mock (design section 3.9), as a per-record client:
//! for add and remove of a TXT value, `set_rrset` of a two-member set and the replacement of a
//! CNAME, the stop is fired while each request of the call is in flight, and before the call. The
//! result, the requests that followed and the zone are judged (`common::stop::judge`): the result
//! is the normal one or `Error::Stopped`, no request follows the one in flight, `maybe_applied`
//! false means the zone is as before, and the zone holds a state the call without a stop passes
//! through (for the CNAME only the state before or after: the replacement is a settling section).
//! A foreign value is never lost, and a repeat without the stop converges. The create at a new
//! subdomain and its grace period are in `stop.rs`.
//!
//! The states a call passes through are recorded by a hook that runs when each request arrives,
//! before the mock answers it: the zone before every request, and after the last one.
#![cfg(feature = "timeweb_cloud")]
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use secrecy::SecretString;
use zonewright::providers::timeweb_cloud::{
    TimewebCloud, TimewebCloudConfig, TimewebCloudCredentials,
};
use zonewright::{
    Error, Expect, Provider, RecordData, RecordType, RrSet, RrsetTtl, StopCause, StopSignal,
    Stoppable, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::timeweb_cloud::{Seed, TimewebCloudMock};

use common::stop::{Allowed, completes_from, judge};
use common::{capped_context, dn};

const ZONE: &str = "example.org";
const NAME: &str = "_acme-challenge.example.org";
const REC: &str = "rec.example.org";
const ALIAS: &str = "alias.example.org";
/// The delete of a record, a `v2` path.
const RECORD: &str = "/api/v2/domains/*/dns-records/*";

/// The zone as lines of text, sorted: one per record, without identifiers.
type State = Vec<String>;

/// The states a call passed through, recorded as its requests arrived.
type Passed = Arc<Mutex<Vec<State>>>;

/// Reads the zone of `mock`.
fn state(mock: &TimewebCloudMock) -> State {
    let mut lines: State = mock
        .control()
        .records()
        .into_iter()
        .map(|r| {
            format!(
                "{} {} {} {:?} {}",
                r.domain, r.subdomain, r.rtype, r.ttl, r.value
            )
        })
        .collect();
    lines.sort();
    lines
}

/// The operation of a case.
enum Call {
    /// `add_txt_value` of `ours` at [`NAME`].
    Add,
    /// `remove_txt_value` of `ours` at [`NAME`].
    Remove,
    /// `set_rrset` of the set, without a precondition.
    Set(RrSet),
}

impl Call {
    async fn run(&self, client: &impl Provider) -> Result<(), Error> {
        let (zone, name, ours) = (dn(ZONE), dn(NAME), Txt::new("ours").unwrap());
        match self {
            Call::Add => client
                .add_txt_value(&zone, &name, &ours, None)
                .await
                .map(drop),
            Call::Remove => client.remove_txt_value(&zone, &name, &ours).await.map(drop),
            Call::Set(rrset) => client.set_rrset(&zone, rrset, Expect::Any).await.map(drop),
        }
    }

    fn singleton(&self) -> bool {
        matches!(self, Call::Set(rrset) if rrset.rtype() == RecordType::CNAME)
    }
}

fn rrset(name: &str, rtype: RecordType, ttl: u32, texts: &[&str]) -> RrSet {
    RrSet::new(
        dn(name),
        rtype,
        Some(RrsetTtl::from_secs(ttl).unwrap()),
        texts.iter().map(|t| RecordData::parse(rtype, t).unwrap()),
    )
    .unwrap()
}

/// A mock seeded with the TXT `values` at [`NAME`] (a foreign one among them), a two-member A
/// set at [`REC`] and the CNAMEs `cnames` at [`ALIAS`], and a client pointed at it.
async fn prepare(values: &[&str], cnames: &[&str]) -> (TimewebCloudMock, TimewebCloud) {
    let mock = TimewebCloudMock::start(Seed::standard()).await;
    let mut config = TimewebCloudConfig::default();
    config.base_url = mock.base_url();
    config.min_request_interval_ms = 0;
    let client = TimewebCloud::new(
        config,
        TimewebCloudCredentials::new(SecretString::from("test-only-token")),
        &capped_context(1),
    )
    .unwrap();
    let control = mock.control();
    for value in values {
        control.insert_record(ZONE, NAME, "TXT", value, Some(600));
    }
    for value in ["192.0.2.1", "192.0.2.2"] {
        control.insert_record(ZONE, REC, "A", value, Some(300));
    }
    for value in cnames {
        control.insert_record(ZONE, ALIAS, "CNAME", value, Some(300));
    }
    (mock, client)
}

/// What every request the mock receives runs: it records the state the request found (once a
/// recorder is set) and fires the stop when request number `fire_at + 1` arrives.
#[derive(Clone)]
struct Probe {
    seen: Arc<AtomicUsize>,
    fire_at: Option<usize>,
    stop: StopSignal,
    passed: Option<(Passed, Arc<TimewebCloudMock>)>,
}

impl Probe {
    fn fault(self) -> Fault {
        Fault::any().always().run(move || {
            if let Some((passed, mock)) = &self.passed {
                passed.lock().unwrap().push(state(mock));
            }
            let n = self.seen.fetch_add(1, Ordering::SeqCst);
            if Some(n) == self.fire_at {
                self.stop.stop();
            }
        })
    }
}

fn keeps_foreign(state: &State) -> bool {
    state.iter().any(|line| line.contains("foreign"))
}

/// Runs `call` once without a stop, recording the states it passes through, then once per
/// request with the stop fired while that request is in flight, and once stopped before it
/// starts, each against a fresh mock seeded with `values` and `cnames`.
async fn every_safe_point(label: &str, call: &Call, values: &[&str], cnames: &[&str]) {
    let (mock, client) = prepare(values, cnames).await;
    let mock = Arc::new(mock);
    let before = state(&mock);
    let passed: Passed = Arc::default();
    let probe = Probe {
        seen: Arc::default(),
        fire_at: None,
        stop: StopSignal::new(),
        passed: Some((passed.clone(), mock.clone())),
    };
    mock.faults().push(probe.fault());
    call.run(&client)
        .await
        .unwrap_or_else(|e| panic!("{label}, without a stop: {e:?}"));
    mock.faults().clear();
    let after = state(&mock);
    let n = mock.log().len();
    assert_ne!(before, after, "{label}: the call changes nothing");
    assert!(keeps_foreign(&before) && keeps_foreign(&after), "{label}");
    let prefixes = if call.singleton() {
        Vec::new()
    } else {
        passed.lock().unwrap().clone()
    };
    let allowed = Allowed {
        before: &before,
        after: &after,
        prefixes: &prefixes,
        // The writes of a singleton replacement are one settling section: from its first write
        // on, the call completes.
        completes_from: if call.singleton() {
            let log = mock.log().entries();
            log.iter()
                .position(|e| e.method != "GET")
                .unwrap_or(log.len())
        } else {
            completes_from(&mock.log().entries())
        },
    };
    let mut stopped = 0;
    for k in (0..n).map(Some).chain([None]) {
        let (mock, client) = prepare(values, cnames).await;
        let stop = StopSignal::new();
        let probe = Probe {
            seen: Arc::default(),
            fire_at: k,
            stop: stop.clone(),
            passed: None,
        };
        mock.faults().push(probe.fault());
        if k.is_none() {
            stop.stop();
        }
        let started = std::time::Instant::now();
        let result = call.run(&Stoppable::new(&client, stop)).await;
        crate::common::stop::returned_within("stop_timeweb_cloud.rs", k, &client, None, started);
        let held = state(&mock);
        if judge(label, k, &result, mock.log().len(), &held, &allowed) {
            stopped += 1;
        }
        assert!(keeps_foreign(&held), "{label}, stopped at {k:?}: {held:?}");
        mock.faults().clear();
        call.run(&client)
            .await
            .unwrap_or_else(|e| panic!("{label}, stopped at {k:?}, the repeat: {e:?}"));
        assert_eq!(state(&mock), after, "{label}, stopped at {k:?}: the repeat");
    }
    // At least the stop before the call and the stop in the first request.
    assert!(stopped >= 2, "{label}: {stopped}");
}

#[tokio::test]
async fn timeweb_cloud_stops_at_every_safe_point() {
    every_safe_point(
        "timeweb_cloud add",
        &Call::Add,
        &["foreign"],
        &["old.example.net"],
    )
    .await;
    // A value two records hold: a stop between the two deletes.
    every_safe_point(
        "timeweb_cloud remove",
        &Call::Remove,
        &["foreign", "ours", "ours"],
        &["old.example.net"],
    )
    .await;
    every_safe_point(
        "timeweb_cloud set",
        &Call::Set(rrset(REC, RecordType::A, 300, &["192.0.2.3", "192.0.2.4"])),
        &["foreign"],
        &["old.example.net"],
    )
    .await;
    let cname = || Call::Set(rrset(ALIAS, RecordType::CNAME, 300, &["new.example.net."]));
    // One record: replaced by one update in place.
    every_safe_point(
        "timeweb_cloud cname",
        &cname(),
        &["foreign"],
        &["old.example.net"],
    )
    .await;
    // Two records of the singleton type: the surplus is deleted, then the other one updated.
    every_safe_point(
        "timeweb_cloud cname of two records",
        &cname(),
        &["foreign"],
        &["old.example.net", "other.example.net"],
    )
    .await;
}

/// A CNAME replacement that deletes a surplus record and then updates the other: once the
/// delete is sent, the update follows even after the grace period of the stop has passed
/// (design section 3.9, rule 6), so the name never stays without its CNAME.
#[tokio::test]
async fn timeweb_cloud_a_cname_replacement_is_not_cut_once_its_delete_is_sent() {
    let (mock, client) = prepare(&["foreign"], &["old.example.net", "other.example.net"]).await;
    // The stop fires when the delete arrives at the mock, so it lands on the delete however
    // long the reads before it take; the grace period of 100 ms ends before the delete is
    // answered 800 ms later. The predicate is the fault's first step on a request: it runs on
    // arrival, before the delay.
    let stop = StopSignal::new().with_grace(Duration::from_millis(100));
    let fire = stop.clone();
    mock.faults().push(
        Fault::on("DELETE", RECORD)
            .when(move |_| {
                fire.stop();
                true
            })
            .delay(Duration::from_millis(800)),
    );
    let result = Stoppable::new(&client, stop.clone())
        .set_rrset(
            &dn(ZONE),
            &rrset(ALIAS, RecordType::CNAME, 300, &["new.example.net."]),
            Expect::Any,
        )
        .await;
    let cnames: Vec<String> = mock
        .control()
        .records_at(ALIAS, "CNAME")
        .into_iter()
        .map(|r| r.value)
        .collect();
    assert_eq!(cnames.len(), 1, "{result:?}: {cnames:?}");
    assert!(cnames[0].starts_with("new.example.net"), "{cnames:?}");
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1);
    assert!(stop.is_stopped(), "the delete never arrived: {result:?}");
    if let Err(e) = &result {
        assert_eq!(e.stop_cause(), Some(StopCause::Signal), "{e:?}");
        assert!(e.maybe_applied(), "{e:?}");
    }
}
