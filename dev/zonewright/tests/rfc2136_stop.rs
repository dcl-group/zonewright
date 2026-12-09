//! A cooperative stop at the RFC 2136 client (design section 3.9), whose DNS transport is its
//! own: the stop fired while each message of an operation is in flight (a hook of the mock,
//! `Fault::run`), judged as for the HTTP clients (`common::stop::judge`), a repeat without the
//! stop converging; a stop during the back-off before a repeat; a query and a zone transfer
//! abandoned in flight; and an update in flight that is never abandoned.
#![cfg(feature = "rfc2136")]
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::time::{Duration, Instant};

use base64::Engine as _;
use secrecy::SecretString;
use zonewright::providers::rfc2136::{Rfc2136, Rfc2136Config, Rfc2136Credentials};
use zonewright::{
    AddOutcome, DomainName, Error, ErrorKind, Expect, Provider, RecordData, RecordType,
    RemoveOutcome, RrSet, RrsetTtl, SetOutcome, SoaFields, StopCause, StopSignal, Stoppable, Txt,
};
use zonewright_mock::rfc2136::{
    MockRecord, Op, Rfc2136Mock, SERVFAIL, STANDARD_SECRET, Seed, TYPE_A, TYPE_NS, TYPE_SOA,
};

use common::echo::LogCapture;
use common::stop::{Allowed, judge, with_rising_deadline};
use common::{capped_context, dn};

const NAME: &str = "_acme-challenge.example.org";
const NAME_DOT: &str = "_acme-challenge.example.org.";
const HOST: &str = "host.example.org";
const HOST_DOT: &str = "host.example.org.";
const KEY: &str = "zw-test-key";

fn zone() -> DomainName {
    dn("example.org")
}

async fn setup() -> (Rfc2136Mock, Rfc2136) {
    let mock = Rfc2136Mock::start(Seed::standard()).await;
    let credentials = Rfc2136Credentials::new(SecretString::from(
        base64::engine::general_purpose::STANDARD.encode(STANDARD_SECRET),
    ));
    let client = Rfc2136::new(
        Rfc2136Config::new(mock.server(), KEY.to_owned()),
        credentials,
        &capped_context(1),
    )
    .unwrap();
    mock.control().add_txt(NAME_DOT, "foreign", 600);
    (mock, client)
}

fn a_record(text: &str) -> MockRecord {
    MockRecord {
        name: HOST_DOT.to_owned(),
        rtype: TYPE_A,
        ttl: 300,
        rdata: RecordData::parse(RecordType::A, text)
            .unwrap()
            .to_wire(RecordType::A)
            .unwrap(),
    }
}

/// Has the mock fire `stop` when message number `k + 1` arrives, while it is in flight.
fn fire_on(mock: &Rfc2136Mock, k: usize, stop: &StopSignal) {
    use zonewright_mock::rfc2136::Fault;
    if k > 0 {
        mock.control().push(Fault::any().times(k));
    }
    let stop = stop.clone();
    mock.control().push(Fault::any().run(move || stop.stop()));
}

/// What the zone holds at the two names the tests write: the TXT values at `NAME` and the A
/// records at `HOST`, each sorted.
fn held(mock: &Rfc2136Mock) -> (Vec<String>, Vec<Vec<u8>>) {
    let txt = mock.control().txt(NAME_DOT);
    let mut a: Vec<Vec<u8>> = mock
        .control()
        .records_of(HOST_DOT, TYPE_A)
        .into_iter()
        .map(|r| r.rdata)
        .collect();
    a.sort();
    (txt, a)
}

fn requests(mock: &Rfc2136Mock) -> usize {
    mock.control().calls().len()
}

#[derive(Clone, Copy, Debug)]
enum Call {
    Add,
    Remove,
    Set,
}

fn two_members() -> RrSet {
    RrSet::new(
        dn(HOST),
        RecordType::A,
        Some(RrsetTtl::from_secs(300).unwrap()),
        ["192.0.2.10", "192.0.2.11"].map(|t| RecordData::parse(RecordType::A, t).unwrap()),
    )
    .unwrap()
}

async fn prepare(call: Call) -> (Rfc2136Mock, Rfc2136) {
    let (mock, client) = setup().await;
    match call {
        Call::Add => {}
        Call::Remove => mock.control().add_txt(NAME_DOT, "ours", 600),
        Call::Set => mock.control().add_record(a_record("192.0.2.1")),
    }
    (mock, client)
}

/// Runs `call` through `client` and reduces its result to whether it succeeded.
async fn run(call: Call, client: &impl Provider) -> Result<(), Error> {
    let ours = Txt::new("ours").unwrap();
    match call {
        Call::Add => client
            .add_txt_value(&zone(), &dn(NAME), &ours, None)
            .await
            .map(|outcome| {
                assert!(matches!(
                    outcome,
                    AddOutcome::Appended | AddOutcome::Created | AddOutcome::AlreadyPresent
                ));
            }),
        Call::Remove => client
            .remove_txt_value(&zone(), &dn(NAME), &ours)
            .await
            .map(|outcome| {
                assert!(matches!(
                    outcome,
                    RemoveOutcome::Removed | RemoveOutcome::NotPresent
                ));
            }),
        Call::Set => client
            .set_rrset(&zone(), &two_members(), Expect::Any)
            .await
            .map(|outcome| {
                assert!(matches!(
                    outcome,
                    SetOutcome::Replaced | SetOutcome::Created | SetOutcome::Unchanged
                ));
            }),
    }
}

/// Add and remove of a TXT value (a query, the probe of what it found, then one update) and the
/// replacement of an A RRset by a two-member set (a query, the probe, then one conditional
/// update): a stop with each message in flight is judged, the foreign value stays, and a
/// repeat converges. The query and the probe are cut in flight; the update is not.
#[tokio::test]
async fn rfc2136_stops_at_every_safe_point() {
    for call in [Call::Add, Call::Remove, Call::Set] {
        let label = format!("rfc2136 {call:?}");
        let (mock, client) = prepare(call).await;
        let before = held(&mock);
        run(call, &client).await.unwrap();
        let (after, n) = (held(&mock), requests(&mock));
        // The query finds records (the foreign value, our value, the A set), so the client asks
        // whether the name holds them or a wildcard answered (an UPDATE of prerequisites only,
        // which changes nothing and is cut as a read), then sends the update.
        assert_eq!(n, 3, "{label}: a query, the probe and an update");
        let allowed = Allowed {
            before: &before,
            after: &after,
            prefixes: &[],
            // The update, the last message, completes the call when the stop fires with it in
            // flight.
            completes_from: n - 1,
        };
        let mut completed = 0;
        for k in (0..n).map(Some).chain([None]) {
            let (mock, client) = prepare(call).await;
            let stop = StopSignal::new();
            match k {
                Some(k) => fire_on(&mock, k, &stop),
                None => stop.stop(),
            }
            let started = std::time::Instant::now();
            let result = run(call, &Stoppable::new(&client, stop)).await;
            crate::common::stop::returned_within("rfc2136_stop.rs", k, &client, None, started);
            let stopped = judge(&label, k, &result, requests(&mock), &held(&mock), &allowed);
            if !stopped {
                completed += 1;
            }
            assert!(held(&mock).0.contains(&"foreign".to_owned()), "{label}");
            run(call, &client).await.unwrap();
            assert_eq!(held(&mock), after, "{label}: the repeat, stopped at {k:?}");
        }
        // The update in flight is not abandoned: its answer decides the result.
        assert_eq!(completed, 1, "{label}");
    }
}

/// The SOA and the NS rrset at the apex, as the mock holds them.
fn apex_held(mock: &Rfc2136Mock) -> Vec<(u16, Vec<u8>)> {
    let mut held: Vec<(u16, Vec<u8>)> = [TYPE_SOA, TYPE_NS]
        .into_iter()
        .flat_map(|rtype| mock.control().records_of("example.org.", rtype))
        .map(|r| (r.rtype, r.rdata))
        .collect();
    held.sort();
    held
}

/// A record at the apex of the zone.
fn apex_record(rtype: RecordType, text: &str) -> MockRecord {
    MockRecord {
        name: "example.org.".to_owned(),
        rtype: rtype.code().unwrap(),
        ttl: 3600,
        rdata: RecordData::parse(rtype, text)
            .unwrap()
            .to_wire(rtype)
            .unwrap(),
    }
}

/// An apex write: an update of the SOA, or the NS rrset at the apex replaced by the second set
/// under `Expect::Matches` of the first.
enum Apex {
    Soa(SoaFields),
    Ns(RrSet, RrSet),
}

/// Runs `op`. A repeat of the NS replacement that finds the new set already written converges:
/// the precondition no longer holds, and the set read is the one asked for.
async fn apex(client: &impl Provider, op: &Apex) -> Result<(), Error> {
    match op {
        Apex::Soa(update) => client.update_soa(&zone(), update).await.map(drop),
        Apex::Ns(from, to) => match client.set_rrset(&zone(), to, Expect::Matches(from)).await {
            Err(e) if e.kind() == ErrorKind::PreconditionFailed => {
                let read = client.get_rrset(&zone(), &zone(), RecordType::NS).await?;
                if read.is_some_and(|read| read.same_records(to)) {
                    Ok(())
                } else {
                    Err(e)
                }
            }
            result => result.map(drop),
        },
    }
}

/// A mock whose zone holds an SOA and two NS records at its apex. `replaced`: the SOA was then
/// replaced by an UPDATE, so that the mock, as PowerDNS 4.9.20, fails the next value prerequisite
/// on it (`Control::lenient_soa_prerequisite`), and the requests are forgotten.
async fn apex_setup(replaced: bool) -> (Rfc2136Mock, Rfc2136) {
    let (mock, client) = setup().await;
    mock.control().add_record(apex_record(
        RecordType::SOA,
        "ns1.example.org. admin.example.org. 2026120901 7200 3600 1209600 300",
    ));
    for target in ["ns1.example.org.", "ns2.example.net."] {
        mock.control()
            .add_record(apex_record(RecordType::NS, target));
    }
    if replaced {
        let retry = SoaFields {
            retry: Some(1800),
            ..SoaFields::default()
        };
        client.update_soa(&zone(), &retry).await.unwrap();
        mock.control().clear_calls();
    }
    (mock, client)
}

/// An update of the SOA (a query, one conditional UPDATE, the query after it), the same after an
/// SOA replacement at a server that then fails the prerequisite (a query, the UPDATE answered
/// NXRRSET, a query, the UPDATE without the prerequisite, the query after it), and a replacement
/// of the apex NS rrset (a query, one conditional UPDATE that adds before it deletes): a stop
/// with each message in flight leaves the apex as before or after, an UPDATE in flight is not
/// abandoned, and a repeat converges.
#[tokio::test]
async fn rfc2136_apex_writes_stop_at_every_safe_point() {
    let (_mock, client) = apex_setup(false).await;
    let from = client
        .get_rrset(&zone(), &zone(), RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    let to = RrSet::new(
        zone(),
        RecordType::NS,
        from.ttl(),
        from.records().iter().cloned().chain([RecordData::parse(
            RecordType::NS,
            "ns-zw-stop.example.net.",
        )
        .unwrap()]),
    )
    .unwrap();
    let soa = Apex::Soa(SoaFields {
        refresh: Some(7300),
        ..SoaFields::default()
    });
    let soa_again = Apex::Soa(SoaFields {
        refresh: Some(7300),
        ..SoaFields::default()
    });
    for (label, replaced, op) in [
        ("rfc2136 update_soa", false, soa),
        (
            "rfc2136 update_soa after a failed prerequisite",
            true,
            soa_again,
        ),
        ("rfc2136 apex NS", false, Apex::Ns(from, to)),
    ] {
        let (mock, client) = apex_setup(replaced).await;
        let before = apex_held(&mock);
        apex(&client, &op).await.unwrap();
        let (after, n) = (apex_held(&mock), requests(&mock));
        assert_ne!(before, after, "{label}");
        if replaced {
            assert_eq!(n, 5, "{label}: query, UPDATE, query, UPDATE, query");
        }
        // The UPDATE, once in flight, completes the call when nothing but its answer follows it.
        let calls = mock.control().calls();
        let completes_from = if calls.last().is_some_and(|c| c.op == Op::Update) {
            n - 1
        } else {
            n
        };
        let allowed = Allowed {
            before: &before,
            after: &after,
            prefixes: &[],
            completes_from,
        };
        for k in (0..n).map(Some).chain([None]) {
            let (mock, client) = apex_setup(replaced).await;
            let stop = StopSignal::new();
            match k {
                Some(k) => fire_on(&mock, k, &stop),
                None => stop.stop(),
            }
            let started = std::time::Instant::now();
            let result = apex(&Stoppable::new(&client, stop), &op).await;
            crate::common::stop::returned_within("rfc2136_stop.rs", k, &client, None, started);
            judge(
                label,
                k,
                &result,
                requests(&mock),
                &apex_held(&mock),
                &allowed,
            );
            assert!(held(&mock).0.contains(&"foreign".to_owned()), "{label}");
            apex(&client, &op).await.unwrap();
            assert_eq!(
                apex_held(&mock),
                after,
                "{label}: the repeat, stopped at {k:?}"
            );
        }
    }
}

/// A query and a zone transfer only read: in flight when the stop fires, they are abandoned at
/// once, though the mock holds the answer back.
#[tokio::test]
async fn rfc2136_reads_in_flight_are_abandoned() {
    use zonewright_mock::rfc2136::Fault;
    let (mock, client) = setup().await;
    let stop = StopSignal::new();
    let fired = stop.clone();
    let view = Stoppable::new(&client, stop);
    // The hook runs after the delay; the delay is what holds the request in flight here, and
    // a deadline-free signal fired from the test ends it.
    mock.control()
        .push(Fault::any().delay(Duration::from_secs(3600)));
    let started = Instant::now();
    let example = zone();
    let (result, ()) = tokio::join!(view.list_rrsets(&example), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        fired.stop();
    });
    let e = result.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Stopped, "{e:?}");
    assert_eq!(e.stop_cause(), Some(StopCause::Signal));
    assert!(!e.maybe_applied());
    assert!(e.detail().unwrap().as_str().contains("only reads"), "{e}");
    assert!(started.elapsed() < Duration::from_secs(60));

    // The read of `check` and of `get_rrset`, ended by a deadline. The mock holds the answer
    // for an hour, so the deadline cannot come after it; a deadline that came before the read
    // was sent is retried longer (`with_rising_deadline`).
    let deadlines = [200, 1000, 5000, 20_000].map(Duration::from_millis);
    for check in [true, false] {
        with_rising_deadline("rfc2136 read", &deadlines, |deadline| async move {
            let (mock, client) = setup().await;
            mock.control()
                .push(Fault::any().delay(Duration::from_secs(3600)));
            let view = Stoppable::new(&client, StopSignal::after(deadline));
            let e = if check {
                view.check([&zone()]).await.unwrap_err()
            } else {
                view.get_rrset(&zone(), &dn(NAME), RecordType::TXT)
                    .await
                    .unwrap_err()
            };
            assert_eq!(e.kind(), ErrorKind::Stopped, "{e:?}");
            assert_eq!(e.stop_cause(), Some(StopCause::Deadline));
            assert_eq!(mock.control().count(Op::Update), 0);
            e.detail().unwrap().as_str().contains("only reads")
        })
        .await;
    }
}

/// A SERVFAIL is repeated after a back-off of at least 500 ms; a stop inside it ends the call
/// there, before the repeat is sent. The stop fires after the SERVFAIL has been answered, however
/// long the exchange took: the client's event of that exchange, emitted in the call, spawns the
/// task that fires it, and on this current-thread runtime that task runs only when the call
/// yields, which after the answer it first does in the back-off.
#[tokio::test]
async fn rfc2136_a_stop_ends_the_back_off() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use zonewright_mock::rfc2136::Fault;
    for transfer in [false, true] {
        let (mock, client) = setup().await;
        mock.control().push(Fault::any().rcode(SERVFAIL));
        let stop = StopSignal::new();
        let fire = stop.clone();
        let armed = AtomicBool::new(true);
        let servfail = SERVFAIL.to_string();
        let (_capture, _guard) = LogCapture::install_with(move |event| {
            if event.target == "zonewright::rfc2136"
                && event.field("rcode") == Some(servfail.as_str())
                && armed.swap(false, Ordering::SeqCst)
            {
                let fire = fire.clone();
                tokio::spawn(async move { fire.stop() });
            }
        });
        let view = Stoppable::new(&client, stop.clone());
        let e = if transfer {
            view.list_rrsets(&zone()).await.unwrap_err()
        } else {
            view.get_rrset(&zone(), &dn(NAME), RecordType::TXT)
                .await
                .unwrap_err()
        };
        assert!(
            stop.is_stopped(),
            "{transfer}: the SERVFAIL never came: {e:?}"
        );
        assert_eq!(e.kind(), ErrorKind::Stopped, "{transfer}: {e:?}");
        assert_eq!(e.stop_cause(), Some(StopCause::Signal), "{transfer}");
        assert!(
            e.detail().unwrap().as_str().contains("repeat"),
            "{transfer}: {e}"
        );
        assert_eq!(requests(&mock), 1, "{transfer}: no repeat after the stop");
    }
}

/// An update in flight when the deadline passes is waited for: the call returns its outcome,
/// and the value is there. The mock holds the update 300 ms longer than the deadline, so a
/// deadline cannot pass after its answer; a deadline that passed before the update was sent
/// (the call is then stopped, nothing applied) is retried longer (`with_rising_deadline`).
#[tokio::test]
async fn rfc2136_an_update_in_flight_is_not_abandoned() {
    use zonewright_mock::rfc2136::Fault;
    let deadlines = [200, 1000, 5000, 20_000].map(Duration::from_millis);
    with_rising_deadline(
        "rfc2136 update in flight",
        &deadlines,
        |deadline| async move {
            let (mock, client) = setup().await;
            let hold = deadline + Duration::from_millis(300);
            mock.control().push(Fault::on_write().delay(hold));
            let view = Stoppable::new(&client, StopSignal::after(deadline));
            let started = Instant::now();
            let result = view
                .add_txt_value(&zone(), &dn(NAME), &Txt::new("ours").unwrap(), None)
                .await;
            let Ok(outcome) = result else {
                let e = result.unwrap_err();
                assert_eq!(e.kind(), ErrorKind::Stopped, "{e:?}");
                assert!(!e.maybe_applied(), "{e:?}");
                assert_eq!(held(&mock).0, ["foreign"]);
                return false;
            };
            assert_eq!(outcome, AddOutcome::Appended);
            assert!(started.elapsed() >= hold);
            assert_eq!(held(&mock).0, ["foreign", "ours"]);
            true
        },
    )
    .await;
}
