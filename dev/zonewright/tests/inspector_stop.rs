//! The inspector under a `StopSignal` (design section 8.15), against the mock DNS server and
//! silent sockets. Every stop is ordered by an event, never by a race of clocks: the arrival of
//! a question at a socket the test reads, a question in the mock's log, or the `dns query`
//! event of an answer, at which a subscriber fires the stop inside the poll that emits it. The
//! tests on the paused clock ask only sockets that never answer.
#![cfg(feature = "inspector")]
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;
use tracing::instrument::WithSubscriber;
use zonewright::dns01::follow_cname;
use zonewright::inspector::{
    Answer, ChainEnd, Condition, Expectation, Inspector, InspectorConfig, InspectorError,
    NameServer, NsDiscovery, Question, Report, WaitOptions,
};
use zonewright::{DomainName, RecordData, RecordType, StopCause, StopSignal};
use zonewright_mock::dns::{Action, Data, DnsMock, Fault, Role, TYPE_CNAME, TYPE_SOA, TYPE_TXT};

const ZONE: &str = "example.test";
const CHALLENGE: &str = "_acme-challenge.example.test";
const SECOND: Duration = Duration::from_secs(1);

fn name(text: &str) -> DomainName {
    DomainName::parse(text).unwrap()
}

fn question() -> Question {
    Question::new(name(CHALLENGE), RecordType::TXT)
}

fn present(value: &str) -> [Expectation; 1] {
    [Expectation::new(
        question(),
        Condition::Present(vec![
            RecordData::parse(RecordType::TXT, &format!("\"{value}\"")).unwrap(),
        ]),
    )]
}

/// A long wait with a long pause: a test that ends at all ended by the stop.
fn long_wait() -> WaitOptions {
    let mut options = WaitOptions::new(Duration::from_secs(3600));
    options.interval = Duration::from_secs(600);
    options.jitter_percent = 0;
    options
}

/// A static list of `servers`, no resolvers, and a query timeout of a minute: a question that
/// ends before that was not ended by its timeout.
fn static_inspector(servers: &[SocketAddr]) -> Inspector {
    let mut config = InspectorConfig::default();
    config.resolvers = Vec::new();
    config.discovery = NsDiscovery::Static(
        servers
            .iter()
            .map(|addr| NameServer::new(None, *addr))
            .collect(),
    );
    config.query_timeout = Duration::from_secs(60);
    config.discovery_timeout = Duration::from_secs(60);
    Inspector::new(config).unwrap()
}

/// A UDP port with nothing behind it that answers; the test reads it to learn that a question
/// has arrived.
async fn silent_socket() -> tokio::net::UdpSocket {
    tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap()
}

/// Waits until `socket` receives a datagram: a question in flight.
async fn arrived(socket: &tokio::net::UdpSocket) {
    let mut buffer = [0u8; 2048];
    socket.recv_from(&mut buffer).await.unwrap();
}

async fn authoritative() -> DnsMock {
    let mock = DnsMock::start(Role::Authoritative).await;
    mock.serve_zone(ZONE);
    mock
}

fn soa_of(zone: &str) -> Data {
    Data::Soa {
        mname: format!("ns1.{zone}"),
        rname: format!("hostmaster.{zone}"),
        serial: 1,
        refresh: 3600,
        retry: 600,
        expire: 86_400,
        minimum: 60,
    }
}

/// The parts of a stopped error: the cause, the detail, the report and the rows.
type Parts = (
    StopCause,
    String,
    Option<Report>,
    Vec<(NameServer, Vec<Answer>)>,
);

fn stopped<T: std::fmt::Debug>(result: Result<T, InspectorError>) -> Parts {
    match result {
        Err(InspectorError::Stopped {
            cause,
            detail,
            report,
            rows,
            ..
        }) => (cause, detail, report, rows),
        other => panic!("expected a stop, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// A subscriber that sees the inspector's events, and fires a stop at one of them

/// The `dns query` events of the futures it is attached to, as `(server, answer)`; fires
/// `stop` at the `n`th event (from 1) whose answer kind is `kind`, given as `(kind, n, stop)`.
struct Events {
    seen: Mutex<Vec<(String, String)>>,
    fire_at: Option<(&'static str, usize, StopSignal)>,
}

impl Events {
    fn new(fire_at: Option<(&'static str, usize, StopSignal)>) -> Arc<Events> {
        Arc::new(Events {
            seen: Mutex::new(Vec::new()),
            fire_at,
        })
    }

    fn answers(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|(_, answer)| answer.clone())
            .collect()
    }
}

#[derive(Default)]
struct Fields {
    server: String,
    answer: String,
}

impl tracing::field::Visit for Fields {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "answer" {
            value.clone_into(&mut self.answer);
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "server" {
            self.server = format!("{value:?}");
        }
    }
}

struct Subscriber(Arc<Events>);

impl tracing::Subscriber for Subscriber {
    fn register_callsite(
        &self,
        _: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::always()
    }

    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        if fields.answer.is_empty() {
            return;
        }
        let mut seen = self.0.seen.lock().unwrap();
        if let Some((kind, n, stop)) = &self.0.fire_at
            && fields.answer == *kind
            && seen.iter().filter(|(_, answer)| answer == kind).count() + 1 == *n
        {
            stop.stop();
        }
        seen.push((fields.server, fields.answer));
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// A subscriber interested in every call site, that keeps nothing.
struct AlwaysInterested;

impl tracing::Subscriber for AlwaysInterested {
    fn register_callsite(
        &self,
        _: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::always()
    }

    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, _: &tracing::Event<'_>) {}

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// The test's subscriber, with the cached interest of every call site kept from "never" for
/// the rest of the process, as `tests/common/echo.rs` (`pin_interest`) does and for its reason:
/// `tracing-core` caches in each call site the interest of the dispatchers registered when it
/// is computed, and while at most one live dispatcher is registered it computes it without a
/// lock from the default of whichever thread registers the call site, the no-op dispatcher on a
/// test thread without a subscriber. Under load such a "never" was stored after this test's
/// dispatcher had been registered, and the test missed the event that was to fire its stop (the
/// stop then never fired, or fired late). Two dispatchers registered for the whole process keep
/// every interest computed under the lock from every live dispatcher, and the rebuild below
/// corrects a "never" that landed before them.
fn dispatch(events: &Arc<Events>) -> tracing::Dispatch {
    static PINNED: std::sync::OnceLock<[tracing::Dispatch; 2]> = std::sync::OnceLock::new();
    PINNED.get_or_init(|| {
        [
            tracing::Dispatch::new(AlwaysInterested),
            tracing::Dispatch::new(AlwaysInterested),
        ]
    });
    let dispatch = tracing::Dispatch::new(Subscriber(Arc::clone(events)));
    tracing::callsite::rebuild_interest_cache();
    dispatch
}

// ---------------------------------------------------------------------------------------------
// The start of a call

#[tokio::test]
async fn a_call_whose_stop_has_fired_sends_nothing() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    let mut config = InspectorConfig::default();
    config.resolvers = vec![mock.addr()];
    config.discovery = NsDiscovery::Static(vec![NameServer::new(None, mock.addr())]);
    let inspector = Inspector::new(config).unwrap();
    let stop = StopSignal::new();
    stop.stop();
    let view = inspector.with_stop(stop.clone());
    assert!(view.is_stopped());
    assert_eq!(view.remaining(), Duration::MAX);
    let zone = name(ZONE);
    let discovery = inspector.discover(&zone).await.unwrap();

    let (cause, detail, report, rows) = stopped(view.discover(&zone).await);
    assert_eq!(cause, StopCause::Signal);
    assert!(detail.contains("before it started"), "{detail}");
    assert!(report.is_none() && rows.is_empty());
    stopped(view.name_servers(&zone).await);
    stopped(view.discover_zone_of(&name(CHALLENGE)).await);
    stopped(view.discover_zone_for(&question()).await);
    stopped(view.observe(&zone, &[question()]).await);
    stopped(view.observe_at(&discovery, &[question()]).await);
    stopped(view.wait(&zone, &present("v"), &long_wait()).await);
    stopped(view.wait_at(&discovery, &present("v"), &long_wait()).await);
    assert_eq!(
        view.query_server(mock.addr(), &question()).await,
        Answer::Stopped
    );
    assert_eq!(
        view.query_recursive(&question()).await,
        vec![(mock.addr(), Answer::Stopped)]
    );
    let chain = view.resolve(&question()).await.unwrap();
    assert!(chain.links.is_empty());
    assert!(matches!(chain.end, ChainEnd::Stopped { .. }), "{chain:?}");
    assert!(chain.answers().is_none());
    let err = follow_cname(&view, &name(CHALLENGE), 8).await.unwrap_err();
    assert!(err.to_string().contains("stopped"), "{err}");
    assert!(mock.log().is_empty(), "{:?}", mock.log());

    // The same calls without the stop run as before.
    let rows = inspector.observe(&zone, &[question()]).await.unwrap();
    assert!(matches!(rows[0].1[0], Answer::Records { .. }));
}

// ---------------------------------------------------------------------------------------------
// A question in flight, a round, the pause

#[tokio::test]
async fn a_question_in_flight_is_abandoned_when_the_stop_fires() {
    let silent = silent_socket().await;
    let server = silent.local_addr().unwrap();
    let inspector = static_inspector(&[server]);
    let stop = StopSignal::new();
    let view = inspector.with_stop(stop.clone());
    let events = Events::new(None);
    let one = question();
    let (answer, ()) = tokio::join!(
        view.query_server(server, &one)
            .with_subscriber(dispatch(&events)),
        async {
            arrived(&silent).await;
            stop.stop();
        }
    );
    assert_eq!(answer, Answer::Stopped);
    // The question is reported as one dropped before its answer.
    assert_eq!(events.answers(), ["canceled"]);

    let stop = StopSignal::new();
    let view = inspector.with_stop(stop.clone());
    let zone = name(ZONE);
    let asked = [question()];
    let (result, ()) = tokio::join!(view.observe(&zone, &asked), async {
        arrived(&silent).await;
        stop.stop();
    });
    let (cause, detail, _, rows) = stopped(result);
    assert_eq!(cause, StopCause::Signal);
    assert!(detail.contains("in flight"), "{detail}");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1, [Answer::Stopped]);
}

#[tokio::test]
async fn a_round_cut_by_the_stop_keeps_the_answers_that_arrived() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    let silent = silent_socket().await;
    let inspector = static_inspector(&[mock.addr(), silent.local_addr().unwrap()]);
    let stop = StopSignal::new();
    // The stop fires as the mock's answer is read; the silent server's question is in flight.
    let events = Events::new(Some(("records", 1, stop.clone())));
    let result = inspector
        .with_stop(stop)
        .wait(&name(ZONE), &present("v"), &long_wait())
        .with_subscriber(dispatch(&events))
        .await;
    let (cause, detail, report, rows) = stopped(result);
    assert_eq!(cause, StopCause::Signal);
    assert!(detail.contains("in flight"), "{detail}");
    assert!(rows.is_empty());
    let report = report.unwrap();
    assert_eq!(report.rounds, 1);
    assert!(!report.deadline_reached);
    assert!(report.servers[0].satisfied);
    assert!(matches!(
        report.servers[0].answers[0],
        Answer::Records { .. }
    ));
    assert!(!report.servers[1].satisfied);
    assert_eq!(report.servers[1].answers, [Answer::Stopped]);
    assert_eq!(events.answers(), ["records", "canceled"]);

    // The same for an observation, whose rows are in the error.
    let stop = StopSignal::new();
    let events = Events::new(Some(("records", 1, stop.clone())));
    let result = inspector
        .with_stop(stop)
        .observe(&name(ZONE), &[question()])
        .with_subscriber(dispatch(&events))
        .await;
    let (_, _, report, rows) = stopped(result);
    assert!(report.is_none());
    assert!(matches!(rows[0].1[0], Answer::Records { .. }));
    assert_eq!(rows[1].1, [Answer::Stopped]);
}

#[tokio::test]
async fn the_pause_between_rounds_ends_at_once_when_the_stop_fires() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"other"]));
    let inspector = static_inspector(&[mock.addr()]);
    let stop = StopSignal::new();
    // The stop fires as the only answer of the round is read: the round is complete, and the
    // ten-minute pause after it ends at once.
    let events = Events::new(Some(("records", 1, stop.clone())));
    let result = tokio::time::timeout(
        Duration::from_secs(60),
        inspector
            .with_stop(stop)
            .wait(&name(ZONE), &present("v"), &long_wait())
            .with_subscriber(dispatch(&events)),
    )
    .await
    .expect("the pause was not cut");
    let (cause, detail, report, _) = stopped(result);
    assert_eq!(cause, StopCause::Signal);
    assert!(detail.contains("pause"), "{detail}");
    let report = report.unwrap();
    assert_eq!(report.rounds, 1);
    assert!(matches!(
        report.servers[0].answers[0],
        Answer::Records { .. }
    ));
    assert_eq!(mock.count(CHALLENGE, TYPE_TXT), 1);
}

#[tokio::test]
async fn a_discovery_in_flight_is_abandoned_and_nothing_of_it_is_cached() {
    let silent = silent_socket().await;
    let mut config = InspectorConfig::default();
    config.resolvers = vec![silent.local_addr().unwrap()];
    config.query_timeout = Duration::from_secs(60);
    config.discovery_timeout = Duration::from_secs(60);
    let inspector = Inspector::new(config).unwrap();
    for _ in 0..2 {
        // Each call asks the resolver: the first one cached nothing.
        let stop = StopSignal::new();
        let zone = name(ZONE);
        let expected = present("v");
        let options = long_wait();
        let view = inspector.with_stop(stop.clone());
        let (result, ()) = tokio::join!(view.wait(&zone, &expected, &options), async {
            arrived(&silent).await;
            stop.stop();
        });
        let (cause, detail, report, _) = stopped(result);
        assert_eq!(cause, StopCause::Signal);
        assert!(detail.contains("discovered"), "{detail}");
        assert!(report.is_none());
    }
}

// ---------------------------------------------------------------------------------------------
// A chain

/// One server for `example.test` and `other.test`: the challenge is a CNAME to
/// `x.other.test`, which has a TXT record.
async fn two_zones() -> DnsMock {
    let mock = DnsMock::start(Role::Authoritative).await;
    for zone in [ZONE, "other.test"] {
        mock.serve_zone(zone);
        mock.add(zone, TYPE_SOA, 300, soa_of(zone));
    }
    mock.add(CHALLENGE, TYPE_CNAME, 60, Data::name("x.other.test"));
    mock.add("x.other.test", TYPE_TXT, 60, Data::txt(&[b"v"]));
    mock
}

#[tokio::test]
async fn a_chain_stopped_before_its_next_name_keeps_the_links_walked() {
    let mock = two_zones().await;
    let inspector = static_inspector(&[mock.addr()]);
    let stop = StopSignal::new();
    // The stop fires as the CNAME of the first name is read: the second answer of that kind,
    // after the one to the question for the zone of the name, which is a CNAME too.
    let events = Events::new(Some(("cname", 2, stop.clone())));
    let chain = inspector
        .with_stop(stop)
        .resolve(&question())
        .with_subscriber(dispatch(&events))
        .await
        .unwrap();
    assert_eq!(chain.links.len(), 1, "{chain:?}");
    assert_eq!(chain.links[0].target, Some(name("x.other.test")));
    match &chain.end {
        ChainEnd::Stopped {
            name: at,
            cause,
            detail,
            ..
        } => {
            assert_eq!(*at, name("x.other.test"));
            assert_eq!(*cause, StopCause::Signal);
            assert!(detail.contains("next name"), "{detail}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(mock.count("x.other.test", TYPE_SOA), 0);
    assert_eq!(mock.count("x.other.test", TYPE_TXT), 0);
}

#[tokio::test]
async fn a_chain_stopped_in_the_round_of_a_name_keeps_that_name_as_a_link() {
    let mock = two_zones().await;
    mock.push(
        Fault::new(Action::Drop)
            .name("x.other.test")
            .rtype(TYPE_TXT)
            .always(),
    );
    let inspector = static_inspector(&[mock.addr()]);
    let stop = StopSignal::new();
    let one = question();
    let view = inspector.with_stop(stop.clone());
    let (chain, ()) = tokio::join!(view.resolve(&one), async {
        while mock.count("x.other.test", TYPE_TXT) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        stop.stop();
    });
    let chain = chain.unwrap();
    assert_eq!(chain.links.len(), 2, "{chain:?}");
    assert_eq!(chain.links[1].name, name("x.other.test"));
    assert_eq!(chain.links[1].target, None);
    assert_eq!(chain.links[1].answers[0].1, Answer::Stopped);
    assert!(
        matches!(&chain.end, ChainEnd::Stopped { name: at, .. } if *at == name("x.other.test")),
        "{chain:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// The budget of the view and the stop, on the paused clock

#[tokio::test(start_paused = true)]
async fn the_earlier_of_the_budget_and_the_signal_ends_the_call() {
    let silent = silent_socket().await;
    let inspector = static_inspector(&[silent.local_addr().unwrap()]);
    let zone = name(ZONE);

    // The budget first: a row that timed out, as without a stop.
    let started = Instant::now();
    let rows = inspector
        .within(SECOND)
        .with_stop(StopSignal::after(SECOND * 2))
        .observe(&zone, &[question()])
        .await
        .unwrap();
    assert_eq!(started.elapsed(), SECOND);
    assert_eq!(rows[0].1, [Answer::Timeout]);

    // The signal's deadline first: a stop with that cause.
    let started = Instant::now();
    let (cause, _, _, rows) = stopped(
        inspector
            .within(SECOND * 2)
            .with_stop(StopSignal::after(SECOND))
            .observe(&zone, &[question()])
            .await,
    );
    assert_eq!(started.elapsed(), SECOND);
    assert_eq!(cause, StopCause::Deadline);
    assert_eq!(rows[0].1, [Answer::Stopped]);

    // A wait under both: the budget ends it as a timeout of the deadline.
    let check = inspector
        .within(SECOND * 3)
        .with_stop(StopSignal::after(SECOND * 60));
    let err = check
        .wait(&zone, &present("v"), &long_wait())
        .await
        .unwrap_err();
    assert!(
        matches!(&err, InspectorError::Timeout { report, .. } if report.deadline_reached),
        "{err:?}"
    );
    assert_eq!(check.remaining(), Duration::ZERO);
    assert!(!check.is_stopped());

    // Two signals: either ends the call.
    let started = Instant::now();
    let (cause, ..) = stopped(
        inspector
            .with_stop(StopSignal::new())
            .with_stop(StopSignal::after(SECOND * 2))
            .observe(&zone, &[question()])
            .await,
    );
    assert_eq!(cause, StopCause::Deadline);
    assert_eq!(started.elapsed(), SECOND * 2);
}

// ---------------------------------------------------------------------------------------------
// What a dropped call leaves

#[tokio::test]
async fn a_dropped_call_under_a_signal_leaves_nothing_behind() {
    let silent = silent_socket().await;
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    let inspector = static_inspector(&[silent.local_addr().unwrap()]);
    let stop = StopSignal::new();
    let events = Events::new(None);
    {
        let view = inspector.with_stop(stop.clone());
        let (zone, expected, options) = (name(ZONE), present("v"), long_wait());
        let mut wait = Box::pin(view.wait(&zone, &expected, &options));
        tokio::select! {
            result = &mut wait => panic!("the wait ended: {result:?}"),
            () = arrived(&silent) => {}
        }
        tracing::dispatcher::with_default(&dispatch(&events), || drop(wait));
    }
    // The question was dropped with the future, and says so.
    assert_eq!(events.answers(), ["canceled"]);
    // A stop after the drop reaches nothing; a later call under it stops at its start.
    stop.stop();
    let (_, detail, ..) = stopped(
        inspector
            .with_stop(stop)
            .observe(&name(ZONE), &[question()])
            .await,
    );
    assert!(detail.contains("before it started"), "{detail}");
    // Another inspector call under a fresh signal runs to its end.
    let other = static_inspector(&[mock.addr()]);
    let report = other
        .with_stop(StopSignal::new())
        .wait(&name(ZONE), &present("v"), &long_wait())
        .await
        .unwrap();
    assert_eq!(report.rounds, 1);
}

#[test]
fn the_views_and_their_futures_can_move_between_threads() {
    fn send_sync<T: Send + Sync>(_: &T) {}
    fn send<T: Send>(_: T) {}
    let inspector = static_inspector(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 53))]);
    let view = inspector.within(SECOND).with_stop(StopSignal::new());
    send_sync(&view);
    let zone = name(ZONE);
    let expectations = present("v");
    let options = long_wait();
    send(view.wait(&zone, &expectations, &options));
    send(view.resolve(&question()));
    send(follow_cname(&view, &zone, 8));
}
