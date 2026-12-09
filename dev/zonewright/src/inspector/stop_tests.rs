//! The stop of design section 8.15 at the level of the engine, over the fake transport and on
//! tokio's paused clock: every safe point, the rows a stopped call keeps, the composition with
//! the deadline of a view, and the state a stopped or dropped call leaves.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::time::Instant;

use super::exchange::Failure;
use super::testing::{Behavior, Fake, addr, config_with, data, negative, ok, rec, reply};
use super::within::Guard;
use super::{
    Answer, ChainEnd, Condition, DiscoveryFailure, Engine, Expectation, InspectorConfig,
    InspectorError, NameServer, NsDiscovery, Question, Report, Until, WaitOptions, at,
};
use crate::dns01::follow_cname;
use crate::error::StopCause;
use crate::name::DomainName;
use crate::record::RecordType;
use crate::stop::{self, StopSignal};

const NAME: &str = "_acme-challenge.example.org";
const SECOND: Duration = Duration::from_secs(1);

fn zone() -> DomainName {
    DomainName::parse("example.org").unwrap()
}

fn name() -> DomainName {
    DomainName::parse(NAME).unwrap()
}

fn question() -> Question {
    Question::new(name(), RecordType::TXT)
}

fn present_v() -> [Expectation; 1] {
    [Expectation::new(
        question(),
        Condition::Present(vec![data(RecordType::TXT, "\"v\"")]),
    )]
}

fn options(timeout: Duration, interval: Duration) -> WaitOptions {
    WaitOptions {
        interval,
        jitter_percent: 0,
        ..WaitOptions::new(timeout)
    }
}

fn static_engine(servers: &[SocketAddr]) -> Engine<Fake> {
    let config = InspectorConfig {
        discovery: NsDiscovery::Static(servers.iter().map(|a| NameServer::new(None, *a)).collect()),
        ..InspectorConfig::default()
    };
    Engine::new(config, Fake::default()).unwrap()
}

fn txt(e: &Engine<Fake>, server: SocketAddr, value: &str) {
    e.transport.reply(
        server,
        NAME,
        RecordType::TXT,
        ok(vec![rec(
            NAME,
            RecordType::TXT,
            60,
            &format!("\"{value}\""),
        )]),
    );
}

fn guard<'a>(e: &'a Engine<Fake>, until: Until, stops: &'a [StopSignal]) -> Guard<'a, Fake> {
    Guard {
        engine: e,
        until,
        stops,
    }
}

/// Fires `stop` `after` from now.
async fn fire(stop: &StopSignal, after: Duration) {
    tokio::time::sleep(after).await;
    stop.stop();
}

/// The parts of a stopped error: the cause, the detail, the report and the rows.
type Parts = (
    StopCause,
    String,
    Option<Report>,
    Vec<(NameServer, Vec<Answer>)>,
);

fn stopped(result: Result<impl std::fmt::Debug, InspectorError>) -> Parts {
    match result {
        Err(InspectorError::Stopped {
            cause,
            detail,
            report,
            rows,
        }) => (cause, detail, report, rows),
        other => panic!("expected a stop, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// The start of a call

#[tokio::test(start_paused = true)]
async fn a_call_whose_stop_has_fired_sends_nothing() {
    let (server, resolver) = (addr(1), addr(9));
    let mut config = config_with(vec![resolver]);
    config.discovery = NsDiscovery::Static(vec![NameServer::new(None, server)]);
    let e = Engine::new(config, Fake::default()).unwrap();
    txt(&e, server, "v");
    let stop = StopSignal::new();
    stop.stop();
    let stops = [stop];
    let g = guard(&e, None, &stops);
    let discovery = static_engine(&[server])
        .discovery(&zone(), None)
        .await
        .unwrap();

    let (cause, detail, report, rows) = stopped(g.discover(&zone()).await);
    assert_eq!(cause, StopCause::Signal);
    assert!(detail.contains("before it started"), "{detail}");
    assert!(report.is_none() && rows.is_empty());
    stopped(g.discover_zone_of(&name()).await);
    stopped(g.observe(&zone(), &[question()]).await);
    stopped(g.observe_at(&discovery, &[question()]).await);
    let options = options(SECOND * 60, SECOND);
    let (_, _, report, _) = stopped(g.wait(&zone(), &present_v(), &options).await);
    assert!(report.is_none());
    stopped(g.wait_at(&discovery, &present_v(), &options).await);
    assert_eq!(g.query_server(server, &question()).await, Answer::Stopped);
    assert_eq!(
        g.query_recursive(&question()).await,
        vec![(resolver, Answer::Stopped)]
    );
    let chain = g.resolve(&question()).await.unwrap();
    assert!(chain.links.is_empty());
    assert!(
        matches!(&chain.end, ChainEnd::Stopped { name: at, cause: StopCause::Signal, .. } if *at == name()),
        "{chain:?}"
    );
    assert!(
        g.cname(&name())
            .await
            .unwrap_err()
            .detail()
            .contains("stopped")
    );
    assert_eq!(e.transport.total_calls(), 0);

    // A signal whose deadline has passed is the cause when nothing stopped it.
    let passed = [StopSignal::after(Duration::ZERO)];
    let (cause, ..) = stopped(guard(&e, None, &passed).discover(&zone()).await);
    assert_eq!(cause, StopCause::Deadline);
}

// ---------------------------------------------------------------------------------------------
// A question in flight, a round, the pause

#[tokio::test(start_paused = true)]
async fn a_question_in_flight_is_abandoned_at_the_stop() {
    let server = addr(1);
    let e = static_engine(&[server]);
    e.transport
        .on(server, NAME, RecordType::TXT, Behavior::Hang);
    let stop = StopSignal::new();
    let stops = [stop.clone()];
    let g = guard(&e, None, &stops);
    let started = Instant::now();
    let one = question();
    let (answer, ()) = tokio::join!(g.query_server(server, &one), fire(&stop, SECOND));
    // At the stop, not at the query timeout of three seconds.
    assert_eq!(started.elapsed(), SECOND);
    assert_eq!(answer, Answer::Stopped);
    assert_eq!(e.transport.total_calls(), 1);
    assert_eq!(e.transport.in_flight(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_round_cut_by_the_stop_keeps_the_answers_that_arrived() {
    let (fast, silent) = (addr(1), addr(2));
    let e = static_engine(&[fast, silent]);
    txt(&e, fast, "v");
    e.transport
        .on(silent, NAME, RecordType::TXT, Behavior::Hang);

    // An observation: the rows, in the error.
    let stop = StopSignal::new();
    let stops = [stop.clone()];
    let g = guard(&e, None, &stops);
    let zone_name = zone();
    let asked = [question()];
    let (result, ()) = tokio::join!(g.observe(&zone_name, &asked), fire(&stop, SECOND));
    let (cause, detail, report, rows) = stopped(result);
    assert_eq!(cause, StopCause::Signal);
    assert_eq!(detail, at::IN_FLIGHT);
    assert!(report.is_none());
    assert_eq!(rows.len(), 2);
    assert!(matches!(rows[0].1[0], Answer::Records { .. }));
    assert_eq!(rows[1].1[0], Answer::Stopped);
    assert_eq!(e.transport.in_flight(), 0);

    // A wait: the report of the round, which satisfied nothing at the silent server.
    let stop = StopSignal::new();
    let stops = [stop.clone()];
    let g = guard(&e, None, &stops);
    let options = options(SECOND * 600, SECOND * 5);
    let started = Instant::now();
    let zone_name = zone();
    let expected = present_v();
    let (result, ()) = tokio::join!(g.wait(&zone_name, &expected, &options), fire(&stop, SECOND));
    assert_eq!(started.elapsed(), SECOND);
    let (_, detail, report, rows) = stopped(result);
    assert_eq!(detail, at::IN_FLIGHT);
    assert!(rows.is_empty());
    let report = report.unwrap();
    assert_eq!(report.rounds, 1);
    assert!(!report.deadline_reached);
    assert!(report.servers[0].satisfied);
    assert!(!report.servers[1].satisfied);
    assert_eq!(report.servers[1].answers[0], Answer::Stopped);
    assert_eq!(e.transport.in_flight(), 0);
}

#[tokio::test(start_paused = true)]
async fn the_pause_between_rounds_ends_at_the_stop_with_the_last_report() {
    let server = addr(1);
    let e = static_engine(&[server]);
    txt(&e, server, "other");
    let stop = StopSignal::new();
    let stops = [stop.clone()];
    let g = guard(&e, None, &stops);
    let options = options(SECOND * 3600, SECOND * 60);
    let started = Instant::now();
    // Rounds at 0 and 60 s; the stop at 100 s ends the pause before the third.
    let zone_name = zone();
    let expected = present_v();
    let (result, ()) = tokio::join!(
        g.wait(&zone_name, &expected, &options),
        fire(&stop, SECOND * 100)
    );
    assert_eq!(started.elapsed(), SECOND * 100);
    let (cause, detail, report, _) = stopped(result);
    assert_eq!(cause, StopCause::Signal);
    assert_eq!(detail, at::PAUSE);
    let report = report.unwrap();
    assert_eq!(report.rounds, 2);
    assert!(matches!(
        report.servers[0].answers[0],
        Answer::Records { .. }
    ));
    assert_eq!(e.transport.total_calls(), 2);

    // The deadline of the signal ends the pause the same way, with its own cause.
    let stops = [StopSignal::after(SECOND * 30)];
    let g = guard(&e, None, &stops);
    let started = Instant::now();
    let (cause, detail, report, _) = stopped(g.wait(&zone(), &present_v(), &options).await);
    assert_eq!(started.elapsed(), SECOND * 30);
    assert_eq!(cause, StopCause::Deadline);
    assert_eq!(detail, at::PAUSE);
    assert_eq!(report.unwrap().rounds, 1);
}

#[tokio::test(start_paused = true)]
async fn a_wait_whose_round_completed_before_the_stop_returns_its_result() {
    let server = addr(1);
    let e = static_engine(&[server]);
    txt(&e, server, "v");
    *e.transport.delay.lock().unwrap() = SECOND;
    let stop = StopSignal::new();
    let stops = [stop.clone()];
    let g = guard(&e, None, &stops);
    let options = options(SECOND * 60, SECOND);
    // The stop fires later than the answer arrives: the wait is satisfied, as without it.
    let zone_name = zone();
    let expected = present_v();
    let (result, ()) = tokio::join!(
        g.wait(&zone_name, &expected, &options),
        fire(&stop, SECOND * 2)
    );
    assert_eq!(result.unwrap().rounds, 1);
}

// ---------------------------------------------------------------------------------------------
// Discovery

#[tokio::test(start_paused = true)]
async fn a_discovery_is_abandoned_at_the_stop_and_caches_nothing() {
    let resolver = addr(9);
    let e = Engine::new(config_with(vec![resolver]), Fake::default()).unwrap();
    e.transport.reply(
        resolver,
        "example.org",
        RecordType::NS,
        ok(vec![rec(
            "example.org",
            RecordType::NS,
            300,
            "ns.example.net.",
        )]),
    );
    e.transport
        .on(resolver, "ns.example.net", RecordType::A, Behavior::Hang);
    let stop = StopSignal::new();
    let stops = [stop.clone()];
    let g = guard(&e, None, &stops);
    let started = Instant::now();
    let zone_name = zone();
    let expected = present_v();
    let short = options(SECOND * 60, SECOND);
    let (result, ()) = tokio::join!(g.wait(&zone_name, &expected, &short), fire(&stop, SECOND));
    assert_eq!(started.elapsed(), SECOND);
    let (_, detail, report, _) = stopped(result);
    assert_eq!(detail, at::DISCOVERY);
    assert!(report.is_none());
    assert_eq!(e.cache.len(), 0);
    assert_eq!(e.transport.in_flight(), 0);
    assert!(stopped(g.discover(&zone()).await).0 == StopCause::Signal);
}

/// The engine of a discovery from the root over one root server that never answers usably,
/// with the memory of an unreachable root turned on.
fn rooted() -> Engine<Fake> {
    let root = addr(1);
    let config = InspectorConfig {
        discovery: NsDiscovery::Iterative(vec![root]),
        root_unreachable_ttl: SECOND * 60,
        ..InspectorConfig::default()
    };
    let e = Engine::new(config, Fake::default()).unwrap();
    e.transport.on(
        root,
        "example.org",
        RecordType::NS,
        Behavior::Seq(vec![Err(Failure::Timeout)]),
    );
    e
}

#[tokio::test(start_paused = true)]
async fn a_walk_from_the_root_stopped_before_a_step_remembers_nothing() {
    // Without the stop the walk finds the root unreachable and remembers it.
    let e = rooted();
    let err = e.discovery(&zone(), None).await.unwrap_err();
    assert!(
        matches!(
            err,
            InspectorError::NoNameServers {
                cause: DiscoveryFailure::RootUnreachable,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(e.remembered_root().is_some());

    // A stop fired inside the poll of the walk, at its first question: the walk sends nothing,
    // fails for want of answers, and that failure is the stop's, not the root's.
    let e = rooted();
    let stop = StopSignal::new();
    let (result, seen) = stop::run_probed(&stop, Some(0), || async {
        Ok::<_, crate::Error>(guard(&e, None, &[]).discover(&zone()).await)
    })
    .await;
    assert!(!seen.is_empty());
    let (cause, detail, ..) = stopped(result.unwrap());
    assert_eq!(cause, StopCause::Signal);
    assert_eq!(detail, at::QUESTION);
    assert_eq!(e.transport.total_calls(), 0);
    assert!(e.remembered_root().is_none());
    assert_eq!(e.cache.len(), 0);
}

// ---------------------------------------------------------------------------------------------
// A chain

/// A static stub that is the only server: the name is a CNAME to `x.example.net`, whose TXT
/// question the test scripts.
fn stub() -> Engine<Fake> {
    let stub = addr(7);
    let mut config = config_with(vec![stub]);
    config.discovery = NsDiscovery::Static(vec![NameServer::new(None, stub)]);
    config.accept_static_without_aa = true;
    let e = Engine::new(config, Fake::default()).unwrap();
    e.transport.reply(
        stub,
        NAME,
        RecordType::SOA,
        negative("example.org", true, false),
    );
    e.transport.reply(
        stub,
        NAME,
        RecordType::TXT,
        Ok(reply(
            0,
            false,
            vec![rec(NAME, RecordType::CNAME, 60, "x.example.net.")],
        )),
    );
    e.transport.reply(
        stub,
        "x.example.net",
        RecordType::SOA,
        negative("example.net", true, false),
    );
    e
}

#[tokio::test(start_paused = true)]
async fn a_chain_stopped_in_a_round_keeps_the_links_walked_and_the_cut_one() {
    let e = stub();
    e.transport
        .on(addr(7), "x.example.net", RecordType::TXT, Behavior::Hang);
    let stop = StopSignal::new();
    let stops = [stop.clone()];
    let g = guard(&e, None, &stops);
    let one = question();
    let (chain, ()) = tokio::join!(g.resolve(&one), fire(&stop, SECOND));
    let chain = chain.unwrap();
    assert_eq!(chain.links.len(), 2, "{chain:?}");
    assert_eq!(
        chain.links[0].target,
        Some(DomainName::parse("x.example.net").unwrap())
    );
    assert_eq!(chain.links[1].target, None);
    assert_eq!(chain.links[1].answers[0].1, Answer::Stopped);
    assert!(chain.answers().is_none());
    assert!(
        matches!(&chain.end, ChainEnd::Stopped { name, cause: StopCause::Signal, detail }
            if *name == DomainName::parse("x.example.net").unwrap() && detail == at::IN_FLIGHT),
        "{chain:?}"
    );
    assert_eq!(e.transport.in_flight(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_chain_stopped_in_the_discovery_of_a_name_keeps_the_links_before() {
    let e = stub();
    e.transport
        .on(addr(7), "x.example.net", RecordType::SOA, Behavior::Hang);
    let stop = StopSignal::new();
    let stops = [stop.clone()];
    let g = guard(&e, None, &stops);
    let one = question();
    let (chain, ()) = tokio::join!(g.resolve(&one), fire(&stop, SECOND));
    let chain = chain.unwrap();
    assert_eq!(chain.links.len(), 1, "{chain:?}");
    assert!(
        matches!(&chain.end, ChainEnd::Stopped { name, detail, .. }
            if *name == DomainName::parse("x.example.net").unwrap() && detail == at::DISCOVERY),
        "{chain:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn follow_cname_through_a_stopped_view_ends_before_its_next_link() {
    let r = addr(1);
    let e = Engine::new(config_with(vec![r]), Fake::default()).unwrap();
    e.transport.reply(
        r,
        NAME,
        RecordType::CNAME,
        ok(vec![rec(NAME, RecordType::CNAME, 60, "a.example.net.")]),
    );
    e.transport
        .on(r, "a.example.net", RecordType::CNAME, Behavior::Hang);
    let stop = StopSignal::new();
    let stops = [stop.clone()];
    let lookup = Lookup(guard(&e, None, &stops));
    let start = name();
    let (result, ()) = tokio::join!(follow_cname(&lookup, &start, 8), fire(&stop, SECOND));
    let err = result.unwrap_err();
    assert!(err.to_string().contains("stopped"), "{err}");
    let calls = e.transport.total_calls();
    // A link after the stop asks nothing.
    assert!(lookup.0.cname(&name()).await.is_err());
    assert_eq!(e.transport.total_calls(), calls);
}

struct Lookup<'a>(Guard<'a, Fake>);

impl crate::dns01::CnameLookup for Lookup<'_> {
    async fn cname(
        &self,
        name: &DomainName,
    ) -> Result<Option<DomainName>, crate::dns01::LookupError> {
        self.0.cname(name).await
    }
}

// ---------------------------------------------------------------------------------------------
// Every explicit point

/// The explicit points of the inspector, from its own sources.
fn inspector_points() -> BTreeSet<(&'static str, u32)> {
    let here = file!();
    let mut all = BTreeSet::new();
    for (file, source) in [
        ("mod.rs", include_str!("mod.rs")),
        ("wait.rs", include_str!("wait.rs")),
        ("chain.rs", include_str!("chain.rs")),
    ] {
        let path: &'static str = Box::leak(here.replace("stop_tests.rs", file).into_boxed_str());
        all.extend(stop::points_in(path, source));
    }
    all
}

/// The future of one call of a scenario.
type Call<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + 'a>>;

/// Runs `call` under a signal fired at every explicit point it passes, one run per point, and
/// checks each run with `check` (given the index of the point and the questions sent before it).
/// Returns the points passed.
async fn at_every_point<T>(
    e: impl Fn() -> Engine<Fake>,
    call: impl for<'a> Fn(&'a Engine<Fake>) -> Call<'a, T>,
    check: impl Fn(usize, T, usize),
) -> BTreeSet<(&'static str, u32)> {
    let engine = e();
    let stop = StopSignal::new();
    let (_, seen) = stop::run_probed(&stop, None, || async {
        call(&engine).await;
        Ok::<_, crate::Error>(())
    })
    .await;
    assert!(!seen.is_empty());
    let question = |point: &(&str, u32)| point.0.ends_with("inspector/mod.rs");
    for index in 0..seen.len() {
        let engine = e();
        let stop = StopSignal::new();
        let (result, passed) = stop::run_probed(&stop, Some(index), || async {
            Ok::<_, crate::Error>(call(&engine).await)
        })
        .await;
        // Nothing after the point is passed, and nothing after it is sent.
        assert_eq!(passed[..], seen[..=index], "point {index}");
        let sent = seen[..index].iter().filter(|p| question(p)).count();
        assert_eq!(engine.transport.total_calls(), sent, "point {index}");
        check(index, result.unwrap(), sent);
    }
    seen.into_iter().collect()
}

#[tokio::test(start_paused = true)]
async fn a_stop_at_each_explicit_point_ends_the_call_there() {
    let mut reached = BTreeSet::new();

    // A wait of three rounds: before each round, before each question.
    let waited = || {
        let e = static_engine(&[addr(1)]);
        txt(&e, addr(1), "other");
        e
    };
    reached.extend(
        at_every_point(
            waited,
            |e| {
                Box::pin(async move {
                    guard(e, None, &[])
                        .wait(&zone(), &present_v(), &options(SECOND * 2, SECOND))
                        .await
                })
            },
            |index, result, sent| {
                let (_, detail, report, _) = stopped(result);
                let expected = if index % 2 == 0 {
                    at::ROUND
                } else {
                    at::QUESTION
                };
                assert_eq!(detail, expected, "point {index}");
                // The rounds that ran, a round the stop cut included: none before the first.
                let rounds = report.map_or(0, |r| usize::try_from(r.rounds).unwrap());
                assert_eq!(rounds, index.div_ceil(2), "point {index}");
                // One question per round.
                assert_eq!(sent, index / 2, "point {index}");
            },
        )
        .await,
    );

    // A chain of two names: before each name, before each question.
    reached.extend(
        at_every_point(
            || {
                let e = stub();
                e.transport.reply(
                    addr(7),
                    "x.example.net",
                    RecordType::TXT,
                    Ok(reply(
                        0,
                        false,
                        vec![rec("x.example.net", RecordType::TXT, 60, "\"v\"")],
                    )),
                );
                e
            },
            |e| Box::pin(async move { guard(e, None, &[]).resolve(&question()).await }),
            |index, result, _| {
                let chain = result.unwrap();
                assert!(
                    matches!(chain.end, ChainEnd::Stopped { .. }),
                    "point {index}: {chain:?}"
                );
            },
        )
        .await,
    );

    let points = inspector_points();
    assert_eq!(points.len(), 3, "{points:?}");
    let missing: Vec<_> = points.difference(&reached).collect();
    assert!(
        missing.is_empty(),
        "points no scenario reaches: {missing:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// The deadline of the view and the stop

#[tokio::test(start_paused = true)]
async fn the_earlier_of_the_view_deadline_and_the_stop_ends_the_call() {
    let server = addr(1);
    let e = static_engine(&[server]);
    e.transport
        .on(server, NAME, RecordType::TXT, Behavior::Hang);
    let until = |budget: Duration| Some(Instant::now() + budget);

    // The view's deadline first: as without a stop, a row that timed out.
    let stops = [StopSignal::after(SECOND * 2)];
    let started = Instant::now();
    let rows = guard(&e, until(SECOND), &stops)
        .observe(&zone(), &[question()])
        .await
        .unwrap();
    assert_eq!(started.elapsed(), SECOND);
    assert_eq!(rows[0].1[0], Answer::Timeout);

    // The signal's deadline first: a stop with that cause.
    let stops = [StopSignal::after(SECOND)];
    let started = Instant::now();
    let (cause, detail, _, rows) = stopped(
        guard(&e, until(SECOND * 2), &stops)
            .observe(&zone(), &[question()])
            .await,
    );
    assert_eq!(started.elapsed(), SECOND);
    assert_eq!(cause, StopCause::Deadline);
    assert_eq!(detail, at::IN_FLIGHT);
    assert_eq!(rows[0].1[0], Answer::Stopped);

    // The signal fired before both.
    let stop = StopSignal::after(SECOND * 5);
    let stops = [stop.clone()];
    let g = guard(&e, until(SECOND * 5), &stops);
    let started = Instant::now();
    let zone_name = zone();
    let expected = present_v();
    let short = options(SECOND * 60, SECOND);
    let (result, ()) = tokio::join!(g.wait(&zone_name, &expected, &short), fire(&stop, SECOND));
    assert_eq!(started.elapsed(), SECOND);
    let (cause, _, report, _) = stopped(result);
    assert_eq!(cause, StopCause::Signal);
    assert!(!report.unwrap().deadline_reached);

    // A wait whose view deadline comes before the stop ends as a timeout of the deadline.
    txt(&e, server, "other");
    let stops = [StopSignal::after(SECOND * 60)];
    let err = guard(&e, until(SECOND * 3), &stops)
        .wait(&zone(), &present_v(), &options(SECOND * 600, SECOND * 2))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, InspectorError::Timeout { report } if report.deadline_reached),
        "{err:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_view_with_two_signals_observes_each() {
    let server = addr(1);
    let e = static_engine(&[server]);
    e.transport
        .on(server, NAME, RecordType::TXT, Behavior::Hang);
    let (first, second) = (StopSignal::new(), StopSignal::after(SECOND * 30));
    let stops = [first, second.clone()];
    let g = guard(&e, None, &stops);
    let one = question();
    let (answer, ()) = tokio::join!(g.query_server(server, &one), fire(&second, SECOND));
    assert_eq!(answer, Answer::Stopped);
    let started = Instant::now();
    let fresh = [StopSignal::new(), StopSignal::after(SECOND * 2)];
    let (cause, ..) = stopped(
        guard(&e, None, &fresh)
            .observe(&zone(), &[question()])
            .await,
    );
    assert_eq!(cause, StopCause::Deadline);
    assert_eq!(started.elapsed(), SECOND * 2);
}

// ---------------------------------------------------------------------------------------------
// What a stopped or dropped call leaves

#[tokio::test(start_paused = true)]
async fn a_dropped_call_under_a_signal_leaves_nothing_in_flight() {
    let server = addr(1);
    let e = static_engine(&[server]);
    e.transport
        .on(server, NAME, RecordType::TXT, Behavior::Hang);
    let stop = StopSignal::new();
    let stops = [stop.clone()];
    let g = guard(&e, None, &stops);
    let options = options(SECOND * 3600, SECOND);
    let cut = tokio::time::timeout(SECOND, g.wait(&zone(), &present_v(), &options)).await;
    assert!(cut.is_err());
    assert_eq!(e.transport.in_flight(), 0);
    // The signal fires after the drop: nothing is woken, nothing is sent.
    stop.stop();
    tokio::time::advance(SECOND * 10).await;
    assert_eq!(e.transport.total_calls(), 1);
    // A call outside any signal, after it, runs as before.
    txt(&e, server, "v");
    guard(&e, None, &[])
        .wait(&zone(), &present_v(), &options)
        .await
        .unwrap();
}

#[test]
fn the_stopped_error_is_retryable_and_names_its_cause() {
    let err = InspectorError::stopped(StopCause::Deadline, at::PAUSE);
    assert!(err.is_retryable());
    assert_eq!(
        err.to_string(),
        format!("the call was stopped (deadline): {}", at::PAUSE)
    );
}

#[test]
fn the_futures_under_a_signal_are_send() {
    fn assert_send<T: Send>(_: &T) {}
    let e = static_engine(&[addr(1)]);
    let stops = [StopSignal::new()];
    let g = guard(&e, None, &stops);
    let zone = zone();
    let options = WaitOptions::new(SECOND);
    let expectations = present_v();
    assert_send(&g.wait(&zone, &expectations, &options));
    assert_send(&g.resolve(&question()));
    assert_send(&g.cname(&zone));
}
