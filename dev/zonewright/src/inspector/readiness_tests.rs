//! Offline readiness tests over the scripted transport and a paused clock.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::time::Instant;

use super::exchange::{Failure, Reply};
use super::testing::{Behavior, Fake, addr, config_with, data, negative, nodata, ok, rec, wire};
use super::within::Guard;
use super::{
    Answer, Condition, Engine, Expectation, InspectorError, NameServer, NsDiscovery, Question,
    ReadinessResetSource, Report, WaitOptions,
};
use crate::name::DomainName;
use crate::record::RecordType;
use crate::{ReadinessPolicy, StopSignal};

const NAME: &str = "_acme-challenge.example.org";
const SECOND: Duration = Duration::from_secs(1);

fn name(text: &str) -> DomainName {
    DomainName::parse(text).unwrap()
}

fn expectation(text: &str) -> Expectation {
    Expectation::new(
        Question::new(name(text), RecordType::TXT),
        Condition::Present(vec![
            data(RecordType::TXT, "\"a\""),
            data(RecordType::TXT, "\"b\""),
        ]),
    )
}

fn answer(text: &str, values: &[&str]) -> Result<Reply, Failure> {
    ok(values
        .iter()
        .map(|value| rec(text, RecordType::TXT, 60, &format!("\"{value}\"")))
        .collect())
}

fn engine(servers: &[SocketAddr], resolvers: &[SocketAddr]) -> Engine<Fake> {
    let mut config = config_with(resolvers.to_vec());
    config.discovery =
        NsDiscovery::Static(servers.iter().map(|s| NameServer::new(None, *s)).collect());
    Engine::new(config, Fake::default()).unwrap()
}

impl Engine<Fake> {
    async fn wait_ready(
        &self,
        zone: &DomainName,
        expectation: &Expectation,
        original: &DomainName,
        policy: &ReadinessPolicy,
        options: &WaitOptions,
        until: super::Until,
    ) -> Result<Report, InspectorError> {
        Guard {
            engine: self,
            until,
            stops: &[],
        }
        .wait_ready(zone, expectation, original, policy, options)
        .await
    }
}

fn options(timeout: u64, interval: u64) -> WaitOptions {
    WaitOptions {
        interval: Duration::from_secs(interval),
        jitter_percent: 0,
        ..WaitOptions::new(Duration::from_secs(timeout))
    }
}

#[tokio::test(start_paused = true)]
async fn split_values_between_resolvers_do_not_count_as_agreement() {
    let (ns, first, second) = (addr(1), addr(9), addr(10));
    let e = engine(&[ns], &[first, second]);
    e.transport
        .reply(ns, NAME, RecordType::TXT, answer(NAME, &["a", "b"]));
    e.transport
        .reply(first, NAME, RecordType::TXT, answer(NAME, &["a"]));
    e.transport
        .reply(second, NAME, RecordType::TXT, answer(NAME, &["b"]));
    let report = timeout(
        e.wait_ready(
            &name("example.org"),
            &expectation(NAME),
            &name(NAME),
            &ReadinessPolicy::new(SECOND, 2),
            &options(2, 1),
            None,
        )
        .await,
    );
    assert_eq!(report.readiness.unwrap().first_agreement_after, None);
}

#[tokio::test(start_paused = true)]
async fn a_slow_round_must_start_after_the_window() {
    let ns = addr(1);
    let e = engine(&[ns], &[]);
    e.transport
        .reply(ns, NAME, RecordType::TXT, answer(NAME, &["a", "b"]));
    *e.transport.delay.lock().unwrap() = SECOND * 2;
    let report = e
        .wait_ready(
            &name("example.org"),
            &expectation(NAME),
            &name(NAME),
            &ReadinessPolicy::new(SECOND * 3, 0),
            &options(20, 1),
            None,
        )
        .await
        .unwrap();
    // The second round starts one second after the first ended; its slow answer is not
    // evidence that the window had elapsed before that round began.
    assert!(report.rounds >= 3, "{report:?}");
}

#[tokio::test(start_paused = true)]
async fn readiness_timeout_is_not_restarted_at_first_agreement() {
    let ns = addr(1);
    let e = engine(&[ns], &[]);
    e.transport.on(
        ns,
        NAME,
        RecordType::TXT,
        Behavior::Seq(vec![nodata(), nodata(), answer(NAME, &["a", "b"])]),
    );
    let started = Instant::now();
    let report = timeout(
        e.wait_ready(
            &name("example.org"),
            &expectation(NAME),
            &name(NAME),
            &ReadinessPolicy::new(SECOND * 10, 0),
            &options(5, 1),
            None,
        )
        .await,
    );
    assert!(started.elapsed() <= SECOND * 5);
    assert_eq!(
        report.readiness.unwrap().first_agreement_after,
        Some(SECOND * 2)
    );
}

fn timeout(result: Result<Report, InspectorError>) -> Report {
    match result {
        Err(InspectorError::Timeout { report }) => report,
        other => panic!("expected timeout: {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn zero_policy_is_legacy_and_sends_no_recursive_queries() {
    let (ns, resolver) = (addr(1), addr(9));
    let e = engine(&[ns], &[resolver]);
    e.transport.reply(
        ns,
        NAME,
        RecordType::TXT,
        answer(NAME, &["a", "b", "extra"]),
    );
    let report = e
        .wait_ready(
            &name("example.org"),
            &expectation(NAME),
            &name(NAME),
            &ReadinessPolicy::new(Duration::ZERO, 0),
            &options(0, 5),
            None,
        )
        .await
        .unwrap();
    assert_eq!(report.rounds, 1);
    assert!(report.readiness.is_none());
    assert_eq!(e.transport.total_calls(), 1);
}

#[tokio::test(start_paused = true)]
async fn rollback_restarts_the_window_and_preserves_last_reset() {
    let (ns, resolver) = (addr(1), addr(9));
    let e = engine(&[ns], &[resolver]);
    // At 0 and 5/10/15 both values hold; at 20 one disappears; at 35 it returns.
    let mut sequence = vec![answer(NAME, &["a", "b", "extra"]); 4];
    sequence.extend(vec![answer(NAME, &["a"]); 3]);
    sequence.push(answer(NAME, &["a", "b", "extra"]));
    e.transport
        .on(ns, NAME, RecordType::TXT, Behavior::Seq(sequence));
    e.transport.reply(
        resolver,
        NAME,
        RecordType::TXT,
        answer(NAME, &["a", "b", "extra"]),
    );
    let report = e
        .wait_ready(
            &name("example.org"),
            &expectation(NAME),
            &name(NAME),
            &ReadinessPolicy::new(SECOND * 60, 1),
            &options(120, 5),
            None,
        )
        .await
        .unwrap();
    assert_eq!(report.elapsed, SECOND * 95);
    let readiness = report.readiness.unwrap();
    assert_eq!(readiness.first_agreement_after, Some(Duration::ZERO));
    assert_eq!(readiness.active_since, Some(SECOND * 35));
    assert_eq!(readiness.confirmed_for, SECOND * 60);
    assert_eq!(readiness.resets, 1);
    assert_eq!(readiness.last_reset.unwrap().after, SECOND * 20);
}

#[tokio::test(start_paused = true)]
async fn fixed_resolvers_must_each_contain_both_values_in_the_same_answer() {
    for bad in [
        negative("example.org", false, false),
        negative("example.org", true, false),
        answer(NAME, &["a"]),
        Err(Failure::Timeout),
    ] {
        let (ns, first, second, substitute) = (addr(1), addr(9), addr(10), addr(11));
        let e = engine(&[ns], &[first, second, substitute]);
        e.transport
            .reply(ns, NAME, RecordType::TXT, answer(NAME, &["a", "b"]));
        e.transport.reply(
            first,
            NAME,
            RecordType::TXT,
            answer(NAME, &["a", "b", "extra"]),
        );
        e.transport.reply(second, NAME, RecordType::TXT, bad);
        e.transport
            .reply(substitute, NAME, RecordType::TXT, answer(NAME, &["a", "b"]));
        let report = timeout(
            e.wait_ready(
                &name("example.org"),
                &expectation(NAME),
                &name(NAME),
                &ReadinessPolicy::new(SECOND, 2),
                &options(2, 1),
                None,
            )
            .await,
        );
        assert!(report.readiness.is_some());
        assert!(
            !e.transport
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|(server, _)| *server == substitute)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn recursive_queries_are_gated_by_authoritative_success_in_every_round() {
    let (ns, resolver) = (addr(1), addr(9));
    let e = engine(&[ns], &[resolver]);
    e.transport.on(
        ns,
        NAME,
        RecordType::TXT,
        Behavior::Seq(vec![
            nodata(),
            answer(NAME, &["a", "b"]),
            nodata(),
            answer(NAME, &["a", "b"]),
        ]),
    );
    e.transport
        .reply(resolver, NAME, RecordType::TXT, answer(NAME, &["a", "b"]));
    let report = e
        .wait_ready(
            &name("example.org"),
            &expectation(NAME),
            &name(NAME),
            &ReadinessPolicy::new(SECOND, 1),
            &options(10, 1),
            None,
        )
        .await
        .unwrap();
    assert_eq!(report.rounds, 5);
    assert_eq!(e.transport.total_calls(), 8);
    assert_eq!(report.readiness.unwrap().resets, 1);
}

#[tokio::test(start_paused = true)]
async fn declining_name_server_coverage_resets_the_window() {
    let (first, second) = (addr(1), addr(2));
    let mut config = config_with(Vec::new());
    config.discovery = NsDiscovery::Static(vec![
        NameServer::new(None, first),
        NameServer::new(None, second),
    ]);
    config.report_no_route = true;
    let e = Engine::new(config, Fake::default()).unwrap();
    e.transport
        .reply(first, NAME, RecordType::TXT, answer(NAME, &["a", "b"]));
    e.transport.on(
        second,
        NAME,
        RecordType::TXT,
        Behavior::Seq(vec![
            answer(NAME, &["a", "b"]),
            Err(Failure::Unsendable("no route".into())),
        ]),
    );
    let mut opts = options(4, 1);
    opts.ignore_unaskable_name_servers = true;
    let discovery = e.discovery(&name("example.org"), None).await.unwrap();
    let guard = Guard {
        engine: &e,
        until: None,
        stops: &[],
    };
    let report = timeout(
        guard
            .wait_ready_at(
                &discovery,
                &expectation(NAME),
                &name(NAME),
                &ReadinessPolicy::new(SECOND * 2, 0),
                &opts,
            )
            .await,
    );
    let readiness = report.readiness.unwrap();
    assert_eq!(readiness.first_agreement_after, Some(Duration::ZERO));
    assert!(readiness.resets >= 1);
    assert!(readiness.last_reset.is_some());
}

#[tokio::test(start_paused = true)]
async fn repeated_name_server_divergence_keeps_the_last_reset_after_progress() {
    let (first, second) = (addr(1), addr(2));
    let e = engine(&[first, second], &[]);
    e.transport.on(
        first,
        NAME,
        RecordType::TXT,
        Behavior::Seq(vec![
            answer(NAME, &["a", "b"]),
            answer(NAME, &["a", "b"]),
            answer(NAME, &["a", "b"]),
            answer(NAME, &["a"]),
            answer(NAME, &["a", "b"]),
        ]),
    );
    e.transport.on(
        second,
        NAME,
        RecordType::TXT,
        Behavior::Seq(vec![
            answer(NAME, &["a", "b"]),
            nodata(),
            answer(NAME, &["a", "b"]),
        ]),
    );
    let report = timeout(
        e.wait_ready(
            &name("example.org"),
            &expectation(NAME),
            &name(NAME),
            &ReadinessPolicy::new(SECOND * 10, 0),
            &options(5, 1),
            None,
        )
        .await,
    );
    let readiness = report.readiness.unwrap();
    assert_eq!(readiness.resets, 2);
    assert_eq!(readiness.first_agreement_after, Some(Duration::ZERO));
    assert_eq!(readiness.active_since, Some(SECOND * 4));
    let reset = readiness.last_reset.unwrap();
    assert!(
        matches!(reset.source, ReadinessResetSource::NameServer(ref ns) if ns.query_addr() == Some(first))
    );
    assert_eq!(reset.after, SECOND * 3);
    assert!(
        matches!(reset.answer, Answer::Records { ref records, .. } if records == &[data(RecordType::TXT, "\"a\"")])
    );
}

#[tokio::test(start_paused = true)]
async fn cancellation_during_a_recursive_query_keeps_the_last_dns_reset() {
    let (ns, resolver) = (addr(1), addr(9));
    let e = engine(&[ns], &[resolver]);
    let both = answer(NAME, &["a", "b"]);
    e.transport.reply(ns, NAME, RecordType::TXT, both.clone());
    e.transport.on(
        resolver,
        NAME,
        RecordType::TXT,
        Behavior::Seq(vec![both.clone(), nodata(), both]),
    );
    e.transport.slow(resolver, SECOND);
    // Rounds finish at 1, 3 (reset), 5 (new window). Stop midway through the fourth.
    let stops = [StopSignal::after(Duration::from_millis(6500))];
    let result = Guard {
        engine: &e,
        until: None,
        stops: &stops,
    }
    .wait_ready(
        &name("example.org"),
        &expectation(NAME),
        &name(NAME),
        &ReadinessPolicy::new(SECOND * 10, 1),
        &options(30, 1),
    )
    .await;
    let Err(InspectorError::Stopped {
        report: Some(report),
        ..
    }) = result
    else {
        panic!("expected a stopped wait, got {result:?}");
    };
    let ready = report.readiness.unwrap();
    assert_eq!(ready.resolvers[0].answer, Some(Answer::Stopped));
    assert_eq!(ready.active_since, Some(SECOND * 5));
    assert_eq!(ready.resets, 1);
    let reset = ready.last_reset.unwrap();
    assert!(matches!(reset.source, ReadinessResetSource::Resolver(address) if address == resolver));
    assert_eq!(reset.answer, Answer::NoData);
    assert_eq!(reset.after, SECOND * 3);
    assert_eq!(e.transport.in_flight(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_hanging_resolver_cannot_outlive_the_readiness_budget() {
    let (ns, resolver) = (addr(1), addr(9));
    let e = engine(&[ns], &[resolver]);
    e.transport
        .reply(ns, NAME, RecordType::TXT, answer(NAME, &["a", "b"]));
    e.transport
        .on(resolver, NAME, RecordType::TXT, Behavior::Hang);
    let started = Instant::now();
    let report = timeout(
        e.wait_ready(
            &name("example.org"),
            &expectation(NAME),
            &name(NAME),
            &ReadinessPolicy::new(SECOND, 1),
            &options(2, 1),
            None,
        )
        .await,
    );
    assert_eq!(started.elapsed(), SECOND * 2);
    assert_eq!(
        report.readiness.unwrap().resolvers[0].answer,
        Some(Answer::Timeout)
    );
    assert_eq!(e.transport.in_flight(), 0);
}

#[tokio::test(start_paused = true)]
async fn readiness_questions_respect_configured_limits_before_sending() {
    let (first, second, resolver) = (addr(1), addr(2), addr(9));
    for (max_questions, max_questions_per_round) in [(1, 3), (2, 2)] {
        let mut config = config_with(vec![resolver]);
        config.discovery = NsDiscovery::Static(vec![
            NameServer::new(None, first),
            NameServer::new(None, second),
        ]);
        config.max_questions = max_questions;
        config.max_questions_per_round = max_questions_per_round;
        let e = Engine::new(config, Fake::default()).unwrap();
        let result = e
            .wait_ready(
                &name("example.org"),
                &expectation(NAME),
                &name(NAME),
                &ReadinessPolicy::new(SECOND, 1),
                &options(10, 1),
                None,
            )
            .await;
        assert!(
            matches!(result, Err(InspectorError::InvalidInput { .. })),
            "{result:?}"
        );
        assert_eq!(e.transport.total_calls(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn recursive_question_uses_original_name_and_authoritative_uses_target() {
    let (ns, resolver) = (addr(1), addr(9));
    let target = "challenge.example.net";
    let e = engine(&[ns], &[resolver]);
    e.transport
        .reply(ns, target, RecordType::TXT, answer(target, &["a", "b"]));
    // A recursive response to the original owner may contain the CNAME and target records.
    e.transport.reply(
        resolver,
        NAME,
        RecordType::TXT,
        ok(vec![
            rec(NAME, RecordType::CNAME, 60, "challenge.example.net."),
            rec(target, RecordType::TXT, 60, "\"a\""),
            rec(target, RecordType::TXT, 60, "\"b\""),
        ]),
    );
    let _ = e
        .wait_ready(
            &name("example.net"),
            &expectation(target),
            &name(NAME),
            &ReadinessPolicy::new(Duration::ZERO, 1),
            &options(2, 1),
            None,
        )
        .await
        .unwrap();
    let calls = e.transport.calls.lock().unwrap();
    assert!(
        calls
            .iter()
            .any(|(server, ask)| *server == ns && ask.name == wire(target))
    );
    assert!(
        calls
            .iter()
            .any(|(server, ask)| *server == resolver && ask.name == wire(NAME))
    );
}

#[tokio::test(start_paused = true)]
async fn insufficient_resolvers_are_rejected_without_queries() {
    let e = engine(&[addr(1)], &[addr(9)]);
    let result = e
        .wait_ready(
            &name("example.org"),
            &expectation(NAME),
            &name(NAME),
            &ReadinessPolicy::new(SECOND, 2),
            &options(10, 1),
            None,
        )
        .await;
    assert!(
        matches!(result, Err(InspectorError::InvalidInput { .. })),
        "{result:?}"
    );
    assert_eq!(e.transport.total_calls(), 0);
}

#[tokio::test(start_paused = true)]
async fn readiness_obeys_the_shared_deadline_and_stop() {
    let (ns, resolver) = (addr(1), addr(9));
    let e = engine(&[ns], &[resolver]);
    e.transport
        .reply(ns, NAME, RecordType::TXT, answer(NAME, &["a", "b"]));
    e.transport
        .reply(resolver, NAME, RecordType::TXT, answer(NAME, &["a", "b"]));
    let policy = ReadinessPolicy::new(SECOND * 60, 1);
    let opts = options(120, 5);
    let started = Instant::now();
    let guard = Guard {
        engine: &e,
        until: Some(started + SECOND * 12),
        stops: &[],
    };
    let report = timeout(
        guard
            .wait_ready(
                &name("example.org"),
                &expectation(NAME),
                &name(NAME),
                &policy,
                &opts,
            )
            .await,
    );
    assert!(report.deadline_reached);
    assert!(started.elapsed() <= SECOND * 12);
    let signal = StopSignal::after(SECOND * 7);
    let stops = [signal];
    let guard = Guard {
        engine: &e,
        until: None,
        stops: &stops,
    };
    let started = Instant::now();
    let result = guard
        .wait_ready(
            &name("example.org"),
            &expectation(NAME),
            &name(NAME),
            &policy,
            &opts,
        )
        .await;
    assert!(
        matches!(
            result,
            Err(InspectorError::Stopped {
                report: Some(_),
                ..
            })
        ),
        "{result:?}"
    );
    assert_eq!(started.elapsed(), SECOND * 7);
    assert_eq!(e.transport.in_flight(), 0);
}
