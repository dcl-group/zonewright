//! One deadline and one stop for several calls (design sections 8.11 and 8.15).

use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::task::Poll;
use std::time::Duration;

use tokio::time::Instant;

use super::exchange::Transport;
use super::wait::{WaitTarget, WaitTiming};
use super::{
    Answer, ChainEnd, Discovery, Engine, Expectation, Inspector, InspectorError, NameServer,
    Question, Report, Resolution, Until, WaitOptions,
};
use crate::ReadinessPolicy;
use crate::dns01::{CnameLookup, LookupError};
use crate::name::DomainName;
use crate::stop::{self, StopSignal};

/// Polls work only while the deadline has time left. A ready reply and an elapsed deadline
/// can be observed on the same poll after the task has been suspended.
pub(crate) async fn before<F: Future>(at: Instant, mut work: Pin<&mut F>) -> Option<F::Output> {
    let mut timer = pin!(tokio::time::sleep_until(at));
    poll_fn(|cx| {
        if Instant::now() >= at || timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        work.as_mut().poll(cx).map(Some)
    })
    .await
}

/// An [`Inspector`] with a deadline, a stop, or both: the result of [`Inspector::within`] and
/// [`Inspector::with_stop`].
///
/// Every call made through one `Within` ends by the same instant, the budget given to
/// [`Inspector::within`] counted from that call. That makes the budget one for a whole check:
/// discovery, the questions to the name servers or the resolvers, and every link of a CNAME
/// chain that [`follow_cname`](crate::dns01::follow_cname) follows through it.
///
/// The deadline shortens calls and changes nothing else. A question still has
/// [`query_timeout`](super::InspectorConfig::query_timeout) at most, a discovery
/// [`discovery_timeout`](super::InspectorConfig::discovery_timeout) at most. What the deadline
/// cuts is reported as what was not obtained, never as absence:
///
/// - a question without an answer by the deadline is [`Answer::Timeout`], and so is a question
///   the deadline left no time to send; the answers that arrived in time stay in the result;
/// - a discovery that is not finished is [`InspectorError::NoNameServers`] with the cause
///   [`DiscoveryFailure::TimedOut`](super::DiscoveryFailure::TimedOut), and nothing of it is
///   cached;
/// - a CNAME lookup that is not decided is a [`LookupError`]: a resolver without an answer by
///   the deadline gave no vote;
/// - a walk of [`Within::resolve`] ends where the deadline finds it: with the rows of the name
///   it was asking, or with [`ChainEnd::Failed`](super::ChainEnd::Failed) holding the timed-out
///   discovery of the name it was about to ask. The links before it are kept.
///
/// [`Within::remaining`] tells a row cut by the deadline from a server that did not answer:
/// when it is zero after a call, the deadline passed during that call.
///
/// A wait keeps its own timeout and gets the deadline as a second bound: [`Within::wait`] and
/// [`Within::wait_at`] end at whichever comes first, and the report says when it was the
/// deadline ([`Report::deadline_reached`]).
/// With a non-default readiness policy, [`Within::wait_ready`] and [`Within::wait_ready_at`]
/// count their own timeout from the start of the operation, before any discovery.
///
/// # A stop
///
/// With a [`StopSignal`] ([`Within::with_stop`], [`Inspector::with_stop`]), every call made
/// through the view also ends at its next safe point once the signal fires or the signal's
/// deadline passes (design section 8.15): at its start; before each question, which is then
/// not sent; while a question is in flight, which is abandoned; in a discovery, which is
/// abandoned and caches nothing; before each round of a wait and in the pause between two
/// rounds; and before each name of a chain of [`Within::resolve`] and each link that
/// [`follow_cname`](crate::dns01::follow_cname) follows through the view. Every call only reads
/// DNS: nothing is settled, nothing is left half done, and no question of the call is in
/// flight once it has returned. A call whose questions all had their answers before the stop
/// returns what it would have returned without it.
///
/// What a stopped call returns, by call:
///
/// - [`Within::wait`], [`Within::wait_at`], [`Within::observe`], [`Within::observe_at`],
///   [`Within::discover`], [`Within::discover_zone_of`] and [`Within::name_servers`]:
///   [`InspectorError::Stopped`] with the cause, and for a wait the report of its last round
///   (`report`), for an observation the rows of its round (`rows`), when one ran;
/// - [`Within::resolve`]: `Ok` with [`ChainEnd::Stopped`], the links walked before the stop
///   and, when a round of the last name was cut, that name's link with the answers that
///   arrived;
/// - [`Within::query_server`] and [`Within::query_recursive`]: [`Answer::Stopped`] for every
///   question without an answer;
/// - the CNAME lookup: a [`LookupError`] that says the lookup was stopped.
///
/// A question the stop cut is [`Answer::Stopped`], never [`Answer::Timeout`]. The deadline of
/// the view and the stop compose: the earlier of the view's deadline and the signal's
/// deadline, or the signal fired before either, ends the call, and the result says which
/// ([`Report::deadline_reached`] for the view's deadline, [`InspectorError::Stopped`] with its
/// `cause` for the signal). At the same instant, the stop. A reply still pending when the
/// deadline is observed times out, even if the same poll could read the packet.
/// [`Within::remaining`] counts the view's own deadline only.
#[derive(Clone, Debug)]
pub struct Within<'a> {
    inspector: &'a Inspector,
    /// `None` when the instant cannot be represented: such a deadline never comes.
    deadline: Until,
    /// The signals every call observes; empty without a stop.
    stops: Vec<StopSignal>,
}

impl<'a> Within<'a> {
    pub(crate) fn new(inspector: &'a Inspector, budget: Duration) -> Within<'a> {
        Within {
            inspector,
            deadline: Instant::now().checked_add(budget),
            stops: Vec::new(),
        }
    }

    /// A view without a deadline and without a stop.
    pub(crate) fn unbounded(inspector: &'a Inspector) -> Within<'a> {
        Within {
            inspector,
            deadline: None,
            stops: Vec::new(),
        }
    }

    /// The same view with every call also under `stop` (design section 8.15): it ends at its
    /// next safe point once the signal fires or the signal's deadline passes, with what it
    /// gathered so far (see "A stop" above). A view given several signals observes each of
    /// them. The grace period of a signal changes nothing here: the inspector only reads, and
    /// has nothing to settle.
    ///
    /// ```
    /// use std::time::Duration;
    /// use zonewright::StopSignal;
    /// use zonewright::inspector::{Inspector, InspectorConfig};
    ///
    /// let inspector = Inspector::new(InspectorConfig::default())?;
    /// let shutdown = StopSignal::new();
    /// // Eight seconds for the check, and an end to it on shutdown.
    /// let check = inspector.within(Duration::from_secs(8)).with_stop(shutdown.clone());
    /// assert!(!check.is_stopped());
    /// shutdown.stop();
    /// assert!(check.is_stopped());
    /// # Ok::<(), zonewright::inspector::InspectorError>(())
    /// ```
    #[must_use]
    pub fn with_stop(mut self, stop: StopSignal) -> Within<'a> {
        self.stops.push(stop);
        self
    }

    /// True once a signal of the view has fired or its deadline has passed. A call reports the
    /// view's own deadline if it passed before the stop. See [`Within::remaining`] for the
    /// view's deadline.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.stops.iter().any(StopSignal::is_stopped)
    }

    /// The time left until the deadline of the view; zero once it has passed. A view made by
    /// [`Inspector::with_stop`] has none: [`Duration::MAX`]. The deadline of a
    /// [`StopSignal`] is not counted here ([`StopSignal::remaining`]).
    #[must_use]
    pub fn remaining(&self) -> Duration {
        match self.deadline {
            Some(at) => at.saturating_duration_since(Instant::now()),
            None => Duration::MAX,
        }
    }

    /// The calls at the level of the engine.
    fn guard(&self) -> Guard<'_, super::exchange::NetTransport> {
        Guard {
            engine: &self.inspector.engine,
            until: self.deadline,
            stops: &self.stops,
        }
    }

    /// [`Inspector::name_servers`], ended by the deadline or the stop.
    pub async fn name_servers(&self, zone: &DomainName) -> Result<Vec<NameServer>, InspectorError> {
        Ok(self.discover(zone).await?.into_servers())
    }

    /// [`Inspector::discover`], ended by the deadline or the stop.
    pub async fn discover(&self, zone: &DomainName) -> Result<Discovery, InspectorError> {
        self.guard().discover(zone).await
    }

    /// [`Inspector::discover_zone_of`], ended by the deadline or the stop.
    pub async fn discover_zone_of(&self, name: &DomainName) -> Result<Discovery, InspectorError> {
        self.guard().discover_zone_of(name).await
    }

    /// [`Inspector::discover_zone_for`], ended by the deadline or the stop.
    pub async fn discover_zone_for(
        &self,
        question: &Question,
    ) -> Result<Discovery, InspectorError> {
        self.guard().discover_zone_for(question).await
    }

    /// [`Inspector::resolve`], with the deadline over the whole walk: the discovery for every
    /// name and every question share it. A stop ends the walk with [`ChainEnd::Stopped`].
    pub async fn resolve(&self, question: &Question) -> Result<Resolution, InspectorError> {
        self.guard().resolve(question).await
    }

    /// [`Inspector::wait`] under the deadline: discovery counts against it, and the wait
    /// ends at the earlier of its own [`WaitOptions::timeout`], counted from the first round,
    /// and the deadline.
    ///
    /// What the deadline changes, and nothing else:
    ///
    /// - Discovery that is not finished by the deadline is
    ///   [`InspectorError::NoNameServers`] with the cause
    ///   [`DiscoveryFailure::TimedOut`](super::DiscoveryFailure::TimedOut); no round ran, so
    ///   there is no report.
    /// - A round is cut at the deadline. The answers that arrived count: when they satisfy
    ///   every expectation at every server the wait succeeds. Otherwise it ends in
    ///   [`InspectorError::Timeout`] whose report has [`Report::deadline_reached`] set, and in
    ///   which a question without an answer by the deadline is [`Answer::Timeout`].
    /// - No round starts at or after the deadline: when the pause before the next round
    ///   would reach it, the wait ends at once with the report of the round it has and
    ///   [`Report::deadline_reached`] set, without sleeping the rest of the budget away.
    /// - At least one round still runs. With the budget already spent it sends nothing:
    ///   every row is [`Answer::Timeout`] and [`Report::deadline_reached`] is set.
    ///
    /// When the wait's own timeout ends it first, the result is that of [`Inspector::wait`],
    /// and [`Report::deadline_reached`] is false.
    ///
    /// A stop ends the wait in [`InspectorError::Stopped`]: in the pause between two rounds
    /// at once, with the report of the last round; in a round, with that round's report, the
    /// questions without an answer being [`Answer::Stopped`]; in discovery, without a report.
    /// A round whose answers satisfy every expectation still succeeds.
    pub async fn wait(
        &self,
        zone: &DomainName,
        expectations: &[Expectation],
        options: &WaitOptions,
    ) -> Result<Report, InspectorError> {
        self.guard().wait(zone, expectations, options).await
    }

    /// [`Inspector::wait_at`] under the deadline, as [`Within::wait`] without the discovery.
    pub async fn wait_at(
        &self,
        servers: &Discovery,
        expectations: &[Expectation],
        options: &WaitOptions,
    ) -> Result<Report, InspectorError> {
        self.guard().wait_at(servers, expectations, options).await
    }

    /// [`Inspector::wait_ready`] with this view's deadline and stop signals. A non-default
    /// policy uses the earlier of the view deadline and [`WaitOptions::timeout`] from the start
    /// of the operation. A default policy is equivalent to [`Self::wait`] for one expectation.
    pub async fn wait_ready(
        &self,
        zone: &DomainName,
        expectation: &Expectation,
        original_name: &DomainName,
        policy: &ReadinessPolicy,
        options: &WaitOptions,
    ) -> Result<Report, InspectorError> {
        self.guard()
            .wait_ready(zone, expectation, original_name, policy, options)
            .await
    }

    /// [`Self::wait_ready`] for a previously discovered list, without discovery.
    pub async fn wait_ready_at(
        &self,
        discovery: &Discovery,
        expectation: &Expectation,
        original_name: &DomainName,
        policy: &ReadinessPolicy,
        options: &WaitOptions,
    ) -> Result<Report, InspectorError> {
        self.guard()
            .wait_ready_at(discovery, expectation, original_name, policy, options)
            .await
    }

    /// [`Inspector::query_server`], ended by the deadline, or by the stop with
    /// [`Answer::Stopped`].
    pub async fn query_server(&self, server: SocketAddr, question: &Question) -> Answer {
        self.guard().query_server(server, question).await
    }

    /// [`Inspector::query_recursive`], ended by the deadline, or by the stop with
    /// [`Answer::Stopped`] for each resolver without an answer.
    pub async fn query_recursive(&self, question: &Question) -> Vec<(SocketAddr, Answer)> {
        self.guard().query_recursive(question).await
    }

    /// [`Inspector::observe`], discovery included, ended by the deadline or the stop.
    pub async fn observe(
        &self,
        zone: &DomainName,
        questions: &[Question],
    ) -> Result<Vec<(NameServer, Vec<Answer>)>, InspectorError> {
        self.guard().observe(zone, questions).await
    }

    /// [`Inspector::observe_at`], ended by the deadline or the stop.
    pub async fn observe_at(
        &self,
        servers: &Discovery,
        questions: &[Question],
    ) -> Result<Vec<(NameServer, Vec<Answer>)>, InspectorError> {
        self.guard().observe_at(servers, questions).await
    }
}

impl CnameLookup for Within<'_> {
    /// The CNAME lookup of the [`Inspector`], ended by the deadline or the stop. A chain
    /// followed through one `Within` shares the deadline over all of its links, and a stop
    /// ends it before its next link.
    async fn cname(&self, name: &DomainName) -> Result<Option<DomainName>, LookupError> {
        self.guard().cname(name).await
    }
}

/// The calls of a [`Within`] at the level of the engine, over any transport: the deadline, the
/// signals, and what a call the stop ended returns (design section 8.15). The tests run it over
/// the fake transport.
pub(crate) struct Guard<'a, T> {
    pub(crate) engine: &'a Engine<T>,
    pub(crate) until: Until,
    pub(crate) stops: &'a [StopSignal],
}

/// The text of a CNAME lookup the stop ended.
fn lookup_stopped(cause: crate::StopCause, at: &str) -> LookupError {
    LookupError::new(format!("the lookup was stopped ({cause}): {at}"))
}

impl<T: Transport> Guard<'_, T> {
    /// Runs the future `make` builds under the signals; `Err` is a stop found at the start.
    async fn under<F: Future>(&self, make: impl FnOnce() -> F) -> Result<F::Output, crate::Error> {
        stop::run_all(self.stops, self.until, make).await
    }

    pub(crate) async fn discover(&self, zone: &DomainName) -> Result<Discovery, InspectorError> {
        self.under(|| async {
            self.engine
                .discovery(zone, self.until)
                .await
                .map_err(InspectorError::or_stopped)
        })
        .await
        .unwrap_or_else(|stopped| Err(InspectorError::stopped_by(&stopped)))
    }

    pub(crate) async fn discover_zone_of(
        &self,
        name: &DomainName,
    ) -> Result<Discovery, InspectorError> {
        self.under(|| async {
            self.engine
                .discovery_of(name, self.until)
                .await
                .map_err(InspectorError::or_stopped)
        })
        .await
        .unwrap_or_else(|stopped| Err(InspectorError::stopped_by(&stopped)))
    }

    pub(crate) async fn discover_zone_for(
        &self,
        question: &Question,
    ) -> Result<Discovery, InspectorError> {
        self.under(|| async {
            self.engine
                .discovery_for(question, self.until)
                .await
                .map_err(InspectorError::or_stopped)
        })
        .await
        .unwrap_or_else(|stopped| Err(InspectorError::stopped_by(&stopped)))
    }

    pub(crate) async fn resolve(&self, question: &Question) -> Result<Resolution, InspectorError> {
        self.under(|| self.engine.resolve(question, self.until))
            .await
            .unwrap_or_else(|stopped| {
                Ok(Resolution {
                    question: question.clone(),
                    links: Vec::new(),
                    end: ChainEnd::stopped_by(&question.name, &stopped),
                })
            })
    }

    pub(crate) async fn wait(
        &self,
        zone: &DomainName,
        expectations: &[Expectation],
        options: &WaitOptions,
    ) -> Result<Report, InspectorError> {
        self.under(|| async {
            self.engine
                .wait_until(zone, expectations, options, self.until)
                .await
                .map_err(InspectorError::or_stopped)
        })
        .await
        .unwrap_or_else(|stopped| Err(InspectorError::stopped_by(&stopped)))
    }

    pub(crate) async fn wait_at(
        &self,
        servers: &Discovery,
        expectations: &[Expectation],
        options: &WaitOptions,
    ) -> Result<Report, InspectorError> {
        self.under(|| async {
            self.engine
                .wait_at(servers, expectations, options, self.until)
                .await
                .map_err(InspectorError::or_stopped)
        })
        .await
        .unwrap_or_else(|stopped| Err(InspectorError::stopped_by(&stopped)))
    }

    pub(crate) async fn wait_ready(
        &self,
        zone: &DomainName,
        expectation: &Expectation,
        original_name: &DomainName,
        policy: &ReadinessPolicy,
        options: &WaitOptions,
    ) -> Result<Report, InspectorError> {
        self.ready(
            WaitTarget::Zone(zone),
            expectation,
            original_name,
            policy,
            options,
        )
        .await
    }

    pub(crate) async fn wait_ready_at(
        &self,
        discovery: &Discovery,
        expectation: &Expectation,
        original_name: &DomainName,
        policy: &ReadinessPolicy,
        options: &WaitOptions,
    ) -> Result<Report, InspectorError> {
        self.ready(
            WaitTarget::Discovered(discovery),
            expectation,
            original_name,
            policy,
            options,
        )
        .await
    }

    async fn ready(
        &self,
        target: WaitTarget<'_>,
        expectation: &Expectation,
        original_name: &DomainName,
        policy: &ReadinessPolicy,
        options: &WaitOptions,
    ) -> Result<Report, InspectorError> {
        let expectations = std::slice::from_ref(expectation);
        let (timing, readiness) = if *policy == ReadinessPolicy::DISABLED {
            (WaitTiming::legacy(self.until), None)
        } else {
            (
                WaitTiming::ready(options, self.until),
                Some((original_name, policy)),
            )
        };
        stop::run_all(self.stops, timing.until, || async {
            self.engine
                .wait_for(target, expectations, options, timing, readiness)
                .await
                .map_err(InspectorError::or_stopped)
        })
        .await
        .unwrap_or_else(|stopped| Err(InspectorError::stopped_by(&stopped)))
    }

    pub(crate) async fn query_server(&self, server: SocketAddr, question: &Question) -> Answer {
        self.under(|| self.engine.query_server(server, question, self.until))
            .await
            .unwrap_or(Answer::Stopped)
    }

    pub(crate) async fn query_recursive(&self, question: &Question) -> Vec<(SocketAddr, Answer)> {
        self.under(|| self.engine.query_recursive(question, self.until))
            .await
            .unwrap_or_else(|_| {
                self.engine
                    .config
                    .resolvers
                    .iter()
                    .map(|resolver| (*resolver, Answer::Stopped))
                    .collect()
            })
    }

    pub(crate) async fn observe(
        &self,
        zone: &DomainName,
        questions: &[Question],
    ) -> Result<Vec<(NameServer, Vec<Answer>)>, InspectorError> {
        self.under(|| async {
            self.engine
                .observe_until(zone, questions, self.until)
                .await
                .map_err(InspectorError::or_stopped)
        })
        .await
        .unwrap_or_else(|stopped| Err(InspectorError::stopped_by(&stopped)))
    }

    pub(crate) async fn observe_at(
        &self,
        servers: &Discovery,
        questions: &[Question],
    ) -> Result<Vec<(NameServer, Vec<Answer>)>, InspectorError> {
        self.under(|| async {
            self.engine
                .observe_at(servers, questions, self.until)
                .await
                .map_err(InspectorError::or_stopped)
        })
        .await
        .unwrap_or_else(|stopped| Err(InspectorError::stopped_by(&stopped)))
    }

    pub(crate) async fn cname(&self, name: &DomainName) -> Result<Option<DomainName>, LookupError> {
        self.under(|| async {
            self.engine
                .cname_until(name, self.until)
                .await
                .map_err(|error| match stop::first_observed() {
                    Some((cause, at)) => lookup_stopped(cause, at),
                    None => error,
                })
        })
        .await
        .unwrap_or_else(|stopped| {
            let cause = stopped.stop_cause().unwrap_or(crate::StopCause::Signal);
            let at = stopped
                .detail()
                .map_or(super::at::QUESTION, |detail| detail.as_str());
            Err(lookup_stopped(cause, at))
        })
    }
}

/// The deadline and the pinned source at the level of the engine, on tokio's paused clock: the
/// public types above only pass the deadline on.
#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::net::SocketAddr;
    use std::task::{Context, Waker};
    use std::time::Duration;

    use tokio::time::Instant;

    use crate::dns01::{CnameError, CnameLookup, LookupError, follow_cname};
    use crate::inspector::exchange::{Failure, Reply, ReplyRecord};
    use crate::inspector::testing::{Behavior, Fake, addr, config_with, data, nodata, ok, rec};
    use crate::inspector::{
        Answer, Condition, DiscoveryFailure, Engine, Expectation, InspectorConfig, InspectorError,
        NameServer, NsDiscovery, NsSource, Question, Until, WaitOptions,
    };
    use crate::name::DomainName;
    use crate::record::RecordType;
    use crate::{StopCause, StopSignal};

    use super::Guard;

    const NAME: &str = "_acme-challenge.example.org";

    fn zone() -> DomainName {
        DomainName::parse("example.org").unwrap()
    }

    fn name() -> DomainName {
        DomainName::parse(NAME).unwrap()
    }

    fn question(rtype: RecordType) -> Question {
        Question::new(name(), rtype)
    }

    fn after(budget: Duration) -> Until {
        Some(Instant::now() + budget)
    }

    #[tokio::test(start_paused = true)]
    async fn the_earlier_event_ends_the_question_even_when_both_are_ready() {
        let server = addr(1);
        let second = Duration::from_secs(1);
        for in_flight in [false, true] {
            for (stop_after, expected) in [
                (second, Answer::Stopped),
                (second * 2, Answer::Stopped),
                (second * 3, Answer::Timeout),
            ] {
                let e = static_engine(&[server]);
                *e.transport.delay.lock().unwrap() = second * 3;
                e.transport.reply(server, NAME, RecordType::A, nodata());
                let signal = StopSignal::new();
                let stops = [signal.clone()];
                let guard = Guard {
                    engine: &e,
                    until: after(second * 2),
                    stops: &stops,
                };
                let ask = question(RecordType::A);
                let mut querying = std::pin::pin!(guard.query_server(server, &ask));
                if in_flight {
                    assert!(
                        querying
                            .as_mut()
                            .poll(&mut Context::from_waker(Waker::noop()))
                            .is_pending()
                    );
                }
                tokio::time::advance(stop_after).await;
                signal.stop();
                tokio::time::advance(second * 3).await;
                assert_eq!(querying.await, expected, "{in_flight} {stop_after:?}");
                assert_eq!(e.transport.total_calls(), usize::from(in_flight));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_equal_signal_deadline_wins_during_discovery() {
        let resolver = addr(9);
        let e = Engine::new(config_with(vec![resolver]), Fake::default()).unwrap();
        e.transport
            .on(resolver, "example.org", RecordType::NS, Behavior::Hang);
        let budget = Duration::from_secs(1);
        let stops = [StopSignal::after(budget)];
        let guard = Guard {
            engine: &e,
            until: after(budget),
            stops: &stops,
        };
        assert!(matches!(
            guard.discover(&zone()).await,
            Err(InspectorError::Stopped {
                cause: StopCause::Deadline,
                ..
            })
        ));
        assert_eq!(e.transport.total_calls(), 1);
    }

    fn static_engine(servers: &[SocketAddr]) -> Engine<Fake> {
        let config = InspectorConfig {
            discovery: NsDiscovery::Static(
                servers.iter().map(|a| NameServer::new(None, *a)).collect(),
            ),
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

    /// A recursive discovery of `example.org` with one name server per address.
    fn delegate(e: &Engine<Fake>, resolver: SocketAddr, hosts: &[(&str, &str)]) {
        let names = hosts
            .iter()
            .map(|(host, _)| rec("example.org", RecordType::NS, 300, &format!("{host}.")))
            .collect();
        e.transport
            .reply(resolver, "example.org", RecordType::NS, ok(names));
        for (host, ip) in hosts {
            e.transport.reply(
                resolver,
                host,
                RecordType::A,
                ok(vec![rec(host, RecordType::A, 300, ip)]),
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_deadline_ends_a_round_and_keeps_the_answers_that_arrived() {
        let (fast, silent) = (addr(1), addr(2));
        let e = static_engine(&[fast, silent]);
        txt(&e, fast, "v");
        e.transport
            .on(silent, NAME, RecordType::TXT, Behavior::Hang);
        let started = Instant::now();
        let rows = e
            .observe_until(
                &zone(),
                &[question(RecordType::TXT)],
                after(Duration::from_secs(1)),
            )
            .await
            .unwrap();
        // One second, not the query timeout of three.
        assert_eq!(started.elapsed(), Duration::from_secs(1));
        assert!(matches!(rows[0].1[0], Answer::Records { .. }));
        assert_eq!(rows[1].1[0], Answer::Timeout);
    }

    #[tokio::test(start_paused = true)]
    async fn a_deadline_later_than_the_query_timeout_changes_nothing() {
        let silent = addr(1);
        let e = static_engine(&[silent]);
        e.transport
            .on(silent, NAME, RecordType::TXT, Behavior::Hang);
        let started = Instant::now();
        let rows = e
            .observe_until(
                &zone(),
                &[question(RecordType::TXT)],
                after(Duration::from_secs(60)),
            )
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(3));
        assert_eq!(rows[0].1[0], Answer::Timeout);
    }

    #[tokio::test(start_paused = true)]
    async fn after_the_deadline_nothing_is_sent() {
        let (server, resolver) = (addr(1), addr(9));
        let mut config = config_with(vec![resolver]);
        config.discovery = NsDiscovery::Static(vec![NameServer::new(None, server)]);
        let e = Engine::new(config, Fake::default()).unwrap();
        txt(&e, server, "v");
        let passed = after(Duration::ZERO);
        let started = Instant::now();
        let rows = e
            .observe_until(&zone(), &[question(RecordType::TXT)], passed)
            .await
            .unwrap();
        assert_eq!(rows[0].1[0], Answer::Timeout);
        assert_eq!(
            e.query_server(server, &question(RecordType::TXT), passed)
                .await,
            Answer::Timeout
        );
        assert_eq!(
            e.query_recursive(&question(RecordType::TXT), passed).await,
            vec![(resolver, Answer::Timeout)]
        );
        assert!(e.cname_until(&name(), passed).await.is_err());
        assert_eq!(e.transport.total_calls(), 0);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn the_deadline_ends_a_discovery_which_is_then_not_cached() {
        let resolver = addr(9);
        let e = Engine::new(config_with(vec![resolver]), Fake::default()).unwrap();
        e.transport.on(
            resolver,
            "example.org",
            RecordType::NS,
            Behavior::Seq(vec![
                Err(Failure::Timeout),
                ok(vec![rec(
                    "example.org",
                    RecordType::NS,
                    300,
                    "ns.example.net.",
                )]),
            ]),
        );
        // The address lookup never ends by itself.
        e.transport
            .on(resolver, "ns.example.net", RecordType::A, Behavior::Hang);
        // First: the only resolver fails at once, an error of its own, well inside the budget.
        let err = e
            .discovery(&zone(), after(Duration::from_secs(2)))
            .await
            .unwrap_err();
        assert!(
            matches!(
                &err,
                InspectorError::NoNameServers {
                    cause: DiscoveryFailure::Other,
                    ..
                }
            ),
            "{err:?}"
        );
        // Then: the deadline passes during the address lookup. The discovery took the budget
        // and not the query timeout, the error says what ended it, and nothing is cached.
        let started = Instant::now();
        let err = e
            .discovery(&zone(), after(Duration::from_secs(2)))
            .await
            .unwrap_err();
        assert_eq!(started.elapsed(), Duration::from_secs(2));
        assert!(
            matches!(
                &err,
                InspectorError::NoNameServers { cause: DiscoveryFailure::TimedOut, detail, .. }
                    if detail.contains("deadline")
            ),
            "{err:?}"
        );
        assert!(err.is_retryable());
        assert_eq!(e.cache.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn the_discovery_timeout_and_the_deadline_each_name_themselves() {
        // Every answer takes 2.9 s, less than the query timeout: the NS question ends in time
        // and the address question is under way when the bound passes at 4 s.
        let resolver = addr(9);
        let slow = |discovery_timeout: u64| {
            let mut config = config_with(vec![resolver]);
            config.discovery_timeout = Duration::from_secs(discovery_timeout);
            let e = Engine::new(config, Fake::default()).unwrap();
            delegate(&e, resolver, &[("ns1.example.net", "192.0.2.1")]);
            *e.transport.delay.lock().unwrap() = Duration::from_millis(2900);
            e
        };
        for (discovery_timeout, until, names) in [
            (4, None, "discovery timeout"),
            (10, Some(Duration::from_secs(4)), "deadline"),
            // The earlier bound is the one that is named.
            (4, Some(Duration::from_secs(60)), "discovery timeout"),
        ] {
            let e = slow(discovery_timeout);
            let started = Instant::now();
            let err = e
                .discovery(&zone(), until.and_then(after))
                .await
                .unwrap_err();
            assert_eq!(started.elapsed(), Duration::from_secs(4));
            assert!(
                matches!(
                    &err,
                    InspectorError::NoNameServers { cause: DiscoveryFailure::TimedOut, detail, .. }
                        if detail.contains(names)
                ),
                "{names}: {err:?}"
            );
            assert_eq!(e.cache.len(), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn discovery_and_the_round_share_one_deadline() {
        let resolver = addr(9);
        let e = Engine::new(config_with(vec![resolver]), Fake::default()).unwrap();
        delegate(&e, resolver, &[("ns1.example.net", "192.0.2.1")]);
        // Discovery takes two questions of 600 ms each; the server then never answers.
        *e.transport.delay.lock().unwrap() = Duration::from_millis(600);
        e.transport
            .on(addr(1), NAME, RecordType::TXT, Behavior::Hang);
        let started = Instant::now();
        let rows = e
            .observe_until(
                &zone(),
                &[question(RecordType::TXT)],
                after(Duration::from_secs(2)),
            )
            .await
            .unwrap();
        // 1.2 s of discovery leave 0.8 s for the round: 2 s in all, not 1.2 s + 3 s.
        assert_eq!(started.elapsed(), Duration::from_secs(2));
        assert_eq!(rows[0].1[0], Answer::Timeout);
    }

    struct Bounded<'a>(&'a Engine<Fake>, Until);

    impl CnameLookup for Bounded<'_> {
        async fn cname(&self, name: &DomainName) -> Result<Option<DomainName>, LookupError> {
            self.0.cname_until(name, self.1).await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_links_of_a_cname_chain_share_one_deadline() {
        let (r1, r2) = (addr(1), addr(2));
        let e = Engine::new(config_with(vec![r1, r2]), Fake::default()).unwrap();
        let link = |from: &str, to: &str| ok(vec![rec(from, RecordType::CNAME, 60, to)]);
        for r in [r1, r2] {
            e.transport
                .reply(r, NAME, RecordType::CNAME, link(NAME, "a.example.net."));
            e.transport.reply(
                r,
                "a.example.net",
                RecordType::CNAME,
                link("a.example.net", "b.example.net."),
            );
            e.transport
                .on(r, "b.example.net", RecordType::CNAME, Behavior::Hang);
        }
        // Every answer takes 400 ms: two links fit into one second, and the third lookup is
        // cut after 200 ms instead of running for the query timeout.
        *e.transport.delay.lock().unwrap() = Duration::from_millis(400);
        let lookup = Bounded(&e, after(Duration::from_secs(1)));
        let started = Instant::now();
        let err = follow_cname(&lookup, &name(), 8).await.unwrap_err();
        assert_eq!(started.elapsed(), Duration::from_secs(1));
        assert!(matches!(err, CnameError::Lookup { .. }), "{err:?}");

        // In time, the chain is followed to its end.
        for r in [r1, r2] {
            e.transport
                .reply(r, "b.example.net", RecordType::CNAME, nodata());
        }
        let lookup = Bounded(&e, after(Duration::from_secs(2)));
        let chain = follow_cname(&lookup, &name(), 8).await.unwrap();
        assert_eq!(
            chain.links.last(),
            Some(&DomainName::parse("b.example.net").unwrap())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_discovery_names_its_source_and_pins_its_servers() {
        let resolver = addr(9);
        let e = Engine::new(config_with(vec![resolver]), Fake::default()).unwrap();
        delegate(&e, resolver, &[("ns1.example.net", "192.0.2.1")]);
        txt(&e, addr(1), "old");
        txt(&e, addr(2), "new");
        let pinned = e.discovery(&zone(), None).await.unwrap();
        assert_eq!(pinned.source(), NsSource::Recursive);
        assert_eq!(pinned.zone(), &zone());
        assert_eq!(pinned.servers().len(), 1);

        // The delegation changes and the cached list expires.
        delegate(&e, resolver, &[("ns2.example.net", "192.0.2.2")]);
        tokio::time::advance(Duration::from_secs(301)).await;
        let discovery_calls = e.transport.calls_of(RecordType::NS);

        // The pinned list is asked as it was found, and nothing is discovered for it.
        let questions = [question(RecordType::TXT)];
        for _ in 0..2 {
            let rows = e.observe_at(&pinned, &questions, None).await.unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].0.query_addr(), Some(addr(1)));
            assert!(matches!(
                &rows[0].1[0],
                Answer::Records { records, .. } if records[0].as_str() == "\"old\""
            ));
        }
        assert_eq!(e.transport.calls_of(RecordType::NS), discovery_calls);

        // A call that discovers for itself sees the new delegation.
        let rows = e.observe(&zone(), &questions).await.unwrap();
        assert_eq!(rows[0].0.query_addr(), Some(addr(2)));
        assert_eq!(e.transport.calls_of(RecordType::NS), discovery_calls + 1);

        // A name outside the zone of the pinned list is refused before anything is sent.
        let outside = Question::new(DomainName::parse("example.net").unwrap(), RecordType::TXT);
        let calls = e.transport.total_calls();
        assert!(matches!(
            e.observe_at(&pinned, &[outside], None).await,
            Err(InspectorError::InvalidInput { .. })
        ));
        assert_eq!(e.transport.total_calls(), calls);
    }

    #[tokio::test(start_paused = true)]
    async fn a_report_names_the_source_of_its_rows() {
        let present = |value: &str| {
            [Expectation::new(
                question(RecordType::TXT),
                Condition::Present(vec![data(RecordType::TXT, &format!("\"{value}\""))]),
            )]
        };
        let options = WaitOptions::new(Duration::ZERO);

        let e = static_engine(&[addr(1)]);
        txt(&e, addr(1), "v");
        let report = e.wait(&zone(), &present("v"), &options).await.unwrap();
        assert_eq!(report.source, NsSource::Static);
        assert!(!report.from_delegation);
        let Err(InspectorError::Timeout { report }) =
            e.wait(&zone(), &present("other"), &options).await
        else {
            panic!("expected a timeout");
        };
        assert_eq!(report.source, NsSource::Static);

        let resolver = addr(9);
        let e = Engine::new(config_with(vec![resolver]), Fake::default()).unwrap();
        delegate(&e, resolver, &[("ns1.example.net", "192.0.2.1")]);
        txt(&e, addr(1), "v");
        let report = e.wait(&zone(), &present("v"), &options).await.unwrap();
        assert_eq!(report.source, NsSource::Recursive);

        // A wait at a pinned list asks that list and discovers nothing.
        let pinned = e.discovery(&zone(), None).await.unwrap();
        delegate(&e, resolver, &[("ns2.example.net", "192.0.2.2")]);
        tokio::time::advance(Duration::from_secs(301)).await;
        let discovery_calls = e.transport.calls_of(RecordType::NS);
        let report = e
            .wait_at(&pinned, &present("v"), &options, None)
            .await
            .unwrap();
        assert_eq!(report.source, NsSource::Recursive);
        assert_eq!(report.servers.len(), 1);
        assert_eq!(report.servers[0].server.query_addr(), Some(addr(1)));
        assert_eq!(e.transport.calls_of(RecordType::NS), discovery_calls);
    }

    /// The seam of a test stand: one stub is the only resolver and the only server of the
    /// static list, and every question of every call goes to it.
    #[tokio::test(start_paused = true)]
    async fn with_a_stub_as_resolver_and_static_list_every_question_goes_to_the_stub() {
        let stub = addr(7);
        let mut config = config_with(vec![stub]);
        config.discovery = NsDiscovery::Static(vec![NameServer::new(None, stub)]);
        config.accept_static_without_aa = true;
        let e = Engine::new(config, Fake::default()).unwrap();
        // The stub answers without AA, like a test server that never sets the flag.
        let unflagged = |records: Vec<ReplyRecord>| -> Result<Reply, Failure> {
            Ok(crate::inspector::testing::reply(0, false, records))
        };
        e.transport.reply(
            stub,
            NAME,
            RecordType::TXT,
            unflagged(vec![rec(NAME, RecordType::TXT, 60, "\"v\"")]),
        );
        e.transport.reply(
            stub,
            NAME,
            RecordType::CNAME,
            unflagged(vec![rec(NAME, RecordType::CNAME, 60, "x.example.net.")]),
        );
        e.transport.reply(
            stub,
            "x.example.net",
            RecordType::CNAME,
            unflagged(Vec::new()),
        );

        let found = e.discovery(&zone(), None).await.unwrap();
        assert_eq!(found.source(), NsSource::Static);
        assert_eq!(found.servers(), [NameServer::new(None, stub)]);
        assert_eq!(e.transport.total_calls(), 0, "a static list asks nobody");

        let rows = e
            .observe(&zone(), &[question(RecordType::TXT)])
            .await
            .unwrap();
        assert!(matches!(rows[0].1[0], Answer::Records { .. }));
        let rows = e
            .observe_at(&found, &[question(RecordType::TXT)], None)
            .await
            .unwrap();
        assert!(matches!(rows[0].1[0], Answer::Records { .. }));
        let chain = follow_cname(&Bounded(&e, None), &name(), 8).await.unwrap();
        assert_eq!(
            chain.links,
            vec![DomainName::parse("x.example.net").unwrap()]
        );
        let recursive = e.query_recursive(&question(RecordType::TXT), None).await;
        assert!(matches!(recursive[0].1, Answer::Records { .. }));

        let calls = e.transport.calls.lock().unwrap();
        // Two rounds of one question, two CNAME lookups, one question to the resolver.
        assert_eq!(calls.len(), 5);
        assert!(calls.iter().all(|(server, _)| *server == stub), "{calls:?}");
    }

    // -----------------------------------------------------------------------------------------
    // A wait under the deadline

    fn present_v() -> [Expectation; 1] {
        [Expectation::new(
            question(RecordType::TXT),
            Condition::Present(vec![data(RecordType::TXT, "\"v\"")]),
        )]
    }

    fn timed_out(
        result: Result<crate::inspector::Report, InspectorError>,
    ) -> crate::inspector::Report {
        match result {
            Err(InspectorError::Timeout { report }) => report,
            other => panic!("expected a timeout, got {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_deadline_ends_a_wait_before_its_own_timeout_and_the_report_says_so() {
        let server = addr(1);
        let e = static_engine(&[server]);
        txt(&e, server, "other");
        let options = WaitOptions {
            interval: Duration::from_secs(2),
            jitter_percent: 0,
            ..WaitOptions::new(Duration::from_secs(60))
        };
        // Rounds at 0, 2 and 4 s; the pause after the third would reach the deadline at 6 s,
        // so the wait ends at 4 s with that round's rows instead of sleeping to the deadline.
        let started = Instant::now();
        let report = timed_out(
            e.wait_until(
                &zone(),
                &present_v(),
                &options,
                after(Duration::from_secs(6)),
            )
            .await,
        );
        assert_eq!(started.elapsed(), Duration::from_secs(4));
        assert!(report.deadline_reached);
        assert_eq!(report.rounds, 3);
        assert!(matches!(
            report.servers[0].answers[0],
            Answer::Records { .. }
        ));

        // The wait's own timeout, when it is the shorter one, ends it as without a deadline.
        let short = WaitOptions {
            interval: Duration::from_secs(2),
            jitter_percent: 0,
            ..WaitOptions::new(Duration::from_secs(3))
        };
        let started = Instant::now();
        let report = timed_out(
            e.wait_until(
                &zone(),
                &present_v(),
                &short,
                after(Duration::from_secs(60)),
            )
            .await,
        );
        assert_eq!(started.elapsed(), Duration::from_secs(2));
        assert!(!report.deadline_reached);
        assert_eq!(report.rounds, 2);

        // Satisfied in time: the deadline changes nothing.
        txt(&e, server, "v");
        let report = e
            .wait_until(
                &zone(),
                &present_v(),
                &options,
                after(Duration::from_secs(6)),
            )
            .await
            .unwrap();
        assert!(!report.deadline_reached);
        assert_eq!(report.rounds, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_round_cut_by_the_deadline_keeps_the_answers_that_arrived() {
        let (fast, silent) = (addr(1), addr(2));
        let e = static_engine(&[fast, silent]);
        txt(&e, fast, "v");
        e.transport
            .on(silent, NAME, RecordType::TXT, Behavior::Hang);
        let options = WaitOptions::new(Duration::from_secs(60));
        let started = Instant::now();
        let report = timed_out(
            e.wait_until(
                &zone(),
                &present_v(),
                &options,
                after(Duration::from_secs(1)),
            )
            .await,
        );
        // One second, not the query timeout of three.
        assert_eq!(started.elapsed(), Duration::from_secs(1));
        assert!(report.deadline_reached);
        assert_eq!(report.rounds, 1);
        assert!(report.servers[0].satisfied);
        assert_eq!(report.servers[1].answers[0], Answer::Timeout);

        // The answers of a cut round count: with the silent server out of the list the same
        // slow round is a success.
        let e = static_engine(&[fast]);
        txt(&e, fast, "v");
        *e.transport.delay.lock().unwrap() = Duration::from_millis(900);
        let report = e
            .wait_until(
                &zone(),
                &present_v(),
                &options,
                after(Duration::from_secs(1)),
            )
            .await
            .unwrap();
        assert!(!report.deadline_reached);

        // A budget that is already spent: one round that sends nothing.
        let e = static_engine(&[fast]);
        txt(&e, fast, "v");
        let report = timed_out(
            e.wait_until(&zone(), &present_v(), &options, after(Duration::ZERO))
                .await,
        );
        assert!(report.deadline_reached);
        assert_eq!(report.rounds, 1);
        assert_eq!(report.servers[0].answers[0], Answer::Timeout);
        assert_eq!(e.transport.total_calls(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn discovery_counts_against_the_deadline_of_a_wait() {
        let resolver = addr(9);
        let e = Engine::new(config_with(vec![resolver]), Fake::default()).unwrap();
        delegate(&e, resolver, &[("ns1.example.net", "192.0.2.1")]);
        // Discovery takes two questions of 600 ms each; the server then never answers.
        *e.transport.delay.lock().unwrap() = Duration::from_millis(600);
        e.transport
            .on(addr(1), NAME, RecordType::TXT, Behavior::Hang);
        let options = WaitOptions::new(Duration::from_secs(60));
        let started = Instant::now();
        let report = timed_out(
            e.wait_until(
                &zone(),
                &present_v(),
                &options,
                after(Duration::from_secs(2)),
            )
            .await,
        );
        // 1.2 s of discovery leave 0.8 s for the first round: 2 s in all.
        assert_eq!(started.elapsed(), Duration::from_secs(2));
        assert!(report.deadline_reached);
        assert_eq!(report.elapsed, Duration::from_millis(800));

        // A deadline that passes during discovery: no round, no report.
        let e = Engine::new(config_with(vec![resolver]), Fake::default()).unwrap();
        e.transport
            .on(resolver, "example.org", RecordType::NS, Behavior::Hang);
        let err = e
            .wait_until(
                &zone(),
                &present_v(),
                &options,
                after(Duration::from_secs(1)),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                InspectorError::NoNameServers {
                    cause: DiscoveryFailure::TimedOut,
                    ..
                }
            ),
            "{err:?}"
        );
    }

    /// The test stand again, for the calls that find a zone themselves: with one stub as the
    /// resolver and the static list, the zone of a name, a chain across zones and a wait
    /// under a deadline send every question to the stub.
    #[tokio::test(start_paused = true)]
    async fn with_a_stub_the_zone_of_a_name_and_a_chain_ask_only_the_stub() {
        use crate::inspector::ChainEnd;
        use crate::inspector::testing::{negative, reply};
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
        e.transport.reply(
            stub,
            "x.example.net",
            RecordType::TXT,
            Ok(reply(
                0,
                false,
                vec![rec("x.example.net", RecordType::TXT, 60, "\"v\"")],
            )),
        );

        let found = e.discovery_of(&name(), None).await.unwrap();
        assert_eq!(found.zone(), &zone());
        assert_eq!(found.servers(), [NameServer::new(None, stub)]);
        let chain = e.resolve(&question(RecordType::TXT), None).await.unwrap();
        assert!(matches!(chain.end, ChainEnd::Answered), "{chain:?}");
        assert_eq!(chain.links.len(), 2);
        assert_eq!(
            chain.links[1].zone(),
            &DomainName::parse("example.net").unwrap()
        );
        assert!(matches!(
            chain.answers().unwrap()[0].1,
            Answer::Records { .. }
        ));
        let target = e
            .discovery_of(&DomainName::parse("x.example.net").unwrap(), None)
            .await
            .unwrap();
        let expectations = [Expectation::new(
            Question::new(DomainName::parse("x.example.net").unwrap(), RecordType::TXT),
            Condition::Present(vec![data(RecordType::TXT, "\"v\"")]),
        )];
        e.wait_at(
            &target,
            &expectations,
            &WaitOptions::new(Duration::ZERO),
            after(Duration::from_secs(5)),
        )
        .await
        .unwrap();

        let calls = e.transport.calls.lock().unwrap();
        // The zone of the name; two names of the chain, two questions each; the zone of the
        // target; one round of the wait.
        assert_eq!(calls.len(), 7);
        assert!(calls.iter().all(|(server, _)| *server == stub), "{calls:?}");
    }
}
