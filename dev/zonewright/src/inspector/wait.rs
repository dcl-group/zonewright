//! Expectations, one-round observation and the wait loop (design section 8.6).

use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream;
use tokio::time::Instant;

use super::answer::Mode;
use super::exchange::bounded;
use super::exchange::{Ask, Transport};
use super::readiness::{Readiness, ReadinessReport};
use super::{
    Answer, Condition, Discovery, Engine, Expectation, InspectorConfig, InspectorError, NameServer,
    NotAsked, NsSource, Question, Until, ask_for, at,
};
use crate::ReadinessPolicy;
use crate::name::DomainName;
use crate::record::{RecordData, RecordType, TxtBoundaries, is_joined_text};
use crate::stop;

/// Most questions of one round in flight at the same time; each holds one socket.
pub(crate) const QUESTIONS_AT_ONCE: usize = InspectorConfig::QUESTIONS_IN_FLIGHT;
/// Largest accepted jitter.
const MAX_JITTER_PERCENT: u8 = 50;

/// How long and how often [`Inspector::wait`](super::Inspector::wait) polls.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct WaitOptions {
    /// Total time to wait, counted from the start of the first round. At least one round always
    /// runs. With a non-default policy in [`Inspector::wait_ready`](super::Inspector::wait_ready),
    /// this is instead a strict budget from the start of the operation, including discovery.
    pub timeout: Duration,
    /// Pause between rounds. Default 5 s; at least [`WaitOptions::MIN_INTERVAL`].
    pub interval: Duration,
    /// The pause varies by up to this percentage either way. Default 20; at most 50.
    pub jitter_percent: u8,
    /// Leave the name servers that cannot be asked out of the condition "every server agrees".
    /// Default false.
    ///
    /// A server that cannot be asked is one discovery reported with
    /// [`NameServer::not_asked`] set — the NS name has no address in the configured address
    /// families ([`NotAsked::NoAddress`](super::NotAsked::NoAddress)) or the address policy
    /// refuses its address ([`NotAsked::AddressRefused`](super::NotAsked::AddressRefused)) —
    /// that is, a server known before any query to be impossible to ask. With this option on,
    /// the wait is satisfied once every server that is asked satisfies every expectation in the
    /// same round; the servers that cannot be asked are not waited for.
    ///
    /// Nothing else is ignored. A server that is asked and times out, refuses, fails, is not
    /// authoritative or answers anything that does not satisfy an expectation still keeps the
    /// wait from being satisfied. The servers that cannot be asked stay in the [`Report`] as
    /// rows with their reason and `satisfied` false, exactly as with the option off, and
    /// [`Report::unaskable_ignored`] counts them.
    ///
    /// The option never makes a wait succeed without a server that was asked: when every name
    /// server of the zone cannot be asked, the wait runs to its timeout and ends in
    /// [`InspectorError::Timeout`], as it does with the option off.
    ///
    /// It has no effect on a static name-server list, every entry of which is asked.
    ///
    /// With [`InspectorConfig::report_no_route`] on, the option also leaves out, round by
    /// round, every server none of whose questions in that round could be sent: its answers
    /// are all [`Answer::NotAsked`] with [`NotAsked::NoRoute`](super::NotAsked::NoRoute), as
    /// for an IPv6 address on a host without working IPv6. [`Report::no_route_ignored`]
    /// counts them; they keep their rows. Such a server is not known to be impossible to ask
    /// before the round, so this is a second opt-in: with `report_no_route` off, the default,
    /// the question is [`Answer::Failed`] and keeps the wait from being satisfied, as before.
    /// This applies to a static list too. A server with one address that can be asked and
    /// another that cannot is waited for at the first. A readiness window resets if a server
    /// that counted in it can no longer be asked.
    ///
    /// What "has no address" rests on: discovery takes the addresses of an NS name from the
    /// first resolver that answers, and an answer that there is none counts. The discovered
    /// list, such entries included, is reused for [`InspectorConfig::ns_cache_ttl`] (default
    /// 300 s) and stays fixed for the whole wait. With the option on, one resolver's negative
    /// answer, a stale one included, can therefore keep a name server out of the condition of
    /// every wait on the zone until the cached list expires. Where that matters, leave the
    /// option off, or set `ns_cache_ttl` to zero, which makes every wait discover the servers
    /// anew.
    pub ignore_unaskable_name_servers: bool,
}

impl WaitOptions {
    /// The shortest accepted `interval`, 1 s. A round can ask up to
    /// [`InspectorConfig::max_questions_per_round`] questions (default 1024) of servers the
    /// application does not run; a shorter interval is
    /// [`InspectorError::InvalidInput`]. With the largest jitter the shortest pause is 500 ms.
    pub const MIN_INTERVAL: Duration = Duration::from_secs(1);

    /// Options with this timeout, a 5 s interval, 20 % jitter, and every name server waited
    /// for (`ignore_unaskable_name_servers` false).
    #[must_use]
    pub fn new(timeout: Duration) -> WaitOptions {
        WaitOptions {
            timeout,
            interval: Duration::from_secs(5),
            jitter_percent: 20,
            ignore_unaskable_name_servers: false,
        }
    }
}

/// What one server answered in the last round of a wait.
///
/// A server that is not asked ([`NameServer::not_asked`]) has a row too: `satisfied` is false,
/// every answer is [`Answer::NotAsked`] with the reason, and `first_satisfied_after` is `None`.
/// With [`InspectorConfig::report_no_route`] on, a server that is asked can have answers
/// [`Answer::NotAsked`] with [`NotAsked::NoRoute`](super::NotAsked::NoRoute) too: the
/// questions of the round that could not be sent to it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ServerReport {
    /// The server.
    pub server: NameServer,
    /// All expectations held at this server in the last round. Always false for a server that
    /// is not asked.
    pub satisfied: bool,
    /// The last round's answers, one per expectation, in the order given.
    pub answers: Vec<Answer>,
    /// When this server first satisfied all expectations, from the start of the wait.
    pub first_satisfied_after: Option<Duration>,
    /// How many questions were asked again at this server in the last round because it
    /// answered SERVFAIL ([`InspectorConfig::servfail_retries`]). A question asked once more
    /// counts once, one asked three more times counts three times. Always zero with the
    /// setting at zero, the default, and for a server that is not asked. A satisfied row with
    /// a count above zero is a server that answered only after a repeat.
    pub servfail_retries: usize,
}

/// The outcome of a wait: the state of every server in the last round.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Report {
    /// One entry per name server, in the order discovery returned them, those that are not
    /// asked included. Empty if a readiness wait ended before its first round.
    pub servers: Vec<ServerReport>,
    /// Rounds run.
    pub rounds: u32,
    /// Time from the start of the first round to the end of the last. With a non-default
    /// readiness policy, measured from the start of the operation, including discovery;
    /// if no round ran, the time until the report was made.
    pub elapsed: Duration,
    /// How many servers that cannot be asked were left out of the condition because
    /// [`WaitOptions::ignore_unaskable_name_servers`] was on: the number of rows with
    /// [`NameServer::not_asked`] set. Always zero with the option off. A report of a satisfied
    /// wait with a non-zero count means the expectations were met at every server that was
    /// asked, and these servers were not checked.
    pub unaskable_ignored: usize,
    /// How many servers of the last round were left out of the condition because no question
    /// of that round could be sent to them: rows whose every answer is
    /// [`Answer::NotAsked`] with [`NotAsked::NoRoute`](super::NotAsked::NoRoute), which only
    /// [`InspectorConfig::report_no_route`] makes, counted while
    /// [`WaitOptions::ignore_unaskable_name_servers`] is on. Always zero with either off, so
    /// always zero by default. Unlike `unaskable_ignored` it can change from round to round,
    /// since a route can come and go. A satisfied wait with a non-zero count means the
    /// expectations were met at every server that could be asked, and these addresses were
    /// not checked.
    pub no_route_ignored: usize,
    /// Where the list of name servers came from: the source of every row of this report. The
    /// list is fixed for the whole wait, so one report has one source.
    pub source: NsSource,
    /// True when the deadline of a call made through
    /// [`Inspector::within`](super::Inspector::within) ended the wait, and not its own
    /// [`WaitOptions::timeout`]: the deadline had passed when the last round ended, or it left
    /// no time for another round after the pause. For a non-default readiness policy it can
    /// also have passed before the first round started. Only in the report
    /// of an [`InspectorError::Timeout`]; always false for a wait without such a deadline, for
    /// a satisfied one and in the report of an [`InspectorError::Stopped`].
    ///
    /// The rows are those of the last round that ran. When the deadline passed during that
    /// round, a question of it without an answer by then is [`Answer::Timeout`], and so is
    /// one the deadline left no time to send: such a row says that the server was not heard
    /// in time, not that it stayed silent for [`InspectorConfig::query_timeout`].
    pub deadline_reached: bool,
    /// True when the name servers of this report are the delegation the zone's parent holds
    /// and not the zone's own NS set ([`Discovery::from_delegation`]): no server of the zone
    /// gave its NS set with authority when the list was discovered. A satisfied wait then
    /// says that the servers the parent names agree, without the zone having confirmed that
    /// they are all of its servers.
    pub from_delegation: bool,
    /// Diagnostics for a non-default readiness policy. `None` for legacy waits, including
    /// readiness waits with a zero window and no required resolvers.
    pub readiness: Option<Box<ReadinessReport>>,
}

/// True when `answer` satisfies `condition` (the table of design section 8.6). Only an answer
/// that says something about the rrset can satisfy anything: an unreachable, refusing, failing
/// or non-authoritative server never counts as "absent".
pub(crate) fn holds(condition: &Condition, answer: &Answer) -> bool {
    match (condition, answer) {
        (Condition::Present(values), Answer::Records { records, .. }) => {
            values.iter().all(|value| records.contains(value))
        }
        (Condition::Exact(values), Answer::Records { records, .. }) => {
            !values.is_empty()
                && values.iter().all(|value| records.contains(value))
                && records.iter().all(|record| values.contains(record))
        }
        (Condition::Exact(values), Answer::NoData | Answer::NxDomain) => values.is_empty(),
        (Condition::Absent(values), Answer::Records { records, .. }) => {
            !values.iter().any(|value| records.contains(value))
        }
        (Condition::Absent(_), Answer::NoData | Answer::NxDomain) => true,
        _ => false,
    }
}

/// True when `answer` satisfies `expectation`: [`holds`] of its condition, in the reading of
/// TXT values it states. In the kept reading a TXT answer from a server is the records as served
/// ([`TxtStrings::strings`](super::TxtStrings::strings)); an answer without served strings (one
/// an application built with `Answer::records`) is its records, each the default split of its
/// value.
pub(crate) fn satisfied(expectation: &Expectation, answer: &Answer) -> bool {
    let kept = expectation
        .txt_boundaries
        .for_type(expectation.question.rtype)
        != TxtBoundaries::Joined;
    match answer {
        Answer::Records {
            ttl, served_txt, ..
        } if kept && !served_txt.is_empty() => {
            let mut records: Vec<RecordData> = served_txt
                .iter()
                .map(|served| {
                    served
                        .strings()
                        .to_data()
                        .unwrap_or_else(|_| served.value.clone())
                })
                .collect();
            records.sort();
            records.dedup();
            holds(
                &expectation.condition,
                &Answer::Records {
                    ttl: *ttl,
                    records,
                    served_txt: Vec::new(),
                },
            )
        }
        _ => holds(&expectation.condition, answer),
    }
}

/// Checks the questions of a call: 1 to `max_questions`, every name within the zone, every
/// type askable, no DS question at the zone's apex (design section 8.13).
fn validate_questions<'a>(
    zone: &DomainName,
    questions: impl ExactSizeIterator<Item = &'a Question>,
    max_questions: usize,
) -> Result<Vec<Ask>, InspectorError> {
    let count = questions.len();
    if count == 0 {
        return Err(InspectorError::invalid("at least one question is needed"));
    }
    if count > max_questions {
        return Err(InspectorError::invalid(&format!(
            "{count} questions, more than the configured max_questions of {max_questions}"
        )));
    }
    let mut asks = Vec::with_capacity(count);
    for question in questions {
        if !question.name.is_within(zone) {
            return Err(InspectorError::invalid(&format!(
                "{} is not within the zone {zone}",
                question.name
            )));
        }
        // A DS rrset is data of the parent zone (RFC 4034 section 5); the servers of the zone
        // at whose apex it is asked do not hold it (RFC 4035 section 3.1.4.1).
        if question.rtype == RecordType::DS && question.name == *zone {
            return Err(InspectorError::invalid(&format!(
                "a DS rrset at {zone} is data of the parent zone; ask the parent's servers \
                 (Inspector::discover_zone_for)"
            )));
        }
        asks.push(ask_for(question, false).map_err(|detail| InspectorError::invalid(&detail))?);
    }
    Ok(asks)
}

/// Checks the expected values: canonical, valid for the question's type, and at least one for
/// `Present` and `Absent`.
fn validate_values(expectation: &Expectation) -> Result<(), InspectorError> {
    let (values, needs_one) = match &expectation.condition {
        Condition::Present(values) => (values, true),
        Condition::Exact(values) => (values, false),
        Condition::Absent(values) => (values, true),
    };
    if needs_one && values.is_empty() {
        return Err(InspectorError::invalid(
            "Present and Absent need at least one value",
        ));
    }
    let rtype = expectation.question.rtype;
    let joined_txt = rtype == RecordType::TXT
        && expectation.txt_boundaries.for_type(rtype) == TxtBoundaries::Joined;
    for value in values {
        if !value.is_canonical() {
            return Err(InspectorError::invalid(
                "an expected value is not canonical",
            ));
        }
        // A value of the kept reading in a joined expectation would never be seen: a server's
        // answer is read joined.
        if joined_txt && !is_joined_text(value.as_str()) {
            return Err(InspectorError::invalid(
                "an expected TXT value has character-strings of its own; compare it in the kept \
                 reading (Expectation::with_txt_boundaries)",
            ));
        }
        // A value that has no wire form for the type can never be seen at a server.
        if value.to_wire(rtype).is_err() {
            return Err(InspectorError::invalid(&format!(
                "an expected value is not valid for type {rtype}"
            )));
        }
    }
    Ok(())
}

/// Checks the request of a wait: the options, the questions and the expected values. The
/// questions in the transport's form, in the order of the expectations.
fn validate_wait(
    zone: &DomainName,
    expectations: &[Expectation],
    options: &WaitOptions,
    max_questions: usize,
) -> Result<Vec<Ask>, InspectorError> {
    if options.jitter_percent > MAX_JITTER_PERCENT {
        return Err(InspectorError::invalid("jitter_percent is more than 50"));
    }
    if options.interval < WaitOptions::MIN_INTERVAL {
        return Err(InspectorError::invalid("interval is shorter than 1 s"));
    }
    let asks = validate_questions(
        zone,
        expectations.iter().map(|e| &e.question),
        max_questions,
    )?;
    for expectation in expectations {
        validate_values(expectation)?;
    }
    Ok(asks)
}

/// Distinct questions and, per input position, the index of its question among them.
fn dedup(asks: Vec<Ask>) -> (Vec<Ask>, Vec<usize>) {
    let mut unique: Vec<Ask> = Vec::with_capacity(asks.len());
    let mut index = Vec::with_capacity(asks.len());
    for ask in asks {
        match unique.iter().position(|known| *known == ask) {
            Some(position) => index.push(position),
            None => {
                index.push(unique.len());
                unique.push(ask);
            }
        }
    }
    (unique, index)
}

/// The pause before the next round: `interval` varied uniformly by `jitter_percent` either
/// way, cut to `remaining` when it would pass the deadline. `None` when `remaining` is shorter
/// than the shortest pause the jitter allows: a cut pause would then fall below that floor
/// (and below [`WaitOptions::MIN_INTERVAL`] less the jitter), so no further round runs.
pub(crate) fn pause(
    interval: Duration,
    jitter_percent: u8,
    remaining: Duration,
) -> Option<Duration> {
    let interval_ns = u64::try_from(interval.as_nanos()).unwrap_or(u64::MAX);
    let percent = u64::from(jitter_percent.min(MAX_JITTER_PERCENT));
    let span = (interval_ns / 100).saturating_mul(percent);
    let low = interval_ns.saturating_sub(span);
    if remaining < Duration::from_nanos(low) {
        return None;
    }
    let offset = fastrand::u64(0..=span.saturating_mul(2));
    Some(Duration::from_nanos(low.saturating_add(offset)).min(remaining))
}

/// The error of a wait stopped at a safe point that returned `stopped`, with the report of the
/// last round when one ran.
fn stopped_wait(stopped: &crate::Error, report: Option<super::Report>) -> InspectorError {
    match InspectorError::stopped_by(stopped) {
        InspectorError::Stopped {
            cause,
            detail,
            rows,
            ..
        } => InspectorError::Stopped {
            cause,
            detail,
            report,
            rows,
        },
        other => other,
    }
}

pub(super) enum WaitTarget<'a> {
    Zone(&'a DomainName),
    Discovered(&'a Discovery),
}

/// A legacy wait has a soft timeout starting at its first round. Readiness folds the timeout
/// into one deadline before entering the stop scope, so a later stop cannot win against it.
#[derive(Clone, Copy)]
pub(super) struct WaitTiming {
    start: Option<Instant>,
    pub(super) until: Until,
    view_ends_first: bool,
}

impl WaitTiming {
    pub(super) fn legacy(until: Until) -> Self {
        Self {
            start: None,
            until,
            view_ends_first: until.is_some(),
        }
    }

    pub(super) fn ready(options: &WaitOptions, view: Until) -> Self {
        let start = Instant::now();
        let own = start.checked_add(options.timeout);
        let view_ends_first = view.is_some_and(|view| own.is_none_or(|own| view <= own));
        Self {
            start: Some(start),
            until: if view_ends_first { view } else { own },
            view_ends_first,
        }
    }

    fn timeout(self, mut report: Report) -> InspectorError {
        report.deadline_reached = self.view_ends_first;
        InspectorError::Timeout { report }
    }
}

fn finish(mut report: Report, readiness: Option<Readiness<'_>>) -> Report {
    report.readiness = readiness.map(|ready| ready.report);
    report
}

impl<T: Transport> Engine<T> {
    /// Every question at every server that is asked, at most [`QUESTIONS_AT_ONCE`] in flight.
    /// The answers of a server are in the order of `asks`; a server that is not asked gets
    /// [`Answer::NotAsked`] for each, without a query.
    ///
    /// The servers are those of a [`Discovery`]: a static list, whose answers are read
    /// without AA when the configuration says so, or discovered servers, which always need AA.
    /// No question outlasts `until`.
    ///
    /// With [`InspectorConfig::servfail_retries`] above zero a question answered SERVFAIL is
    /// asked again at the same server ([`Engine::ask_in_round`]). Per server: the answers, and
    /// how many repeats were sent to it.
    async fn round(
        &self,
        servers: &[NameServer],
        source: NsSource,
        asks: &[Ask],
        until: Until,
    ) -> Vec<(Vec<Answer>, usize)> {
        let mode = Mode::Server {
            require_aa: !self.config.reads_without_aa(source),
        };
        // Built with loops rather than closures: a closure here makes the future's `Send`
        // bound fail to be proven for every lifetime. The size is bounded by
        // `check_round_size` before a round runs.
        let mut pending = Vec::with_capacity(servers.len().saturating_mul(asks.len()));
        for server in servers {
            if let Some(addr) = server.query_addr() {
                for ask in asks {
                    pending.push(self.ask_in_round(addr, ask, mode, until));
                }
            }
        }
        let flat: Vec<(Answer, usize)> = stream::iter(pending)
            .buffered(QUESTIONS_AT_ONCE)
            .collect()
            .await;
        let mut flat = flat.into_iter();
        let mut out = Vec::with_capacity(servers.len());
        for server in servers {
            match server.reason() {
                None => {
                    let mut answers = Vec::with_capacity(asks.len());
                    let mut repeats = 0usize;
                    for (answer, repeated) in flat.by_ref().take(asks.len()) {
                        answers.push(answer);
                        repeats = repeats.saturating_add(repeated);
                    }
                    out.push((answers, repeats));
                }
                Some(reason) => out.push((vec![Answer::NotAsked(reason); asks.len()], 0)),
            }
        }
        out
    }

    /// One question of a round at `addr`, and how many times it was asked again: with
    /// [`InspectorConfig::servfail_retries`] at zero exactly [`Engine::ask`], otherwise up to
    /// that many repeats at once while the server answers SERVFAIL (design section 8.6).
    ///
    /// The question and its repeats share one `query_timeout` from the first question, and
    /// `until`: no repeat is sent once that time has passed. A repeat without an answer in the
    /// time left keeps the SERVFAIL as the answer, since that is what the server said.
    async fn ask_in_round(
        &self,
        addr: std::net::SocketAddr,
        ask: &Ask,
        mode: Mode,
        until: Until,
    ) -> (Answer, usize) {
        let retries = self.config.servfail_retries;
        if retries == 0 {
            return (self.ask_row(addr, ask, mode, until).await, 0);
        }
        // An instant that cannot be represented is one `until` ends first, or none at all.
        let limit = match (Instant::now().checked_add(self.config.query_timeout), until) {
            (Some(own), Some(at)) => Some(own.min(at)),
            (own, at) => own.or(at),
        };
        let mut answer = self.ask_row(addr, ask, mode, limit).await;
        let mut repeats = 0usize;
        for _ in 0..retries {
            if answer != Answer::ServFail || limit.is_some_and(|at| at <= Instant::now()) {
                break;
            }
            repeats = repeats.saturating_add(1);
            match self.ask_row(addr, ask, mode, limit).await {
                // A repeat cut by the stop keeps the SERVFAIL too: that is what the server said.
                Answer::Timeout | Answer::Stopped => break,
                other => answer = other,
            }
        }
        (answer, repeats)
    }

    /// [`Engine::ask`] for a row of a round: a question that could not be sent at all is
    /// [`Answer::NotAsked`] with [`NotAsked::NoRoute`] when
    /// [`InspectorConfig::report_no_route`] is on, and [`Answer::Failed`] as from
    /// [`Engine::ask`] otherwise.
    async fn ask_row(
        &self,
        addr: std::net::SocketAddr,
        ask: &Ask,
        mode: Mode,
        until: Until,
    ) -> Answer {
        let classified = self.ask_classified(addr, ask, mode, until).await;
        if classified.unsendable && self.config.report_no_route {
            Answer::NotAsked(NotAsked::NoRoute)
        } else {
            classified.answer
        }
    }

    /// Fails when a round would hold more than `max_questions_per_round` questions. Only
    /// servers that are asked count.
    fn check_round_size(
        &self,
        servers: &[NameServer],
        questions: usize,
        resolvers: usize,
    ) -> Result<(), InspectorError> {
        let limit = self.config.max_questions_per_round;
        let asked = servers
            .iter()
            .filter(|server| server.query_addr().is_some())
            .count();
        let total = asked.saturating_mul(questions);
        if total > limit {
            return Err(InspectorError::invalid(&format!(
                "{asked} servers times {questions} questions is {total}, more than the \
                 configured max_questions_per_round of {limit}"
            )));
        }
        if total.saturating_add(resolvers) > limit {
            return Err(InspectorError::invalid(&format!(
                "{total} name-server questions plus {resolvers} recursive questions exceed \
                 the configured max_questions_per_round of {limit}"
            )));
        }
        Ok(())
    }

    pub(crate) async fn observe(
        &self,
        zone: &DomainName,
        questions: &[Question],
    ) -> Result<Vec<(NameServer, Vec<Answer>)>, InspectorError> {
        self.observe_until(zone, questions, None).await
    }

    /// One round at the servers of `zone`, discovered first; all of it ends by `until`.
    pub(crate) async fn observe_until(
        &self,
        zone: &DomainName,
        questions: &[Question],
        until: Until,
    ) -> Result<Vec<(NameServer, Vec<Answer>)>, InspectorError> {
        // Validated before discovery, so that an invalid request sends nothing.
        validate_questions(zone, questions.iter(), self.config.max_questions)?;
        let discovery = self.discovery(zone, until).await?;
        self.observe_at(&discovery, questions, until).await
    }

    /// One round at the servers of `discovery`, without a discovery; it ends by `until`.
    pub(crate) async fn observe_at(
        &self,
        discovery: &Discovery,
        questions: &[Question],
        until: Until,
    ) -> Result<Vec<(NameServer, Vec<Answer>)>, InspectorError> {
        let asks = validate_questions(
            discovery.zone(),
            questions.iter(),
            self.config.max_questions,
        )?;
        let servers = discovery.servers();
        self.check_round_size(servers, asks.len(), 0)?;
        let answers = self.round(servers, discovery.source(), &asks, until).await;
        let rows: Vec<(NameServer, Vec<Answer>)> = servers
            .iter()
            .cloned()
            .zip(answers.into_iter().map(|(answers, _)| answers))
            .collect();
        // A round the stop cut: the rows it has, in the error (design section 8.15).
        if let Some((cause, at)) = stop::first_observed() {
            return Err(InspectorError::Stopped {
                cause,
                detail: bounded(at),
                report: None,
                rows,
            });
        }
        Ok(rows)
    }

    // Return the polling future directly. Extra async frames here can push callers over
    // the compiler's default query depth when computing task layouts on the MSRV.
    pub(crate) fn wait(
        &self,
        zone: &DomainName,
        expectations: &[Expectation],
        options: &WaitOptions,
    ) -> impl Future<Output = Result<Report, InspectorError>> {
        self.wait_until(zone, expectations, options, None)
    }

    /// [`Engine::wait`] with discovery and every round ended by `until`.
    pub(crate) fn wait_until(
        &self,
        zone: &DomainName,
        expectations: &[Expectation],
        options: &WaitOptions,
        until: Until,
    ) -> impl Future<Output = Result<Report, InspectorError>> {
        self.wait_for(
            WaitTarget::Zone(zone),
            expectations,
            options,
            WaitTiming::legacy(until),
            None,
        )
    }

    /// The wait at the servers of `discovery`. With `until`, no round and no pause runs past
    /// that instant: the wait ends at the earlier of its own timeout and `until`, and the
    /// report says which it was.
    pub(crate) fn wait_at(
        &self,
        discovery: &Discovery,
        expectations: &[Expectation],
        options: &WaitOptions,
        until: Until,
    ) -> impl Future<Output = Result<Report, InspectorError>> {
        self.wait_for(
            WaitTarget::Discovered(discovery),
            expectations,
            options,
            WaitTiming::legacy(until),
            None,
        )
    }

    pub(super) async fn wait_for(
        &self,
        target: WaitTarget<'_>,
        expectations: &[Expectation],
        options: &WaitOptions,
        timing: WaitTiming,
        readiness: Option<(&DomainName, &ReadinessPolicy)>,
    ) -> Result<Report, InspectorError> {
        let zone = match target {
            WaitTarget::Zone(zone) => zone,
            WaitTarget::Discovered(discovery) => discovery.zone(),
        };
        // Validate the request before discovery can send anything. Engine configuration
        // already guarantees distinct resolver endpoints, including mapped IPv4 addresses.
        let asks = validate_wait(zone, expectations, options, self.config.max_questions)?;
        let mut readiness = match readiness {
            Some((original_name, policy)) => {
                let count = policy.required_resolvers;
                let endpoints = self.config.resolvers.get(..count).ok_or_else(|| {
                    InspectorError::invalid(&format!(
                        "readiness requires {count} resolvers, but only {} are configured",
                        self.config.resolvers.len()
                    ))
                })?;
                if count > 0 && self.config.max_questions < 2 {
                    return Err(InspectorError::invalid(
                        "readiness uses two questions, more than the configured max_questions",
                    ));
                }
                if count > self.config.max_questions_per_round {
                    return Err(InspectorError::invalid(
                        "readiness resolver count exceeds the configured max_questions_per_round",
                    ));
                }
                let Some(expectation) = expectations.first() else {
                    return Err(InspectorError::invalid("readiness needs one expectation"));
                };
                Some(
                    Readiness::new(endpoints, expectation, original_name, policy)
                        .map_err(|detail| InspectorError::invalid(&detail))?,
                )
            }
            None => None,
        };
        let found;
        let until = timing.until;
        let discovery = match target {
            WaitTarget::Zone(zone) => {
                found = self.discovery(zone, until).await?;
                &found
            }
            WaitTarget::Discovered(discovery) => discovery,
        };
        let (asks, index) = dedup(asks);
        let servers = discovery.servers();
        let source = discovery.source();
        self.check_round_size(
            servers,
            asks.len(),
            readiness.as_ref().map_or(0, |ready| ready.endpoints.len()),
        )?;

        // Servers that cannot be asked, left out of the condition when the option is on. The
        // list is fixed for the whole wait, so the count is too.
        let ignore = options.ignore_unaskable_name_servers;
        let unaskable_ignored = if ignore {
            servers
                .iter()
                .filter(|server| server.reason().is_some())
                .count()
        } else {
            0
        };

        let strict = timing.start.is_some();
        let start = timing.start.unwrap_or_else(Instant::now);
        let mut first: Vec<Option<Duration>> = vec![None; servers.len()];
        let mut report = Report {
            servers: Vec::new(),
            rounds: 0,
            elapsed: start.elapsed(),
            unaskable_ignored: 0,
            no_route_ignored: 0,
            source,
            deadline_reached: false,
            from_delegation: discovery.from_delegation(),
            readiness: None,
        };
        loop {
            // A safe point before each round (design section 8.15); the stop of a pause is
            // seen there.
            if let Err(stopped) = stop::point(at::ROUND) {
                if strict && report.rounds == 0 {
                    report.elapsed = start.elapsed();
                }
                let last = (strict || report.rounds > 0).then(|| finish(report, readiness));
                return Err(stopped_wait(&stopped, last));
            }
            let round_started = Instant::now();
            if (strict || report.rounds > 0) && until.is_some_and(|at| at <= round_started) {
                if report.rounds == 0 {
                    report.elapsed = round_started.saturating_duration_since(start);
                }
                return Err(timing.timeout(finish(report, readiness)));
            }
            report.rounds = report.rounds.saturating_add(1);
            let answers = self.round(servers, source, &asks, until).await;
            let elapsed = start.elapsed();
            let mut reports = Vec::with_capacity(servers.len());
            for ((server, (server_answers, servfail_retries)), first) in
                servers.iter().zip(answers).zip(first.iter_mut())
            {
                // Deduplication preserves input order. Without duplicates, move rather
                // than clone the whole rrset for each server on every poll.
                let answers = if server_answers.len() == index.len() {
                    server_answers
                } else {
                    index
                        .iter()
                        .map(|&at| server_answers.get(at).cloned().unwrap_or(Answer::Timeout))
                        .collect()
                };
                let satisfied = expectations
                    .iter()
                    .zip(&answers)
                    .all(|(expectation, answer)| satisfied(expectation, answer));
                if satisfied && first.is_none() {
                    *first = Some(elapsed);
                }
                reports.push(ServerReport {
                    server: server.clone(),
                    satisfied,
                    answers,
                    first_satisfied_after: *first,
                    servfail_retries,
                });
            }
            // A row of a server no question of this round could be sent to, which only
            // `report_no_route` makes (`NotAsked::NoRoute`); left out like a server that
            // cannot be asked when the option is on.
            let no_route = |report: &ServerReport| {
                report.server.reason().is_none()
                    && !report.answers.is_empty()
                    && report
                        .answers
                        .iter()
                        .all(|answer| *answer == Answer::NotAsked(NotAsked::NoRoute))
            };
            let left_out = |report: &ServerReport| {
                ignore && (report.server.reason().is_some() || no_route(report))
            };
            let no_route_ignored = if ignore {
                reports.iter().filter(|report| no_route(report)).count()
            } else {
                0
            };
            // With every server left out nothing was asked: never satisfied, never vacuously.
            let any_counted = !ignore || reports.iter().any(|report| !left_out(report));
            let failed_server = reports
                .iter()
                .enumerate()
                .find(|(index, row)| {
                    !row.satisfied
                        && (!left_out(row)
                            || readiness
                                .as_ref()
                                .is_some_and(|ready| ready.was_counted(*index)))
                })
                .map(|(_, row)| row)
                .or_else(|| if any_counted { None } else { reports.first() });
            let mut done = any_counted && failed_server.is_none();
            report.elapsed = elapsed;
            if let Some(ready) = &mut readiness
                && let Some(expectation) = expectations.first()
            {
                if done {
                    ready.check_resolvers(self, expectation, until).await;
                } else {
                    ready.skip_resolvers();
                }
                let completed = Instant::now();
                report.elapsed = completed.saturating_duration_since(start);
                if let Some(row) = failed_server {
                    ready.reset_at_server(row, report.elapsed);
                }
                done = done
                    && ready.resolvers_agree(report.elapsed)
                    && until.is_none_or(|at| completed < at)
                    && ready.confirm(
                        &reports,
                        round_started.saturating_duration_since(start),
                        report.elapsed,
                    );
            }
            report.servers = reports;
            report.unaskable_ignored = unaskable_ignored;
            report.no_route_ignored = no_route_ignored;
            if done {
                if unaskable_ignored > 0 || no_route_ignored > 0 {
                    tracing::warn!(
                        target: super::TARGET,
                        zone = %zone,
                        unaskable_ignored,
                        no_route_ignored,
                        rounds = report.rounds,
                        elapsed_ms = super::duration_ms(report.elapsed),
                        "expectations met with name servers that cannot be asked left out"
                    );
                }
                return Ok(finish(report, readiness));
            }
            // A round the stop cut ends the wait with its rows; a stop that fired after the
            // round ended is seen in the pause, at once.
            if let Some((cause, at)) = stop::first_observed() {
                return Err(InspectorError::Stopped {
                    cause,
                    detail: bounded(at),
                    report: Some(finish(report, readiness)),
                    rows: Vec::new(),
                });
            }
            // What the deadline of the call leaves. Once it has passed, this round was cut by
            // it or sent nothing, and no other can run.
            let now = Instant::now();
            let budget = until.map(|at| at.saturating_duration_since(now));
            if budget.is_some_and(|left| left.is_zero()) {
                return Err(timing.timeout(finish(report, readiness)));
            }
            if !strict && elapsed >= options.timeout {
                return Err(InspectorError::Timeout { report });
            }
            let remaining = if strict {
                budget.unwrap_or(Duration::MAX)
            } else {
                options.timeout.saturating_sub(elapsed)
            };
            match pause(options.interval, options.jitter_percent, remaining) {
                // A round that would start at the deadline or after it could ask nothing: the
                // wait ends with the rows it has.
                Some(pause) if budget.is_some_and(|left| pause >= left) => {
                    return Err(timing.timeout(finish(report, readiness)));
                }
                Some(pause) => {
                    // For a strict budget, setup of the pause must not delay its wake time.
                    let paused = if strict && let Some(wake) = now.checked_add(pause) {
                        stop::interruptible(at::PAUSE, tokio::time::sleep_until(wake)).await
                    } else {
                        stop::pause(at::PAUSE, pause).await
                    };
                    if let Err(stopped) = paused {
                        return Err(stopped_wait(&stopped, Some(finish(report, readiness))));
                    }
                }
                None if strict => return Err(timing.timeout(finish(report, readiness))),
                None => return Err(InspectorError::Timeout { report }),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;
    use crate::inspector::exchange::Failure;
    use crate::inspector::testing::{Behavior, Fake, addr, data, nodata, nxdomain, ok, rec};
    use crate::inspector::{InspectorConfig, NsDiscovery};
    use crate::record::{RecordData, RecordType, Ttl};

    fn zone() -> DomainName {
        DomainName::parse("example.org").unwrap()
    }

    fn name() -> &'static str {
        "_acme-challenge.example.org"
    }

    fn txt(value: &str) -> RecordData {
        data(RecordType::TXT, &format!("\"{value}\""))
    }

    fn question() -> Question {
        Question::new(DomainName::parse(name()).unwrap(), RecordType::TXT)
    }

    fn engine(servers: &[SocketAddr]) -> Engine<Fake> {
        let config = InspectorConfig {
            discovery: NsDiscovery::Static(
                servers.iter().map(|a| NameServer::new(None, *a)).collect(),
            ),
            max_servers: servers.len().max(32),
            ..InspectorConfig::default()
        };
        Engine::new(config, Fake::default()).unwrap()
    }

    fn records(values: &[&str]) -> Answer {
        Answer::records(
            Ttl::from_secs(60).unwrap(),
            values.iter().map(|v| txt(v)).collect(),
        )
    }

    fn txt_reply(values: &[&str]) -> Result<crate::inspector::exchange::Reply, Failure> {
        ok(values
            .iter()
            .map(|v| rec(name(), RecordType::TXT, 60, &format!("\"{v}\"")))
            .collect())
    }

    /// An answer of two TXT records with one joined value, served in these strings.
    fn served(strings: &[&[&str]]) -> Answer {
        let records: Vec<_> = strings
            .iter()
            .map(|parts| crate::inspector::testing::txt_in(name(), 60, parts))
            .collect();
        let ask = ask_for(&question(), false).unwrap();
        crate::inspector::answer::classify(ok(records), &ask, Mode::Server { require_aa: false })
            .0
            .answer
    }

    fn kept(parts: &[&str]) -> RecordData {
        crate::record::CharacterStrings::new(parts.iter().map(|p| p.as_bytes()))
            .unwrap()
            .to_data()
            .unwrap()
    }

    #[test]
    fn a_kept_expectation_reads_the_served_strings() {
        let answer = served(&[&["a", "b"], &["ab"]]);
        let expectation = |condition: Condition, txt: TxtBoundaries| {
            Expectation::new(question(), condition).with_txt_boundaries(txt)
        };
        // Joined: one value.
        assert!(satisfied(
            &expectation(Condition::Exact(vec![txt("ab")]), TxtBoundaries::Joined),
            &answer
        ));
        // Kept: two records.
        let both = vec![kept(&["a", "b"]), kept(&["ab"])];
        assert!(satisfied(
            &expectation(Condition::Exact(both.clone()), TxtBoundaries::Kept),
            &answer
        ));
        assert!(!satisfied(
            &expectation(Condition::Exact(vec![txt("ab")]), TxtBoundaries::Kept),
            &answer
        ));
        assert!(satisfied(
            &expectation(
                Condition::Absent(vec![kept(&["a", "", "b"])]),
                TxtBoundaries::Kept
            ),
            &answer
        ));
        // An answer an application built: its records, each the default split.
        assert!(satisfied(
            &expectation(Condition::Exact(vec![txt("ab")]), TxtBoundaries::Kept),
            &records(&["ab"])
        ));
        // Another type than TXT reads the same in both.
        let a = Expectation::new(
            Question::new(DomainName::parse(name()).unwrap(), RecordType::A),
            Condition::Exact(Vec::new()),
        )
        .with_txt_boundaries(TxtBoundaries::Kept);
        assert!(satisfied(&a, &Answer::NoData));
    }

    #[test]
    fn a_joined_expectation_refuses_a_value_with_strings_of_its_own() {
        let joined = Expectation::new(question(), Condition::Present(vec![kept(&["a", "b"])]));
        assert!(matches!(
            validate_values(&joined),
            Err(InspectorError::InvalidInput { .. })
        ));
        assert!(validate_values(&joined.clone().with_txt_boundaries(TxtBoundaries::Kept)).is_ok());
        let default_split = Expectation::new(
            question(),
            Condition::Present(vec![kept(&[&"x".repeat(255), "y"])]),
        );
        assert!(validate_values(&default_split).is_ok());
    }

    #[test]
    fn the_condition_table_of_the_design() {
        let present = Condition::Present(vec![txt("a")]);
        let exact = Condition::Exact(vec![txt("a"), txt("b")]);
        let gone = Condition::Exact(Vec::new());
        let absent = Condition::Absent(vec![txt("a")]);
        assert!(holds(&present, &records(&["a", "x"])));
        assert!(!holds(&present, &records(&["x"])));
        assert!(holds(&exact, &records(&["b", "a"])));
        assert!(!holds(&exact, &records(&["a"])));
        assert!(!holds(&exact, &records(&["a", "b", "c"])));
        assert!(holds(&gone, &Answer::NoData));
        assert!(holds(&gone, &Answer::NxDomain));
        assert!(!holds(&gone, &records(&["a"])));
        assert!(holds(&absent, &Answer::NoData));
        assert!(holds(&absent, &Answer::NxDomain));
        assert!(holds(&absent, &records(&["x"])));
        assert!(!holds(&absent, &records(&["a"])));
        let nothing = [
            Answer::Cname(crate::name::TargetName::root()),
            Answer::Refused,
            Answer::ServFail,
            Answer::NotAuthoritative,
            Answer::Timeout,
            Answer::Failed("x".into()),
        ];
        for answer in &nothing {
            for condition in [&present, &exact, &gone, &absent] {
                assert!(!holds(condition, answer), "{condition:?} {answer:?}");
            }
        }
        assert!(!holds(&present, &Answer::NoData));
        assert!(!holds(&exact, &Answer::NxDomain));
    }

    #[test]
    fn the_pause_varies_within_the_jitter_and_never_passes_the_deadline() {
        let interval = Duration::from_secs(10);
        for _ in 0..200 {
            let p = pause(interval, 20, Duration::MAX).unwrap();
            assert!(
                p >= Duration::from_secs(8) && p <= Duration::from_secs(12),
                "{p:?}"
            );
        }
        assert_eq!(pause(interval, 0, Duration::MAX), Some(interval));
        // Cut to the deadline while the cut pause stays within the jitter range.
        for _ in 0..200 {
            let p = pause(interval, 20, Duration::from_secs(9)).unwrap();
            assert!(
                p >= Duration::from_secs(8) && p <= Duration::from_secs(9),
                "{p:?}"
            );
        }
        assert_eq!(
            pause(interval, 20, Duration::from_secs(8)),
            Some(Duration::from_secs(8))
        );
        // Jitter is capped at 50 and huge intervals do not overflow.
        for _ in 0..200 {
            let p = pause(interval, 200, Duration::MAX).unwrap();
            assert!(
                p >= Duration::from_secs(5) && p <= Duration::from_secs(15),
                "{p:?}"
            );
        }
        let _ = pause(Duration::MAX, 50, Duration::MAX);
    }

    #[test]
    fn a_pause_is_never_cut_below_the_floor() {
        // Less left than the shortest pause the jitter allows: no further round.
        let interval = Duration::from_secs(10);
        assert_eq!(pause(interval, 20, Duration::from_secs(1)), None);
        assert_eq!(pause(interval, 20, Duration::from_millis(7_999)), None);
        assert_eq!(pause(interval, 0, Duration::from_millis(9_999)), None);
        // The shortest interval with the largest jitter: 500 ms is the floor.
        let min = WaitOptions::MIN_INTERVAL;
        assert_eq!(pause(min, 50, Duration::from_millis(499)), None);
        assert_eq!(
            pause(min, 50, Duration::from_millis(500)),
            Some(Duration::from_millis(500))
        );
        assert_eq!(pause(min, 0, Duration::from_millis(999)), None);
        assert_eq!(pause(min, 0, Duration::ZERO), None);
    }

    #[tokio::test(start_paused = true)]
    async fn the_last_round_never_follows_the_previous_one_sooner_than_the_floor() {
        let s1 = addr(1);
        let e = engine(&[s1]);
        e.transport.reply(s1, name(), RecordType::TXT, nodata());
        let expectations = [Expectation::new(
            question(),
            Condition::Present(vec![txt("v")]),
        )];
        // Rounds at 0, 5 and 10 s; at 10 s only 1 s is left, less than the 5 s pause: the
        // wait ends there instead of asking again after 1 s.
        let mut options = WaitOptions::new(Duration::from_secs(11));
        options.jitter_percent = 0;
        let started = Instant::now();
        let err = e.wait(&zone(), &expectations, &options).await.unwrap_err();
        let InspectorError::Timeout { report } = err else {
            panic!("expected a timeout");
        };
        assert_eq!(report.rounds, 3);
        assert_eq!(report.elapsed, Duration::from_secs(10));
        assert_eq!(started.elapsed(), Duration::from_secs(10));
        assert_eq!(e.transport.total_calls(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_five_minute_wait_times_out_with_the_last_report() {
        let (s1, s2) = (addr(1), addr(2));
        let e = engine(&[s1, s2]);
        e.transport
            .reply(s1, name(), RecordType::TXT, txt_reply(&["v"]));
        e.transport.reply(s2, name(), RecordType::TXT, nodata());
        let expectations = [Expectation::new(
            question(),
            Condition::Present(vec![txt("v")]),
        )];
        let options = WaitOptions::new(Duration::from_secs(300));
        let started = Instant::now();
        let err = e.wait(&zone(), &expectations, &options).await.unwrap_err();
        let InspectorError::Timeout { report } = err else {
            panic!("expected a timeout");
        };
        // The last round starts no later than the timeout: exactly at it after a cut pause, or
        // less than one shortest pause (4 s) before it when no pause fits.
        let elapsed = started.elapsed();
        assert!(
            elapsed > Duration::from_secs(296) && elapsed <= Duration::from_secs(300),
            "{elapsed:?}"
        );
        assert_eq!(report.elapsed, elapsed);
        assert!((51..=76).contains(&report.rounds), "{}", report.rounds);
        let [a, b] = report.servers.as_slice() else {
            panic!("two servers");
        };
        assert!(a.satisfied);
        assert_eq!(a.first_satisfied_after, Some(Duration::ZERO));
        assert_eq!(a.answers, vec![records(&["v"])]);
        assert!(!b.satisfied);
        assert_eq!(b.first_satisfied_after, None);
        assert_eq!(b.answers, vec![Answer::NoData]);
        // Every round asked every server, the satisfied one included.
        let rounds = usize::try_from(report.rounds).unwrap();
        assert_eq!(e.transport.total_calls(), 2 * rounds);
    }

    #[tokio::test(start_paused = true)]
    async fn a_lagging_server_is_waited_for_and_its_first_success_is_reported() {
        let (s1, s2) = (addr(1), addr(2));
        let e = engine(&[s1, s2]);
        e.transport
            .reply(s1, name(), RecordType::TXT, txt_reply(&["v"]));
        e.transport.on(
            s2,
            name(),
            RecordType::TXT,
            Behavior::Seq(vec![nodata(), nodata(), txt_reply(&["v", "other"])]),
        );
        let expectations = [Expectation::new(
            question(),
            Condition::Present(vec![txt("v")]),
        )];
        let mut options = WaitOptions::new(Duration::from_secs(60));
        options.jitter_percent = 0;
        let report = e.wait(&zone(), &expectations, &options).await.unwrap();
        assert_eq!(report.rounds, 3);
        assert_eq!(report.elapsed, Duration::from_secs(10));
        assert_eq!(
            report.servers[0].first_satisfied_after,
            Some(Duration::ZERO)
        );
        assert_eq!(
            report.servers[1].first_satisfied_after,
            Some(Duration::from_secs(10))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_loses_the_value_is_seen() {
        let (s1, s2) = (addr(1), addr(2));
        let e = engine(&[s1, s2]);
        e.transport.on(
            s1,
            name(),
            RecordType::TXT,
            Behavior::Seq(vec![txt_reply(&["v"]), nodata(), txt_reply(&["v"])]),
        );
        e.transport.on(
            s2,
            name(),
            RecordType::TXT,
            Behavior::Seq(vec![nodata(), txt_reply(&["v"])]),
        );
        let expectations = [Expectation::new(
            question(),
            Condition::Present(vec![txt("v")]),
        )];
        let mut options = WaitOptions::new(Duration::from_secs(60));
        options.jitter_percent = 0;
        let report = e.wait(&zone(), &expectations, &options).await.unwrap();
        // Round 1: s1 only; round 2: s2 only; round 3: both.
        assert_eq!(report.rounds, 3);
        assert_eq!(
            report.servers[0].first_satisfied_after,
            Some(Duration::ZERO)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn unreachable_refusing_and_lame_servers_satisfy_nothing_not_even_absence() {
        let servers = [addr(1), addr(2), addr(3), addr(4)];
        let e = engine(&servers);
        e.transport
            .reply(servers[0], name(), RecordType::TXT, nxdomain());
        e.transport
            .on(servers[1], name(), RecordType::TXT, Behavior::Hang);
        e.transport.reply(
            servers[2],
            name(),
            RecordType::TXT,
            Ok(crate::inspector::testing::reply(0, false, Vec::new())),
        );
        e.transport.reply(
            servers[3],
            name(),
            RecordType::TXT,
            Ok(crate::inspector::testing::reply(5, true, Vec::new())),
        );
        let expectations = [Expectation::new(
            question(),
            Condition::Absent(vec![txt("v")]),
        )];
        let options = WaitOptions::new(Duration::ZERO);
        let err = e.wait(&zone(), &expectations, &options).await.unwrap_err();
        let InspectorError::Timeout { report } = err else {
            panic!("expected a timeout");
        };
        assert_eq!(report.rounds, 1, "a zero timeout still runs one round");
        let answers: Vec<&Answer> = report.servers.iter().map(|s| &s.answers[0]).collect();
        assert_eq!(
            answers,
            vec![
                &Answer::NxDomain,
                &Answer::Timeout,
                &Answer::NotAuthoritative,
                &Answer::Refused
            ]
        );
        let satisfied: Vec<bool> = report.servers.iter().map(|s| s.satisfied).collect();
        assert_eq!(satisfied, vec![true, false, false, false]);
        // The round took one query timeout.
        assert_eq!(report.elapsed, Duration::from_secs(3));
    }

    #[tokio::test(start_paused = true)]
    async fn identical_questions_are_asked_once_per_server_and_round() {
        let s1 = addr(1);
        let e = engine(&[s1]);
        e.transport
            .reply(s1, name(), RecordType::TXT, txt_reply(&["a", "b"]));
        let expectations = [
            Expectation::new(question(), Condition::Present(vec![txt("a")])),
            Expectation::new(question(), Condition::Exact(vec![txt("b"), txt("a")])),
            Expectation::new(question(), Condition::Absent(vec![txt("c")])),
        ];
        let report = e
            .wait(&zone(), &expectations, &WaitOptions::new(Duration::ZERO))
            .await
            .unwrap();
        assert_eq!(report.servers[0].answers.len(), 3);
        assert_eq!(e.transport.total_calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn requests_are_validated_before_any_query() {
        let s1 = addr(1);
        let e = engine(&[s1]);
        let options = WaitOptions::new(Duration::ZERO);
        let present =
            |values: Vec<RecordData>| Expectation::new(question(), Condition::Present(values));
        let invalid = |result: Result<Report, InspectorError>| {
            matches!(result, Err(InspectorError::InvalidInput { .. }))
        };
        assert!(invalid(e.wait(&zone(), &[], &options).await));
        let many: Vec<Expectation> = (0..33).map(|_| present(vec![txt("a")])).collect();
        assert!(invalid(e.wait(&zone(), &many, &options).await));
        let outside = Expectation::new(
            Question::new(DomainName::parse("example.net").unwrap(), RecordType::TXT),
            Condition::Absent(vec![txt("a")]),
        );
        assert!(invalid(e.wait(&zone(), &[outside], &options).await));
        assert!(invalid(
            e.wait(&zone(), &[present(Vec::new())], &options).await
        ));
        let raw = RecordData::non_canonical("not canonical");
        assert!(invalid(
            e.wait(&zone(), &[present(vec![raw])], &options).await
        ));
        let wrong_type = Expectation::new(
            Question::new(DomainName::parse(name()).unwrap(), RecordType::A),
            Condition::Present(vec![txt("a")]),
        );
        assert!(invalid(e.wait(&zone(), &[wrong_type], &options).await));
        let pseudo = Expectation::new(
            Question::new(zone(), RecordType::ALIAS),
            Condition::Exact(Vec::new()),
        );
        assert!(invalid(e.wait(&zone(), &[pseudo], &options).await));
        let any = Expectation::new(
            Question::new(zone(), RecordType::from_code(255)),
            Condition::Exact(Vec::new()),
        );
        assert!(invalid(e.wait(&zone(), &[any], &options).await));
        let mut jittery = options.clone();
        jittery.jitter_percent = 51;
        assert!(invalid(
            e.wait(&zone(), &[present(vec![txt("a")])], &jittery).await
        ));
        assert!(matches!(
            e.observe(&zone(), &[]).await,
            Err(InspectorError::InvalidInput { .. })
        ));
        assert_eq!(e.transport.total_calls(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_round_holds_at_most_1024_questions() {
        let servers: Vec<SocketAddr> = (1..=33).map(addr).collect();
        let e = engine(&servers);
        let questions: Vec<Question> = (0..32)
            .map(|i| {
                Question::new(
                    DomainName::parse(&format!("n{i}.example.org")).unwrap(),
                    RecordType::A,
                )
            })
            .collect();
        let err = e.observe(&zone(), &questions).await.unwrap_err();
        assert!(matches!(err, InspectorError::InvalidInput { .. }));
        assert_eq!(e.transport.total_calls(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_round_runs_at_most_128_questions_at_once_and_keeps_the_order() {
        let servers: Vec<SocketAddr> = (1..=32).map(addr).collect();
        let e = engine(&servers);
        *e.transport.delay.lock().unwrap() = Duration::from_secs(1);
        let questions: Vec<Question> = (0..32)
            .map(|i| {
                Question::new(
                    DomainName::parse(&format!("n{i}.example.org")).unwrap(),
                    RecordType::A,
                )
            })
            .collect();
        // Each server answers each question with a value that names both.
        for (s, server) in servers.iter().enumerate() {
            for i in 0..32u8 {
                let owner = format!("n{i}.example.org");
                e.transport.reply(
                    *server,
                    &owner,
                    RecordType::A,
                    ok(vec![rec(
                        &owner,
                        RecordType::A,
                        60,
                        &format!("198.51.{}.{i}", s + 1),
                    )]),
                );
            }
        }
        let started = Instant::now();
        let observed = e.observe(&zone(), &questions).await.unwrap();
        // 1024 questions, 128 at a time, one second each.
        assert_eq!(started.elapsed(), Duration::from_secs(8));
        assert_eq!(
            e.transport.peak.load(std::sync::atomic::Ordering::SeqCst),
            QUESTIONS_AT_ONCE
        );
        assert_eq!(observed.len(), 32);
        for (s, (server, answers)) in observed.iter().enumerate() {
            assert_eq!(server.addr, Some(servers[s]));
            assert_eq!(answers.len(), 32);
            for (i, answer) in answers.iter().enumerate() {
                let expected = data(RecordType::A, &format!("198.51.{}.{i}", s + 1));
                assert!(
                    matches!(answer, Answer::Records { records, .. } if records == &vec![expected]),
                    "{s} {i} {answer:?}"
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_interval_below_one_second_is_refused_and_one_second_is_the_pace() {
        let s1 = addr(1);
        let e = engine(&[s1]);
        e.transport.reply(s1, name(), RecordType::TXT, nodata());
        let expectations = [Expectation::new(
            question(),
            Condition::Present(vec![txt("v")]),
        )];
        // A latency, so that a wait that wrongly accepted a zero interval would still advance
        // the paused clock and end in a timeout instead of spinning.
        *e.transport.delay.lock().unwrap() = Duration::from_millis(100);
        for short in [Duration::ZERO, Duration::from_millis(999)] {
            let mut options = WaitOptions::new(Duration::from_secs(10));
            options.interval = short;
            assert!(
                matches!(
                    e.wait(&zone(), &expectations, &options).await,
                    Err(InspectorError::InvalidInput { detail }) if detail.contains("interval")
                ),
                "{short:?}"
            );
        }
        assert_eq!(e.transport.total_calls(), 0);
        *e.transport.delay.lock().unwrap() = Duration::ZERO;
        let mut options = WaitOptions::new(Duration::from_secs(10));
        options.interval = WaitOptions::MIN_INTERVAL;
        options.jitter_percent = 0;
        let err = e.wait(&zone(), &expectations, &options).await.unwrap_err();
        let InspectorError::Timeout { report } = err else {
            panic!("expected a timeout");
        };
        // Rounds at 0, 1, ..., 10 s.
        assert_eq!(report.rounds, 11);
    }

    /// An engine with recursive discovery through the fake resolver `addr(1)`: the zone has
    /// `ns1` at 192.0.2.53 (asked), `ns2` at 127.0.0.1 (refused) and `ns3` without an IPv4
    /// address. 192.0.2.53 holds the TXT value.
    fn engine_with_unasked_servers() -> Engine<Fake> {
        use crate::inspector::testing::config_with;
        let r1 = addr(1);
        let e = Engine::new(config_with(vec![r1]), Fake::default()).unwrap();
        e.transport.reply(
            r1,
            "example.org",
            RecordType::NS,
            ok(["ns1.example.net.", "ns2.example.net.", "ns3.example.net."]
                .iter()
                .map(|ns| rec("example.org", RecordType::NS, 300, ns))
                .collect()),
        );
        for (host, ip) in [
            ("ns1.example.net", "192.0.2.53"),
            ("ns2.example.net", "127.0.0.1"),
        ] {
            e.transport.reply(
                r1,
                host,
                RecordType::A,
                ok(vec![rec(host, RecordType::A, 300, ip)]),
            );
        }
        e.transport
            .reply(r1, "ns3.example.net", RecordType::A, nodata());
        e.transport
            .reply(addr(53), name(), RecordType::TXT, txt_reply(&["v"]));
        e
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_is_not_asked_is_a_row_that_is_never_satisfied() {
        use crate::inspector::{AddressRefusal, NotAsked};
        let e = engine_with_unasked_servers();
        let expectations = [Expectation::new(
            question(),
            Condition::Present(vec![txt("v")]),
        )];
        let mut options = WaitOptions::new(Duration::from_secs(20));
        options.jitter_percent = 0;
        let err = e.wait(&zone(), &expectations, &options).await.unwrap_err();
        let InspectorError::Timeout { report } = err else {
            panic!("expected a timeout");
        };
        // The wait ran to its timeout: rounds at 0, 5, 10, 15 and 20 s.
        assert_eq!(report.rounds, 5);
        assert_eq!(report.elapsed, Duration::from_secs(20));
        let rows: Vec<(Option<NotAsked>, bool, Vec<Answer>)> = report
            .servers
            .iter()
            .map(|s| (s.server.not_asked, s.satisfied, s.answers.clone()))
            .collect();
        let refused = NotAsked::AddressRefused(AddressRefusal::Loopback);
        assert_eq!(
            rows,
            vec![
                (None, true, vec![records(&["v"])]),
                (Some(refused), false, vec![Answer::NotAsked(refused)]),
                (
                    Some(NotAsked::NoAddress),
                    false,
                    vec![Answer::NotAsked(NotAsked::NoAddress)]
                ),
            ]
        );
        assert!(
            report.servers[1..]
                .iter()
                .all(|s| s.first_satisfied_after.is_none())
        );
        assert_eq!(
            report.servers[1].server.addr,
            Some("127.0.0.1:53".parse().unwrap())
        );
        assert_eq!(report.servers[2].server.addr, None);
        // Only the asked server was queried, once per round; discovery was cached.
        let to_servers = e
            .transport
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(server, _)| *server != addr(1))
            .map(|(server, _)| *server)
            .collect::<Vec<_>>();
        assert_eq!(to_servers, vec![addr(53); 5]);

        // observe: the same rows, one NotAsked answer per question.
        let observed = e.observe(&zone(), &[question(), question()]).await.unwrap();
        assert_eq!(observed.len(), 3);
        assert_eq!(observed[0].1, vec![records(&["v"]), records(&["v"])]);
        assert_eq!(
            observed[1].1,
            vec![Answer::NotAsked(refused), Answer::NotAsked(refused)]
        );
        assert_eq!(
            observed[2].1,
            vec![
                Answer::NotAsked(NotAsked::NoAddress),
                Answer::NotAsked(NotAsked::NoAddress)
            ]
        );
    }

    /// An engine with recursive discovery through the fake resolver `addr(1)`: one NS name per
    /// entry, `nsN.example.net` with the given IPv4 address, or with none (NODATA for `A`).
    /// What the servers answer is up to the test.
    fn engine_with(addresses: &[Option<&str>]) -> Engine<Fake> {
        engine_with_config(addresses, |_| {})
    }

    /// [`engine_with`] with the configuration changed by `change`.
    fn engine_with_config(
        addresses: &[Option<&str>],
        change: impl FnOnce(&mut InspectorConfig),
    ) -> Engine<Fake> {
        use crate::inspector::testing::config_with;
        let r1 = addr(1);
        let mut config = config_with(vec![r1]);
        change(&mut config);
        let e = Engine::new(config, Fake::default()).unwrap();
        let hosts: Vec<String> = (1..=addresses.len())
            .map(|i| format!("ns{i}.example.net"))
            .collect();
        e.transport.reply(
            r1,
            "example.org",
            RecordType::NS,
            ok(hosts
                .iter()
                .map(|host| rec("example.org", RecordType::NS, 300, &format!("{host}.")))
                .collect()),
        );
        for (host, ip) in hosts.iter().zip(addresses) {
            let outcome = match ip {
                Some(ip) => ok(vec![rec(host, RecordType::A, 300, ip)]),
                None => nodata(),
            };
            e.transport.reply(r1, host, RecordType::A, outcome);
        }
        e
    }

    fn ignoring(timeout: Duration) -> WaitOptions {
        let mut options = WaitOptions::new(timeout);
        options.jitter_percent = 0;
        options.ignore_unaskable_name_servers = true;
        options
    }

    fn present_v() -> [Expectation; 1] {
        [Expectation::new(
            question(),
            Condition::Present(vec![txt("v")]),
        )]
    }

    /// The queries that went to name servers rather than to the resolver `addr(1)`.
    fn server_calls(e: &Engine<Fake>) -> Vec<SocketAddr> {
        e.transport
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(server, _)| *server != addr(1))
            .map(|(server, _)| *server)
            .collect()
    }

    #[test]
    fn unaskable_servers_are_waited_for_by_default() {
        assert!(!WaitOptions::new(Duration::from_secs(1)).ignore_unaskable_name_servers);
    }

    #[tokio::test(start_paused = true)]
    async fn with_the_option_off_the_report_counts_nothing_ignored() {
        let e = engine_with_unasked_servers();
        let mut options = WaitOptions::new(Duration::from_secs(5));
        options.jitter_percent = 0;
        let err = e.wait(&zone(), &present_v(), &options).await.unwrap_err();
        let InspectorError::Timeout { report } = err else {
            panic!("expected a timeout");
        };
        assert_eq!(report.unaskable_ignored, 0);
        assert_eq!(report.rounds, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn ignoring_unaskable_servers_is_satisfied_by_the_asked_ones_and_keeps_the_rows() {
        use crate::inspector::{AddressRefusal, NotAsked};
        // ns1 asked and agreeing, ns2 refused (loopback), ns3 without an IPv4 address.
        let e = engine_with_unasked_servers();
        let report = e
            .wait(&zone(), &present_v(), &ignoring(Duration::from_secs(20)))
            .await
            .unwrap();
        assert_eq!(report.rounds, 1);
        assert_eq!(report.elapsed, Duration::ZERO);
        assert_eq!(report.unaskable_ignored, 2);
        type Row = (Option<NotAsked>, bool, Vec<Answer>, Option<Duration>);
        let refused = NotAsked::AddressRefused(AddressRefusal::Loopback);
        let rows: Vec<Row> = report
            .servers
            .iter()
            .map(|s| {
                (
                    s.server.not_asked,
                    s.satisfied,
                    s.answers.clone(),
                    s.first_satisfied_after,
                )
            })
            .collect();
        assert_eq!(
            rows,
            vec![
                (None, true, vec![records(&["v"])], Some(Duration::ZERO)),
                (Some(refused), false, vec![Answer::NotAsked(refused)], None),
                (
                    Some(NotAsked::NoAddress),
                    false,
                    vec![Answer::NotAsked(NotAsked::NoAddress)],
                    None
                ),
            ]
        );
        assert_eq!(server_calls(&e), vec![addr(53)]);
    }

    #[tokio::test(start_paused = true)]
    async fn each_reason_alone_is_left_out() {
        use crate::inspector::{AddressRefusal, NotAsked};
        let cases = [
            (
                Some("10.0.0.53"),
                NotAsked::AddressRefused(AddressRefusal::Private),
            ),
            (None, NotAsked::NoAddress),
        ];
        for (address, reason) in cases {
            let e = engine_with(&[Some("192.0.2.53"), address]);
            e.transport
                .reply(addr(53), name(), RecordType::TXT, txt_reply(&["v"]));
            let report = e
                .wait(&zone(), &present_v(), &ignoring(Duration::from_secs(20)))
                .await
                .unwrap();
            assert_eq!(report.rounds, 1, "{reason:?}");
            assert_eq!(report.unaskable_ignored, 1, "{reason:?}");
            assert_eq!(report.servers.len(), 2, "{reason:?}");
            assert_eq!(report.servers[1].server.not_asked, Some(reason));
            assert_eq!(report.servers[1].answers, vec![Answer::NotAsked(reason)]);
            assert!(!report.servers[1].satisfied);

            // The same zone with the option off runs to its timeout.
            let mut off = ignoring(Duration::from_secs(20));
            off.ignore_unaskable_name_servers = false;
            let err = e.wait(&zone(), &present_v(), &off).await.unwrap_err();
            assert!(
                matches!(&err, InspectorError::Timeout { report } if report.rounds == 5),
                "{reason:?} {err:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_asked_server_that_disagrees_or_fails_still_blocks_with_the_option_on() {
        let failures = [
            Behavior::Seq(vec![nodata()]),
            Behavior::Seq(vec![txt_reply(&["other"])]),
            Behavior::Hang,
            Behavior::Seq(vec![Ok(crate::inspector::testing::reply(
                5,
                true,
                Vec::new(),
            ))]),
            Behavior::Seq(vec![Ok(crate::inspector::testing::reply(
                0,
                false,
                Vec::new(),
            ))]),
            Behavior::Seq(vec![Err(Failure::Network("unreachable".to_owned()))]),
        ];
        for behavior in failures {
            // ns1 agrees, ns2 is asked and does not, ns3 has no IPv4 address.
            let e = engine_with(&[Some("192.0.2.53"), Some("192.0.2.54"), None]);
            e.transport
                .reply(addr(53), name(), RecordType::TXT, txt_reply(&["v"]));
            e.transport
                .on(addr(54), name(), RecordType::TXT, behavior.clone());
            let err = e
                .wait(&zone(), &present_v(), &ignoring(Duration::from_secs(20)))
                .await
                .unwrap_err();
            let InspectorError::Timeout { report } = err else {
                panic!("expected a timeout for {behavior:?}");
            };
            assert!(report.rounds >= 3, "{behavior:?} {}", report.rounds);
            assert_eq!(report.unaskable_ignored, 1, "{behavior:?}");
            let satisfied: Vec<bool> = report.servers.iter().map(|s| s.satisfied).collect();
            assert_eq!(satisfied, vec![true, false, false], "{behavior:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_zone_none_of_whose_servers_can_be_asked_is_never_satisfied() {
        use crate::inspector::{AddressRefusal, NotAsked};
        let e = engine_with(&[Some("127.0.0.1"), None]);
        // Absent would hold for any answer that says something; nothing is asked at all.
        let expectations = [Expectation::new(
            question(),
            Condition::Absent(vec![txt("v")]),
        )];
        let started = Instant::now();
        let err = e
            .wait(&zone(), &expectations, &ignoring(Duration::from_secs(20)))
            .await
            .unwrap_err();
        let InspectorError::Timeout { report } = err else {
            panic!("expected a timeout");
        };
        // The wait ran to its timeout: rounds at 0, 5, 10, 15 and 20 s.
        assert_eq!(started.elapsed(), Duration::from_secs(20));
        assert_eq!(report.rounds, 5);
        assert_eq!(report.unaskable_ignored, 2);
        let reasons: Vec<Option<NotAsked>> =
            report.servers.iter().map(|s| s.server.not_asked).collect();
        assert_eq!(
            reasons,
            vec![
                Some(NotAsked::AddressRefused(AddressRefusal::Loopback)),
                Some(NotAsked::NoAddress)
            ]
        );
        assert!(report.servers.iter().all(|s| !s.satisfied));
        assert!(server_calls(&e).is_empty());
    }

    /// A subscriber that is never anybody's default and only takes part in the interest of every
    /// callsite, answering "always". See [`capture_on_this_thread`].
    struct AlwaysInterested;

    impl tracing::Subscriber for AlwaysInterested {
        fn register_callsite(
            &self,
            _: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::always()
        }

        fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
            Some(tracing::level_filters::LevelFilter::TRACE)
        }

        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            false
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

    /// Makes `subscriber` the default of the current thread until the guard drops, so that it
    /// sees every event emitted on this thread. Use it with a current-thread runtime.
    ///
    /// `tracing-core` (0.1.36, `callsite.rs`) caches in each callsite the combined interest of
    /// the registered dispatchers. While at most one live dispatcher is registered
    /// (`has_just_one`), it computes that interest without a lock from the default dispatcher
    /// of whichever thread registers the callsite first. The other tests of this binary run in
    /// parallel on threads whose default is the no-op dispatcher, and the first of them to reach
    /// a callsite caches "never" for it; that "never" can also land after this subscriber's
    /// registration rebuilt the cache. The callsite is then disabled for every thread and the
    /// capture misses its events. Two dispatchers that stay registered for the whole process keep
    /// `has_just_one` false, so every interest is computed under the dispatcher lock from every
    /// live dispatcher; since these two answer "always", no callsite is ever "never", and each
    /// event asks the current thread's default whether it is enabled. The rebuild after
    /// installing the default, under the dispatcher lock, corrects a "never" stored by a thread
    /// that was preempted in the middle of computing it before the two were registered. The
    /// integration tests do the same in `tests/common/echo.rs`.
    fn capture_on_this_thread(
        subscriber: impl tracing::Subscriber + Send + Sync + 'static,
    ) -> tracing::subscriber::DefaultGuard {
        static PINNED: std::sync::OnceLock<[tracing::Dispatch; 2]> = std::sync::OnceLock::new();
        PINNED.get_or_init(|| {
            [
                tracing::Dispatch::new(AlwaysInterested),
                tracing::Dispatch::new(AlwaysInterested),
            ]
        });
        let guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        guard
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_satisfied_with_servers_left_out_emits_one_warning() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);
        impl Write for Buffer {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = capture_on_this_thread(subscriber);

        let e = engine_with_unasked_servers();
        e.wait(&zone(), &present_v(), &ignoring(Duration::from_secs(20)))
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&buffer.0.lock().unwrap()).into_owned();
        let ours: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("cannot be asked left out"))
            .collect();
        assert_eq!(ours.len(), 1, "{text}");
        let line = ours[0];
        assert!(line.contains("WARN"), "{line}");
        assert!(line.contains("zonewright::inspector"), "{line}");
        assert!(line.contains("zone=example.org"), "{line}");
        assert!(line.contains("unaskable_ignored=2"), "{line}");
        assert!(line.contains("rounds=1"), "{line}");
        assert!(!line.contains("_acme-challenge"), "{line}");

        // A wait with nothing left out emits no such event.
        let s1 = addr(1);
        let plain = engine(&[s1]);
        plain
            .transport
            .reply(s1, name(), RecordType::TXT, txt_reply(&["v"]));
        let report = plain
            .wait(&zone(), &present_v(), &ignoring(Duration::from_secs(20)))
            .await
            .unwrap();
        assert_eq!(report.unaskable_ignored, 0);
        let text = String::from_utf8_lossy(&buffer.0.lock().unwrap()).into_owned();
        assert_eq!(
            text.matches("cannot be asked left out").count(),
            1,
            "{text}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn is_retryable_follows_the_rule_of_each_variant() {
        assert!(!InspectorError::config("c").is_retryable());
        assert!(!InspectorError::invalid("i").is_retryable());
        assert!(InspectorError::no_servers(&zone(), "n").is_retryable());
        let too_many = InspectorError::TooManyNameServers {
            zone: zone(),
            count: 33,
        };
        assert!(!too_many.is_retryable());

        let timeout = |e: Engine<Fake>, options: WaitOptions| async move {
            let err = e.wait(&zone(), &present_v(), &options).await.unwrap_err();
            assert!(matches!(err, InspectorError::Timeout { .. }), "{err:?}");
            err
        };
        let mut waiting = WaitOptions::new(Duration::from_secs(5));
        waiting.jitter_percent = 0;

        // Every server was asked and one does not have the value yet: a later wait can succeed.
        let e = engine(&[addr(1), addr(2)]);
        e.transport
            .reply(addr(1), name(), RecordType::TXT, txt_reply(&["v"]));
        e.transport
            .reply(addr(2), name(), RecordType::TXT, nodata());
        assert!(timeout(e, waiting.clone()).await.is_retryable());

        // A server that is waited for cannot be asked: no wait succeeds while that holds.
        let err = timeout(engine_with_unasked_servers(), waiting.clone()).await;
        assert!(!err.is_retryable());

        // The same servers with the unaskable ones left out, and the asked one behind.
        let e = engine_with(&[Some("192.0.2.53"), None]);
        e.transport
            .reply(addr(53), name(), RecordType::TXT, nodata());
        let err = timeout(e, ignoring(Duration::from_secs(5))).await;
        assert!(
            matches!(&err, InspectorError::Timeout { report } if report.unaskable_ignored == 1)
        );
        assert!(err.is_retryable());

        // Left out, but nothing else could be asked.
        let e = engine_with(&[Some("127.0.0.1"), None]);
        let err = timeout(e, ignoring(Duration::from_secs(5))).await;
        assert!(!err.is_retryable());
    }

    #[test]
    fn not_asked_satisfies_no_condition() {
        use crate::inspector::NotAsked;
        let answer = Answer::NotAsked(NotAsked::NoAddress);
        for condition in [
            Condition::Present(vec![txt("a")]),
            Condition::Exact(vec![txt("a")]),
            Condition::Exact(Vec::new()),
            Condition::Absent(vec![txt("a")]),
        ] {
            assert!(!holds(&condition, &answer), "{condition:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn options_and_questions_are_validated_before_discovery() {
        let e = engine_with_unasked_servers();
        let valid = [Expectation::new(
            question(),
            Condition::Present(vec![txt("v")]),
        )];
        let mut short = WaitOptions::new(Duration::from_secs(10));
        short.interval = Duration::from_millis(999);
        let mut jittery = WaitOptions::new(Duration::from_secs(10));
        jittery.jitter_percent = 51;
        let outside = [Expectation::new(
            Question::new(DomainName::parse("example.net").unwrap(), RecordType::TXT),
            Condition::Present(vec![txt("v")]),
        )];
        let raw = [Expectation::new(
            question(),
            Condition::Present(vec![RecordData::non_canonical("x y")]),
        )];
        let fine = WaitOptions::new(Duration::from_secs(10));
        for (expectations, options) in [
            (&valid[..], &short),
            (&valid[..], &jittery),
            (&outside[..], &fine),
            (&raw[..], &fine),
        ] {
            assert!(matches!(
                e.wait(&zone(), expectations, options).await,
                Err(InspectorError::InvalidInput { .. })
            ));
        }
        assert!(matches!(
            e.observe(&zone(), &[]).await,
            Err(InspectorError::InvalidInput { .. })
        ));
        // Not even the NS question went out.
        assert_eq!(e.transport.total_calls(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_a_wait_cancels_its_queries() {
        let s1 = addr(1);
        let e = engine(&[s1]);
        e.transport.on(s1, name(), RecordType::TXT, Behavior::Hang);
        let expectations = [Expectation::new(
            question(),
            Condition::Present(vec![txt("v")]),
        )];
        let options = WaitOptions::new(Duration::from_secs(3600));
        let zone = zone();
        let wait = e.wait(&zone, &expectations, &options);
        let cut = tokio::time::timeout(Duration::from_secs(1), wait).await;
        assert!(cut.is_err());
        // The exchange future was dropped with the wait: nothing is in flight.
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(e.transport.total_calls(), 1);
    }

    /// An engine over a static list of `servers` with the configuration changed by `change`.
    fn engine_cfg(
        servers: &[SocketAddr],
        change: impl FnOnce(&mut InspectorConfig),
    ) -> Engine<Fake> {
        let mut config = InspectorConfig {
            discovery: NsDiscovery::Static(
                servers.iter().map(|a| NameServer::new(None, *a)).collect(),
            ),
            max_servers: servers.len().max(32),
            ..InspectorConfig::default()
        };
        change(&mut config);
        Engine::new(config, Fake::default()).unwrap()
    }

    fn unflagged(
        rcode: u16,
        records: Vec<crate::inspector::exchange::ReplyRecord>,
    ) -> Result<crate::inspector::exchange::Reply, Failure> {
        Ok(crate::inspector::testing::reply(rcode, false, records))
    }

    /// Records at `a`, NODATA at `b`, NXDOMAIN at `c`, all without AA, at `server`.
    fn script_unflagged(e: &Engine<Fake>, server: SocketAddr) -> [Expectation; 3] {
        let at = |label: &str| format!("{label}.example.org");
        e.transport.reply(
            server,
            &at("a"),
            RecordType::TXT,
            unflagged(0, vec![rec(&at("a"), RecordType::TXT, 60, "\"v\"")]),
        );
        e.transport
            .reply(server, &at("b"), RecordType::TXT, unflagged(0, Vec::new()));
        e.transport
            .reply(server, &at("c"), RecordType::TXT, unflagged(3, Vec::new()));
        let q =
            |label: &str| Question::new(DomainName::parse(&at(label)).unwrap(), RecordType::TXT);
        [
            Expectation::new(q("a"), Condition::Present(vec![txt("v")])),
            Expectation::new(q("b"), Condition::Exact(Vec::new())),
            Expectation::new(q("c"), Condition::Absent(vec![txt("v")])),
        ]
    }

    #[test]
    fn answers_without_aa_are_not_accepted_by_default() {
        assert!(!InspectorConfig::default().accept_static_without_aa);
    }

    #[tokio::test(start_paused = true)]
    async fn a_static_server_without_aa_is_not_authoritative_by_default() {
        let s1 = addr(1);
        let e = engine(&[s1]);
        let expectations = script_unflagged(&e, s1);
        let err = e
            .wait(&zone(), &expectations, &WaitOptions::new(Duration::ZERO))
            .await
            .unwrap_err();
        let InspectorError::Timeout { report } = err else {
            panic!("expected a timeout");
        };
        assert_eq!(report.servers[0].answers, vec![Answer::NotAuthoritative; 3]);
        assert!(!report.servers[0].satisfied);
    }

    #[tokio::test(start_paused = true)]
    async fn with_the_option_a_static_server_without_aa_is_read_by_its_content() {
        let s1 = addr(1);
        let e = engine_cfg(&[s1], |c| c.accept_static_without_aa = true);
        let expectations = script_unflagged(&e, s1);
        let report = e
            .wait(&zone(), &expectations, &WaitOptions::new(Duration::ZERO))
            .await
            .unwrap();
        assert_eq!(report.rounds, 1);
        assert_eq!(
            report.servers[0].answers,
            vec![records(&["v"]), Answer::NoData, Answer::NxDomain]
        );
        assert!(report.servers[0].satisfied);
    }

    #[tokio::test(start_paused = true)]
    async fn with_the_option_a_referral_without_aa_is_not_absence() {
        let s1 = addr(1);
        let e = engine_cfg(&[s1], |c| c.accept_static_without_aa = true);
        for rcode in [0, 3] {
            let mut referral = crate::inspector::testing::reply(rcode, false, Vec::new());
            referral.referral = true;
            e.transport.reply(s1, name(), RecordType::TXT, Ok(referral));
            for condition in [
                Condition::Exact(Vec::new()),
                Condition::Absent(vec![txt("v")]),
            ] {
                let expectations = [Expectation::new(question(), condition.clone())];
                let err = e
                    .wait(&zone(), &expectations, &WaitOptions::new(Duration::ZERO))
                    .await
                    .unwrap_err();
                let InspectorError::Timeout { report } = err else {
                    panic!("expected a timeout for {rcode} {condition:?}");
                };
                assert_eq!(
                    report.servers[0].answers,
                    vec![Answer::NotAuthoritative],
                    "{rcode} {condition:?}"
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn with_the_option_a_discovered_server_without_aa_is_still_not_authoritative() {
        // ns1 at 192.0.2.53 answers the value without AA.
        let e = engine_with_config(&[Some("192.0.2.53")], |c| {
            c.accept_static_without_aa = true;
        });
        assert!(e.config.accept_static_without_aa);
        e.transport.reply(
            addr(53),
            name(),
            RecordType::TXT,
            unflagged(0, vec![rec(name(), RecordType::TXT, 60, "\"v\"")]),
        );
        let err = e
            .wait(&zone(), &present_v(), &WaitOptions::new(Duration::ZERO))
            .await
            .unwrap_err();
        let InspectorError::Timeout { report } = err else {
            panic!("expected a timeout");
        };
        assert_eq!(report.servers[0].answers, vec![Answer::NotAuthoritative]);
        assert_eq!(server_calls(&e), vec![addr(53)]);
    }

    fn a_questions(count: usize) -> Vec<Question> {
        (0..count)
            .map(|i| {
                Question::new(
                    DomainName::parse(&format!("n{i}.example.org")).unwrap(),
                    RecordType::A,
                )
            })
            .collect()
    }

    fn script_nodata(e: &Engine<Fake>, servers: &[SocketAddr], questions: &[Question]) {
        for server in servers {
            for q in questions {
                e.transport
                    .reply(*server, &q.name.to_string(), RecordType::A, nodata());
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_configured_question_limit_of_100_takes_100_and_refuses_101() {
        let s1 = addr(1);
        let e = engine_cfg(&[s1], |c| c.max_questions = 100);
        let questions = a_questions(101);
        script_nodata(&e, &[s1], &questions);

        // 101 questions or expectations: refused before anything is sent, naming the limit.
        let err = e.observe(&zone(), &questions).await.unwrap_err();
        assert!(
            matches!(&err, InspectorError::InvalidInput { detail } if detail.contains("max_questions of 100")),
            "{err:?}"
        );
        let gone: Vec<Expectation> = questions
            .iter()
            .map(|q| Expectation::new(q.clone(), Condition::Exact(Vec::new())))
            .collect();
        let err = e
            .wait(&zone(), &gone, &WaitOptions::new(Duration::ZERO))
            .await
            .unwrap_err();
        assert!(
            matches!(err, InspectorError::InvalidInput { .. }),
            "{err:?}"
        );
        assert_eq!(e.transport.total_calls(), 0);

        // 100: every one asked.
        let observed = e.observe(&zone(), &questions[..100]).await.unwrap();
        assert_eq!(observed[0].1, vec![Answer::NoData; 100]);
        assert_eq!(e.transport.total_calls(), 100);
        let report = e
            .wait(&zone(), &gone[..100], &WaitOptions::new(Duration::ZERO))
            .await
            .unwrap();
        assert!(report.servers[0].satisfied);
        assert_eq!(e.transport.total_calls(), 200);
    }

    #[tokio::test(start_paused = true)]
    async fn the_configured_round_limit_is_enforced_before_anything_is_sent() {
        let servers: Vec<SocketAddr> = (1..=4).map(addr).collect();
        let e = engine_cfg(&servers, |c| {
            c.max_questions = 100;
            c.max_questions_per_round = 300;
        });
        let questions = a_questions(76);
        script_nodata(&e, &servers, &questions);
        // 4 servers × 76 questions = 304 > 300.
        let err = e.observe(&zone(), &questions).await.unwrap_err();
        assert!(
            matches!(&err, InspectorError::InvalidInput { detail }
                if detail.contains("304") && detail.contains("max_questions_per_round of 300")),
            "{err:?}"
        );
        assert_eq!(e.transport.total_calls(), 0);
        // 4 × 75 = 300: allowed, all asked.
        let observed = e.observe(&zone(), &questions[..75]).await.unwrap();
        assert_eq!(observed.len(), 4);
        assert_eq!(e.transport.total_calls(), 300);
    }

    #[tokio::test(start_paused = true)]
    async fn a_round_at_a_raised_limit_keeps_128_in_flight() {
        // 8 servers × 256 questions = 2048 questions, 128 at a time, one second each.
        let servers: Vec<SocketAddr> = (1..=8).map(addr).collect();
        let e = engine_cfg(&servers, |c| {
            c.max_questions = InspectorConfig::QUESTIONS_CEILING;
            c.max_questions_per_round = 2048;
        });
        *e.transport.delay.lock().unwrap() = Duration::from_secs(1);
        let questions = a_questions(256);
        script_nodata(&e, &servers, &questions);
        let started = Instant::now();
        let observed = e.observe(&zone(), &questions).await.unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(16));
        assert_eq!(
            e.transport.peak.load(std::sync::atomic::Ordering::SeqCst),
            QUESTIONS_AT_ONCE
        );
        assert!(observed.iter().all(|(_, a)| a.len() == 256));
        assert_eq!(e.transport.total_calls(), 2048);
    }

    #[test]
    fn question_limits_are_validated_at_construction() {
        let refused = |change: fn(&mut InspectorConfig)| {
            let mut config = InspectorConfig::default();
            change(&mut config);
            matches!(
                Engine::new(config, Fake::default()),
                Err(InspectorError::Config { .. })
            )
        };
        assert!(refused(|c| c.max_questions = 0));
        assert!(refused(
            |c| c.max_questions = InspectorConfig::QUESTIONS_CEILING + 1
        ));
        assert!(refused(|c| c.max_questions_per_round = 0));
        assert!(refused(|c| {
            c.max_questions_per_round = InspectorConfig::QUESTIONS_PER_ROUND_CEILING + 1;
        }));
        assert!(refused(|c| {
            c.max_questions = 100;
            c.max_questions_per_round = 99;
        }));
        assert!(!refused(|c| {
            c.max_questions = InspectorConfig::QUESTIONS_CEILING;
            c.max_questions_per_round = InspectorConfig::QUESTIONS_PER_ROUND_CEILING;
        }));
        assert!(!refused(|c| {
            c.max_questions = 1;
            c.max_questions_per_round = 1;
        }));
        let defaults = InspectorConfig::default();
        assert_eq!(defaults.max_questions, 32);
        assert_eq!(defaults.max_questions_per_round, 1024);
    }

    // SERVFAIL retries (design section 8.6).

    fn servfail() -> Result<crate::inspector::exchange::Reply, Failure> {
        Ok(crate::inspector::testing::reply(2, true, Vec::new()))
    }

    fn with_retries(servers: &[SocketAddr], retries: u8) -> Engine<Fake> {
        engine_cfg(servers, |c| c.servfail_retries = retries)
    }

    fn quick_wait() -> WaitOptions {
        let mut options = WaitOptions::new(Duration::from_secs(20));
        options.jitter_percent = 0;
        options
    }

    #[test]
    fn servfail_retries_are_off_by_default_and_bounded_at_construction() {
        assert_eq!(InspectorConfig::default().servfail_retries, 0);
        for retries in 0..=InspectorConfig::SERVFAIL_RETRIES_CEILING {
            let config = InspectorConfig {
                servfail_retries: retries,
                ..InspectorConfig::default()
            };
            assert!(Engine::new(config, Fake::default()).is_ok(), "{retries}");
        }
        let config = InspectorConfig {
            servfail_retries: InspectorConfig::SERVFAIL_RETRIES_CEILING + 1,
            ..InspectorConfig::default()
        };
        assert!(matches!(
            Engine::new(config, Fake::default()),
            Err(InspectorError::Config { detail })
                if detail == "servfail_retries is 4, more than the ceiling of 3"
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn without_servfail_retries_a_servfail_is_asked_once_and_costs_a_round() {
        let (s1, s2) = (addr(1), addr(2));
        let e = with_retries(&[s1, s2], 0);
        e.transport
            .reply(s1, name(), RecordType::TXT, txt_reply(&["v"]));
        e.transport.on(
            s2,
            name(),
            RecordType::TXT,
            Behavior::Seq(vec![servfail(), txt_reply(&["v"])]),
        );
        let report = e.wait(&zone(), &present_v(), &quick_wait()).await.unwrap();
        // Round 1: s2 answered SERVFAIL and was not asked again; round 2 at 5 s: both agree.
        assert_eq!(report.rounds, 2);
        assert_eq!(report.elapsed, Duration::from_secs(5));
        assert_eq!(e.transport.total_calls(), 4);
        assert!(report.servers.iter().all(|row| row.servfail_retries == 0));
        assert_eq!(
            report.servers[1].first_satisfied_after,
            Some(Duration::from_secs(5))
        );

        // observe: one question per server, the SERVFAIL is the answer.
        e.transport.on(
            s2,
            name(),
            RecordType::TXT,
            Behavior::Seq(vec![servfail(), txt_reply(&["v"])]),
        );
        let observed = e.observe(&zone(), &[question()]).await.unwrap();
        assert_eq!(observed[1].1, vec![Answer::ServFail]);
        assert_eq!(e.transport.total_calls(), 6);
    }

    #[tokio::test(start_paused = true)]
    async fn a_servfail_is_asked_again_at_the_same_server_within_the_round() {
        let (s1, s2) = (addr(1), addr(2));
        let e = with_retries(&[s1, s2], 1);
        e.transport
            .reply(s1, name(), RecordType::TXT, txt_reply(&["v"]));
        e.transport.on(
            s2,
            name(),
            RecordType::TXT,
            Behavior::Seq(vec![servfail(), txt_reply(&["v"])]),
        );
        let report = e.wait(&zone(), &present_v(), &quick_wait()).await.unwrap();
        assert_eq!(report.rounds, 1);
        assert_eq!(report.elapsed, Duration::ZERO);
        let repeats: Vec<usize> = report.servers.iter().map(|r| r.servfail_retries).collect();
        assert_eq!(repeats, vec![0, 1]);
        assert_eq!(report.servers[1].answers, vec![records(&["v"])]);
        // The repeat went to the server that failed, and to no other.
        assert_eq!(server_calls_all(&e), vec![s1, s2, s2]);
    }

    /// Every query the fake received, by server, in the order sent (the round runs the
    /// questions of the first server first).
    fn server_calls_all(e: &Engine<Fake>) -> Vec<SocketAddr> {
        let mut calls: Vec<SocketAddr> = e
            .transport
            .calls
            .lock()
            .unwrap()
            .iter()
            .map(|(server, _)| *server)
            .collect();
        calls.sort();
        calls
    }

    #[tokio::test(start_paused = true)]
    async fn only_servfail_is_repeated_and_never_more_often_than_configured() {
        let s1 = addr(1);
        let e = with_retries(&[s1], InspectorConfig::SERVFAIL_RETRIES_CEILING);
        // A server that always fails: 1 + 3 questions, the last SERVFAIL is the answer.
        e.transport.reply(s1, name(), RecordType::TXT, servfail());
        let observed = e.observe(&zone(), &[question()]).await.unwrap();
        assert_eq!(observed[0].1, vec![Answer::ServFail]);
        assert_eq!(e.transport.total_calls(), 4);
        let err = e
            .wait(&zone(), &present_v(), &WaitOptions::new(Duration::ZERO))
            .await
            .unwrap_err();
        let InspectorError::Timeout { report } = err else {
            panic!("expected a timeout");
        };
        assert_eq!(report.servers[0].servfail_retries, 3);
        assert_eq!(e.transport.total_calls(), 8);

        // Any other answer is taken as it is, after a repeat as well as at once.
        let others = [
            nodata(),
            nxdomain(),
            Ok(crate::inspector::testing::reply(5, true, Vec::new())),
            Ok(crate::inspector::testing::reply(0, false, Vec::new())),
            Err(Failure::Network("unreachable".to_owned())),
        ];
        for other in others {
            let e = with_retries(&[s1], 3);
            e.transport.on(
                s1,
                name(),
                RecordType::TXT,
                Behavior::Seq(vec![other.clone()]),
            );
            e.observe(&zone(), &[question()]).await.unwrap();
            assert_eq!(e.transport.total_calls(), 1, "{other:?}");
            let e = with_retries(&[s1], 3);
            e.transport.on(
                s1,
                name(),
                RecordType::TXT,
                Behavior::Seq(vec![servfail(), other.clone()]),
            );
            let observed = e.observe(&zone(), &[question()]).await.unwrap();
            assert_ne!(observed[0].1, vec![Answer::ServFail], "{other:?}");
            assert_eq!(e.transport.total_calls(), 2, "{other:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn repeats_share_the_query_timeout_of_their_question() {
        let s1 = addr(1);
        let e = with_retries(&[s1], 3);
        e.transport.reply(s1, name(), RecordType::TXT, servfail());
        // Every exchange takes 1.2 s; the question has 3 s with its repeats: the first answer
        // at 1.2 s, the first repeat at 2.4 s, the second repeat is cut at 3 s.
        *e.transport.delay.lock().unwrap() = Duration::from_millis(1200);
        let started = Instant::now();
        let observed = e.observe(&zone(), &[question()]).await.unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(3));
        // The cut repeat had no answer: the SERVFAIL the server gave stays the answer.
        assert_eq!(observed[0].1, vec![Answer::ServFail]);
        assert_eq!(e.transport.total_calls(), 3);
        assert_eq!(e.transport.in_flight(), 0);

        // A wait keeps its bound of one query timeout per round, and counts the repeats sent.
        e.transport.calls.lock().unwrap().clear();
        let started = Instant::now();
        let err = e
            .wait(&zone(), &present_v(), &WaitOptions::new(Duration::ZERO))
            .await
            .unwrap_err();
        assert_eq!(started.elapsed(), Duration::from_secs(3));
        let InspectorError::Timeout { report } = err else {
            panic!("expected a timeout");
        };
        assert_eq!(report.servers[0].servfail_retries, 2);
        assert_eq!(report.servers[0].answers, vec![Answer::ServFail]);
    }

    #[tokio::test(start_paused = true)]
    async fn no_repeat_outlasts_the_deadline_of_the_call() {
        let s1 = addr(1);
        let e = with_retries(&[s1], 3);
        e.transport.reply(s1, name(), RecordType::TXT, servfail());
        *e.transport.delay.lock().unwrap() = Duration::from_millis(1200);
        // 2 s for the call: the first answer at 1.2 s, the repeat cut at 2 s.
        let started = Instant::now();
        let until = Some(started + Duration::from_secs(2));
        let observed = e
            .observe_until(&zone(), &[question()], until)
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(2));
        assert_eq!(observed[0].1, vec![Answer::ServFail]);
        assert_eq!(e.transport.total_calls(), 2);

        // A reply still pending at the deadline times out without a repeat.
        e.transport.calls.lock().unwrap().clear();
        let started = Instant::now();
        let until = Some(started + Duration::from_millis(1200));
        let observed = e
            .observe_until(&zone(), &[question()], until)
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::from_millis(1200));
        assert_eq!(observed[0].1, vec![Answer::Timeout]);
        assert_eq!(e.transport.total_calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn servers_that_are_not_asked_and_discovery_are_never_repeated() {
        use crate::inspector::testing::config_with;
        // A resolver that answers SERVFAIL for the NS set: asked once, the discovery fails.
        let r1 = addr(1);
        let mut config = config_with(vec![r1]);
        config.servfail_retries = 3;
        let e = Engine::new(config, Fake::default()).unwrap();
        e.transport
            .reply(r1, "example.org", RecordType::NS, servfail());
        let err = e.observe(&zone(), &[question()]).await.unwrap_err();
        assert!(
            matches!(err, InspectorError::NoNameServers { .. }),
            "{err:?}"
        );
        assert_eq!(e.transport.calls_of(RecordType::NS), 1);

        // ns1 asked and failing, ns2 refused, ns3 without an address: only ns1 is repeated.
        let e = engine_with_config(&[Some("192.0.2.53"), Some("127.0.0.1"), None], |c| {
            c.servfail_retries = 2;
        });
        e.transport
            .reply(addr(53), name(), RecordType::TXT, servfail());
        let err = e
            .wait(&zone(), &present_v(), &WaitOptions::new(Duration::ZERO))
            .await
            .unwrap_err();
        let InspectorError::Timeout { report } = err else {
            panic!("expected a timeout");
        };
        let repeats: Vec<usize> = report.servers.iter().map(|r| r.servfail_retries).collect();
        assert_eq!(repeats, vec![2, 0, 0]);
        assert_eq!(server_calls(&e), vec![addr(53); 3]);
    }

    // -----------------------------------------------------------------------------------------
    // A question that cannot be sent (design section 8.4)

    fn no_route() -> Result<crate::inspector::exchange::Reply, Failure> {
        Err(Failure::Unsendable(
            "UDP connect failed: network unreachable".to_owned(),
        ))
    }

    /// `ns1.example.net` with an IPv4 and an IPv6 address, discovered through the fake
    /// resolver `addr(1)` with both families: the IPv4 address answers `v`, a question to the
    /// IPv6 address cannot be sent (`v6` gives what the exchange returns for it).
    fn dual_stack(
        report_no_route: bool,
        v6: Result<crate::inspector::exchange::Reply, Failure>,
    ) -> Engine<Fake> {
        use crate::inspector::IpFamilies;
        use crate::inspector::testing::config_with;
        let r1 = addr(1);
        let mut config = config_with(vec![r1]);
        config.ip_families = IpFamilies::Both;
        config.report_no_route = report_no_route;
        let e = Engine::new(config, Fake::default()).unwrap();
        e.transport.reply(
            r1,
            "example.org",
            RecordType::NS,
            ok(vec![rec(
                "example.org",
                RecordType::NS,
                300,
                "ns1.example.net.",
            )]),
        );
        e.transport.reply(
            r1,
            "ns1.example.net",
            RecordType::A,
            ok(vec![rec(
                "ns1.example.net",
                RecordType::A,
                300,
                "192.0.2.53",
            )]),
        );
        e.transport.reply(
            r1,
            "ns1.example.net",
            RecordType::AAAA,
            ok(vec![rec(
                "ns1.example.net",
                RecordType::AAAA,
                300,
                "2001:db8::53",
            )]),
        );
        e.transport
            .reply(addr(53), name(), RecordType::TXT, txt_reply(&["v"]));
        e.transport.reply(v6_addr(), name(), RecordType::TXT, v6);
        e
    }

    fn v6_addr() -> SocketAddr {
        "[2001:db8::53]:53".parse().unwrap()
    }

    type Outcome = (Vec<(Option<SocketAddr>, bool, Vec<Answer>)>, bool, u32);

    /// What a wait gives: per row the address, `satisfied` and the answers, then whether it was
    /// satisfied and how many rounds ran.
    fn outcome(result: Result<Report, InspectorError>) -> Outcome {
        let (report, satisfied) = match result {
            Ok(report) => (report, true),
            Err(InspectorError::Timeout { report }) => (report, false),
            Err(other) => panic!("{other:?}"),
        };
        let rows = report
            .servers
            .iter()
            .map(|row| (row.server.addr, row.satisfied, row.answers.clone()))
            .collect();
        (rows, satisfied, report.rounds)
    }

    /// The default is what it was before `report_no_route` existed: a question that cannot be
    /// sent gives the same row as a network error with the same text, and a wait with such a
    /// server is not satisfied, with or without `ignore_unaskable_name_servers`.
    #[tokio::test(start_paused = true)]
    async fn by_default_a_question_that_cannot_be_sent_is_a_failed_row_as_before() {
        let text = "UDP connect failed: network unreachable";
        for ignore in [false, true] {
            let mut options = ignoring(Duration::from_secs(10));
            options.ignore_unaskable_name_servers = ignore;
            let unsendable = dual_stack(false, no_route());
            let before = dual_stack(false, Err(Failure::Network(text.to_owned())));
            let got = outcome(unsendable.wait(&zone(), &present_v(), &options).await);
            let expected = outcome(before.wait(&zone(), &present_v(), &options).await);
            assert_eq!(got, expected, "ignore {ignore}");
            assert!(!got.1, "ignore {ignore}");
            assert_eq!(got.0[1].2, vec![Answer::Failed(text.to_owned())]);

            // The rows of a round, and the report's counts, are the same too.
            let rows = unsendable.observe(&zone(), &[question()]).await.unwrap();
            assert_eq!(rows[1].1, vec![Answer::Failed(text.to_owned())]);
            let err = unsendable
                .wait(&zone(), &present_v(), &options)
                .await
                .unwrap_err();
            let InspectorError::Timeout { report } = &err else {
                panic!("{err:?}");
            };
            assert_eq!(report.no_route_ignored, 0);
            assert_eq!(report.unaskable_ignored, 0);
            assert!(err.is_retryable());
        }
        assert!(!InspectorConfig::default().report_no_route);
    }

    /// With `report_no_route`, the address that cannot be asked says so in its row, and with
    /// `ignore_unaskable_name_servers` it is left out: the server is asked through its other
    /// family, and that address satisfies the wait.
    #[tokio::test(start_paused = true)]
    async fn with_report_no_route_an_address_that_cannot_be_asked_can_be_left_out() {
        use crate::inspector::NotAsked;
        let not_asked = Answer::NotAsked(NotAsked::NoRoute);
        let e = dual_stack(true, no_route());
        let rows = e.observe(&zone(), &[question(), question()]).await.unwrap();
        assert_eq!(rows[0].1, vec![records(&["v"]), records(&["v"])]);
        assert_eq!(rows[1].1, vec![not_asked.clone(), not_asked.clone()]);
        // The server is the one discovery returned: asked, with its address.
        assert_eq!(rows[1].0.not_asked, None);
        assert_eq!(rows[1].0.addr, Some(v6_addr()));

        // Waited for unless the option says otherwise.
        let mut off = ignoring(Duration::from_secs(10));
        off.ignore_unaskable_name_servers = false;
        let err = e.wait(&zone(), &present_v(), &off).await.unwrap_err();
        let InspectorError::Timeout { report } = &err else {
            panic!("{err:?}");
        };
        assert_eq!(report.no_route_ignored, 0);
        assert!(!report.servers[1].satisfied);

        let report = e
            .wait(&zone(), &present_v(), &ignoring(Duration::from_secs(10)))
            .await
            .unwrap();
        assert_eq!(report.rounds, 1);
        assert_eq!(report.no_route_ignored, 1);
        assert_eq!(report.unaskable_ignored, 0);
        assert_eq!(
            outcome(Ok(report)).0,
            vec![
                (Some(addr(53)), true, vec![records(&["v"])]),
                (Some(v6_addr()), false, vec![not_asked.clone()]),
            ]
        );

        // An address that cannot be asked is not a silent server: a timeout is still waited
        // for, with the option on.
        let silent = dual_stack(true, Err(Failure::Timeout));
        let err = silent
            .wait(&zone(), &present_v(), &ignoring(Duration::from_secs(10)))
            .await
            .unwrap_err();
        let InspectorError::Timeout { report } = &err else {
            panic!("{err:?}");
        };
        assert_eq!(report.no_route_ignored, 0);
        assert_eq!(report.servers[1].answers, vec![Answer::Timeout]);
    }

    /// Only a server none of whose questions could be sent is left out, and never all servers.
    #[tokio::test(start_paused = true)]
    async fn a_server_is_left_out_only_when_nothing_could_be_sent_to_it() {
        use crate::inspector::NotAsked;
        // One question sent and answered, the other could not be sent: not left out.
        let e = dual_stack(true, no_route());
        let other = Question::new(
            DomainName::parse("other.example.org").unwrap(),
            RecordType::TXT,
        );
        e.transport
            .reply(v6_addr(), "other.example.org", RecordType::TXT, nodata());
        e.transport
            .reply(addr(53), "other.example.org", RecordType::TXT, nodata());
        let expectations = [
            present_v()[0].clone(),
            Expectation::new(other, Condition::Exact(Vec::new())),
        ];
        let err = e
            .wait(&zone(), &expectations, &ignoring(Duration::from_secs(5)))
            .await
            .unwrap_err();
        let InspectorError::Timeout { report } = &err else {
            panic!("{err:?}");
        };
        assert_eq!(report.no_route_ignored, 0);
        assert_eq!(
            report.servers[1].answers,
            vec![Answer::NotAsked(NotAsked::NoRoute), Answer::NoData]
        );

        // No server could be asked: never satisfied.
        let e = dual_stack(true, no_route());
        e.transport
            .reply(addr(53), name(), RecordType::TXT, no_route());
        let err = e
            .wait(&zone(), &present_v(), &ignoring(Duration::from_secs(5)))
            .await
            .unwrap_err();
        let InspectorError::Timeout { report } = &err else {
            panic!("{err:?}");
        };
        assert_eq!(report.no_route_ignored, 2);
        assert!(report.servers.iter().all(|row| !row.satisfied));
    }
}
