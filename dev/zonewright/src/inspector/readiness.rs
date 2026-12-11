//! Readiness diagnostics and the state of one stability window.

use std::net::SocketAddr;
use std::time::Duration;

use super::exchange::{Ask, Transport};
use super::wait::satisfied;
use super::{Answer, Engine, Expectation, NameServer, Question, ServerReport, Until, ask_for};

use crate::{DomainName, ReadinessPolicy};

/// The recursive stage and stability window of a readiness wait.
///
/// Times are relative to the start of the operation, before discovery. This report keeps
/// only the last round and the last reset, not a history of answers.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ReadinessReport {
    /// The fixed resolver endpoints in configuration order and their last round's results.
    pub resolvers: Vec<ResolverReport>,
    /// When the first fully successful round completed, even if its window was later reset.
    pub first_agreement_after: Option<Duration>,
    /// When the current window began, if one is active.
    pub active_since: Option<Duration>,
    /// The duration confirmed in the current window, measured to the start of its latest
    /// successful round. Zero when no window is active or only its first round has succeeded.
    pub confirmed_for: Duration,
    /// How many times a failed round ended an active window. Cancellation is not
    /// a failed DNS observation; the interrupted round still shows its stopped queries.
    pub resets: u32,
    /// The most recent reset, retained across subsequent rounds.
    pub last_reset: Option<ReadinessReset>,
}

/// What a selected recursive resolver answered in the last round.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ResolverReport {
    /// The resolver endpoint.
    pub resolver: SocketAddr,
    /// The resolver's classified answer, or `None` if the recursive stage did not run.
    /// A question cut short by the deadline is [`Answer::Timeout`], not `None`.
    pub answer: Option<Answer>,
    /// Whether this answer satisfied the expectation; false when the stage did not run.
    pub satisfied: bool,
}

/// The source of an answer that ended a readiness window.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ReadinessResetSource {
    /// A name server failed to agree or could no longer be asked.
    NameServer(NameServer),
    /// A required recursive resolver failed to agree.
    Resolver(SocketAddr),
}

/// Why the last readiness window ended.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ReadinessReset {
    /// The first failing participant in stage order, then report order.
    pub source: ReadinessResetSource,
    /// When the failed round completed, relative to the start of the operation.
    pub after: Duration,
    /// What the failing participant answered, including a reason when it could not be asked.
    pub answer: Answer,
}

/// The recursive question (when enabled) and the information retained between rounds.
pub(super) struct Readiness<'a> {
    pub(super) endpoints: &'a [SocketAddr],
    ask: Option<Ask>,
    stable_for: Duration,
    counted: Vec<bool>,
    pub(super) report: Box<ReadinessReport>,
}

impl<'a> Readiness<'a> {
    pub(super) fn new(
        endpoints: &'a [SocketAddr],
        expectation: &Expectation,
        original_name: &DomainName,
        policy: &ReadinessPolicy,
    ) -> Result<Self, String> {
        let ask = if endpoints.is_empty() {
            None
        } else {
            Some(ask_for(
                &Question::new(original_name.clone(), expectation.question.rtype),
                true,
            )?)
        };
        let resolvers = endpoints
            .iter()
            .map(|&resolver| ResolverReport {
                resolver,
                answer: None,
                satisfied: false,
            })
            .collect();
        Ok(Self {
            endpoints,
            ask,
            stable_for: policy.stable_for,
            counted: Vec::new(),
            report: Box::new(ReadinessReport {
                resolvers,
                first_agreement_after: None,
                active_since: None,
                confirmed_for: Duration::ZERO,
                resets: 0,
                last_reset: None,
            }),
        })
    }

    pub(super) fn was_counted(&self, index: usize) -> bool {
        self.counted.get(index) == Some(&true)
    }

    /// Called only after the name-server stage agrees. Query failures, including local
    /// routing failures, are never ignored for a required resolver.
    pub(super) async fn check_resolvers<T: Transport>(
        &mut self,
        engine: &Engine<T>,
        expectation: &Expectation,
        until: Until,
    ) {
        if let Some(ask) = &self.ask {
            let answers = engine.ask_resolvers(self.endpoints, ask, until).await;
            for (row, (_, answer)) in self.report.resolvers.iter_mut().zip(answers) {
                row.satisfied = satisfied(expectation, &answer);
                row.answer = Some(answer);
            }
        }
    }

    pub(super) fn skip_resolvers(&mut self) {
        for row in &mut self.report.resolvers {
            row.answer = None;
            row.satisfied = false;
        }
    }

    pub(super) fn reset_at_server(&mut self, row: &ServerReport, elapsed: Duration) {
        if let Some(answer) = row.answers.first()
            && !matches!(answer, Answer::Stopped)
        {
            self.reset(elapsed, || {
                (
                    ReadinessResetSource::NameServer(row.server.clone()),
                    answer.clone(),
                )
            });
        }
    }

    /// False when any selected resolver failed; clears the window in that case.
    pub(super) fn resolvers_agree(&mut self, elapsed: Duration) -> bool {
        let Some(row) = self.report.resolvers.iter().find(|row| !row.satisfied) else {
            return true;
        };
        if let Some(answer) = &row.answer
            && !matches!(answer, Answer::Stopped)
            && self.report.active_since.is_some()
        {
            let source = ReadinessResetSource::Resolver(row.resolver);
            let answer = answer.clone();
            self.reset(elapsed, || (source, answer));
        }
        false
    }

    fn reset(&mut self, after: Duration, cause: impl FnOnce() -> (ReadinessResetSource, Answer)) {
        if self.report.active_since.take().is_some() {
            let (source, answer) = cause();
            self.report.resets = self.report.resets.saturating_add(1);
            self.report.last_reset = Some(ReadinessReset {
                source,
                after,
                answer,
            });
            self.report.confirmed_for = Duration::ZERO;
            self.counted.clear();
        }
    }

    /// Only a round that starts after the window has run its course can confirm it.
    pub(super) fn confirm(
        &mut self,
        servers: &[ServerReport],
        round_started_after: Duration,
        elapsed: Duration,
    ) -> bool {
        self.report.first_agreement_after.get_or_insert(elapsed);
        let since = *self.report.active_since.get_or_insert(elapsed);
        self.report.confirmed_for = round_started_after.saturating_sub(since);
        // A newly reachable server joins the window and cannot be dropped from it either.
        self.counted.resize(servers.len(), false);
        for (counted, row) in self.counted.iter_mut().zip(servers) {
            *counted |= row.satisfied;
        }
        self.report.confirmed_for >= self.stable_for
    }
}
