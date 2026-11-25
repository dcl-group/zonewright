//! The propagation inspector: observe DNS at authoritative name servers and resolvers.
//!
//! Compiled with the feature `inspector`. The inspector holds no secrets and has no connection
//! to the provider clients. It
//!
//! - finds the authoritative name servers of a zone, through recursive resolvers or from a list
//!   the application gives ([`NsDiscovery`]);
//! - asks any question of any record type at one server ([`Inspector::query_server`]), at every
//!   configured resolver ([`Inspector::query_recursive`]) or at every server of a zone
//!   ([`Inspector::observe`]);
//! - waits until every server of a zone satisfies a set of [`Expectation`]s in the same round
//!   ([`Inspector::wait`]) and reports per server ([`Report`]);
//! - implements [`CnameLookup`](crate::dns01::CnameLookup) over the resolvers with a quorum of
//!   two, for [`follow_cname`](crate::dns01::follow_cname).
//!
//! Values are [`RecordData`] in the crate's canonical text, built from the wire through the same
//! code that parses provider text, so a value a provider client returned compares directly with
//! the value a server answered.
//!
//! Queries go out over UDP with EDNS (1232 octets), each question on a new socket with an
//! unpredictable ID. A question is sent a second time, without EDNS, when the server answers
//! `FORMERR` or when half of [`InspectorConfig::query_timeout`] has passed without an answer,
//! and is repeated over TCP after truncation. The inspector does not validate DNSSEC and does
//! not use DNS over TLS or HTTPS. It needs a `tokio` runtime with the I/O and time drivers
//! enabled.
//!
//! Events go to the `tracing` target `zonewright::inspector`: one `DEBUG` event per question
//! with the server address, the record type, the recursion flag, the kind of answer and the
//! duration — no question name and no record value. A question that is dropped before it has
//! an answer emits the event too, with the kind `canceled` and the time up to the drop: the
//! questions still under way when a CNAME lookup is decided, and those of a call whose future
//! the application drops. Its query may have reached the server by then. The other events are
//! one `WARN` event per discovered name server that is not asked (an address the policy refuses, or an NS name without an
//! address in the configured families), with the zone, the NS name, the address when there is
//! one and the reason — and one `WARN` event when a wait is satisfied with servers that cannot
//! be asked left out ([`WaitOptions::ignore_unaskable_name_servers`]), with the zone, the
//! number left out, the rounds and the elapsed time. NS names and their addresses are public
//! delegation data, not secrets; no event carries a value of a record the application asks
//! about.

mod answer;
mod cname;
mod config;
mod discovery;
mod exchange;
#[cfg(test)]
mod testing;
mod wait;

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use futures_util::future::join_all;
use tokio::time::Instant;

pub use config::{
    AddressRefusal, InspectorConfig, IpFamilies, NameServer, NotAsked, NsDiscovery,
    PUBLIC_RESOLVERS,
};
pub use wait::{Report, ServerReport, WaitOptions};

use answer::{Classified, Mode, classify};
use discovery::NsCache;
use exchange::{Ask, NetTransport, Transport, bounded};

use crate::name::{DomainName, TargetName};
use crate::record::{RecordData, RecordType, Ttl};

/// The `tracing` target of the inspector's events.
const TARGET: &str = "zonewright::inspector";

/// The kind of answer in the event of a question that was dropped before it had an answer. Not
/// the name of an [`Answer`] variant: nothing was returned.
const CANCELED: &str = "canceled";

/// Observes DNS: discovers name servers, asks questions, waits for expectations.
///
/// One `Inspector` can be shared by any number of concurrent calls; it keeps a cache of
/// discovered name servers.
pub struct Inspector {
    engine: Engine<NetTransport>,
}

impl fmt::Debug for Inspector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inspector")
            .field("config", &self.engine.config)
            .finish_non_exhaustive()
    }
}

/// A question: a name and a record type.
///
/// Built with [`Question::new`]; the struct can gain fields, so it has no literal form outside
/// the crate.
///
/// ```
/// use zonewright::inspector::Question;
/// use zonewright::{DomainName, RecordType};
///
/// let name = DomainName::parse("_acme-challenge.example.org")?;
/// let question = Question::new(name.clone(), RecordType::TXT);
/// assert_eq!(question.name, name);
/// # Ok::<(), zonewright::NameError>(())
/// ```
///
/// ```compile_fail
/// use zonewright::inspector::Question;
/// use zonewright::{DomainName, RecordType};
///
/// let name = DomainName::parse("_acme-challenge.example.org")?;
/// let question = Question { name, rtype: RecordType::TXT };
/// # Ok::<(), zonewright::NameError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Question {
    /// The name asked about.
    pub name: DomainName,
    /// The record type asked for.
    pub rtype: RecordType,
}

impl Question {
    /// The question for `rtype` at `name`.
    #[must_use]
    pub fn new(name: DomainName, rtype: RecordType) -> Question {
        Question { name, rtype }
    }
}

/// What one server said about one question.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Answer {
    /// The rrset, normalized: values in canonical form, deduplicated, sorted. `ttl` is the
    /// smallest TTL among its records. The variant can gain fields: a pattern names the ones it
    /// reads and ends in `..`, and a value is built with [`Answer::records`].
    #[non_exhaustive]
    Records {
        /// The smallest TTL of the records.
        ttl: Ttl,
        /// The values.
        records: Vec<RecordData>,
    },
    /// The name exists, there is no rrset of this type. In an answer of
    /// [`Inspector::query_recursive`] whose CNAME chain was followed, the name the chain ends at.
    NoData,
    /// The name does not exist. In an answer of [`Inspector::query_recursive`] whose CNAME
    /// chain was followed, the name the chain ends at.
    NxDomain,
    /// The name is a CNAME; the server did not answer the question itself.
    Cname(TargetName),
    /// The server refused the question.
    Refused,
    /// The server failed to answer (SERVFAIL).
    ServFail,
    /// An answer without the AA flag, or a referral, from a server queried as authoritative.
    NotAuthoritative,
    /// No acceptable answer arrived within the query timeout.
    Timeout,
    /// Anything else: another response code, a malformed message, a network error. The text is
    /// at most 512 bytes without control characters and quotes no record data.
    Failed(String),
    /// The server was not asked, for this reason (see [`NameServer`]). Appears only in the
    /// results of [`Inspector::observe`] and [`Inspector::wait`]; it satisfies nothing.
    NotAsked(NotAsked),
}

impl Answer {
    /// An [`Answer::Records`] with this TTL and these values, sorted and without duplicates as
    /// the inspector reports them. For an application's own tests of code that reads answers;
    /// the inspector builds its answers itself.
    #[must_use]
    pub fn records(ttl: Ttl, mut records: Vec<RecordData>) -> Answer {
        records.sort();
        records.dedup();
        Answer::Records { ttl, records }
    }

    /// A short name of the variant, for events.
    fn kind(&self) -> &'static str {
        match self {
            Answer::Records { .. } => "records",
            Answer::NoData => "nodata",
            Answer::NxDomain => "nxdomain",
            Answer::Cname(_) => "cname",
            Answer::Refused => "refused",
            Answer::ServFail => "servfail",
            Answer::NotAuthoritative => "not_authoritative",
            Answer::Timeout => "timeout",
            Answer::Failed(_) => "failed",
            Answer::NotAsked(_) => "not_asked",
        }
    }
}

/// What the rrset of a question must look like at a server.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Condition {
    /// The rrset contains all of these values; other values may be present.
    Present(Vec<RecordData>),
    /// The rrset is exactly this set. An empty list means: there is no such rrset.
    Exact(Vec<RecordData>),
    /// The rrset contains none of these values, or does not exist.
    Absent(Vec<RecordData>),
}

/// A question and the condition its answer must satisfy.
///
/// Built with [`Expectation::new`]; the struct can gain fields, so it has no literal form
/// outside the crate.
///
/// ```
/// use zonewright::inspector::{Condition, Expectation, Question};
/// use zonewright::{DomainName, RecordType};
///
/// let question = Question::new(DomainName::parse("www.example.org")?, RecordType::A);
/// let gone = Expectation::new(question, Condition::Exact(Vec::new()));
/// assert_eq!(gone.condition, Condition::Exact(Vec::new()));
/// # Ok::<(), zonewright::NameError>(())
/// ```
///
/// ```compile_fail
/// use zonewright::inspector::{Condition, Expectation, Question};
/// use zonewright::{DomainName, RecordType};
///
/// let question = Question::new(DomainName::parse("www.example.org")?, RecordType::A);
/// let gone = Expectation { question, condition: Condition::Exact(Vec::new()) };
/// # Ok::<(), zonewright::NameError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Expectation {
    /// The question asked at every server.
    pub question: Question,
    /// The condition the answer must satisfy.
    pub condition: Condition,
}

impl Expectation {
    /// The expectation that the answer to `question` satisfies `condition`.
    #[must_use]
    pub fn new(question: Question, condition: Condition) -> Expectation {
        Expectation {
            question,
            condition,
        }
    }
}

/// An error of the inspector. Details are at most 512 bytes without control characters.
///
/// The enum can gain variants and every variant can gain fields: a `match` has a wildcard arm,
/// and a pattern that names a variant ends in `..`. [`InspectorError::is_retryable`] says
/// whether repeating the call can help.
///
/// ```
/// use zonewright::inspector::{Inspector, InspectorConfig, InspectorError};
///
/// let mut config = InspectorConfig::default();
/// config.max_servers = 0;
/// let Err(err) = Inspector::new(config) else {
///     return;
/// };
/// if let InspectorError::Config { detail, .. } = &err {
///     assert!(detail.contains("max_servers"));
/// }
/// assert!(!err.is_retryable());
/// ```
///
/// ```compile_fail
/// use zonewright::inspector::{Inspector, InspectorConfig, InspectorError};
///
/// let mut config = InspectorConfig::default();
/// config.max_servers = 0;
/// let Err(err) = Inspector::new(config) else {
///     return;
/// };
/// if let InspectorError::Config { detail } = &err {
///     assert!(detail.contains("max_servers"));
/// }
/// assert!(!err.is_retryable());
/// ```
#[derive(Clone, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum InspectorError {
    /// The configuration is not usable.
    #[error("invalid inspector configuration: {detail}")]
    #[non_exhaustive]
    Config {
        /// What is wrong.
        detail: String,
    },
    /// The request is not valid: no or too many questions, a name outside the zone, a
    /// non-canonical expected value, a type that cannot be asked.
    #[error("invalid request: {detail}")]
    #[non_exhaustive]
    InvalidInput {
        /// What is wrong.
        detail: String,
    },
    /// Discovery could not establish the complete list of servers: no resolver returned an NS
    /// set for the zone, no resolver answered an address question for one of its NS names (a
    /// lookup failure, as opposed to an answer that there is no address), a resolver returned
    /// an unreadable value, or the discovery timeout passed. Usually transient; nothing is
    /// cached.
    #[error("no usable name servers for zone {zone}: {detail}")]
    #[non_exhaustive]
    NoNameServers {
        /// The zone.
        zone: DomainName,
        /// Why.
        detail: String,
    },
    /// The zone has more name servers than the limits allow; the list is never truncated.
    #[error("zone {zone} has {count} name server addresses, more than the configured limit")]
    #[non_exhaustive]
    TooManyNameServers {
        /// The zone.
        zone: DomainName,
        /// The number found at the step that exceeded a limit: NS names (more than 16),
        /// addresses of one NS name and family (more than 8), or servers in all, those that are
        /// not asked included (more than `max_servers`).
        count: usize,
    },
    /// The expectations were not met within the timeout.
    #[error("expectations not met within the timeout")]
    #[non_exhaustive]
    Timeout {
        /// The report of the last round.
        report: Report,
    },
}

impl InspectorError {
    /// Whether repeating the same call later can succeed without anyone changing anything:
    /// not the configuration, not the request, not the zone's delegation.
    ///
    /// - [`Config`](InspectorError::Config) and [`InvalidInput`](InspectorError::InvalidInput):
    ///   false. The configuration or the request has to change.
    /// - [`NoNameServers`](InspectorError::NoNameServers): true. Its usual causes pass (a
    ///   resolver that did not answer, a failed address lookup, the discovery timeout), and a
    ///   failed discovery is not cached, so a repeat discovers anew. A name that is not a
    ///   delegated zone fails the same way every time and the error does not tell the two
    ///   apart: bound the repeats.
    /// - [`TooManyNameServers`](InspectorError::TooManyNameServers): false. The delegation or
    ///   the configured limits have to change.
    /// - [`Timeout`](InspectorError::Timeout): true when every name server the wait waited for
    ///   was asked; a later wait can find the expectations met. False when the report holds a
    ///   server that was waited for and cannot be asked ([`NameServer::not_asked`]): with
    ///   [`WaitOptions::ignore_unaskable_name_servers`] off, any such server; with it on, the
    ///   case that no server of the zone can be asked. While discovery finds the same servers,
    ///   no wait on the zone succeeds, however long it runs.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            InspectorError::Config { .. }
            | InspectorError::InvalidInput { .. }
            | InspectorError::TooManyNameServers { .. } => false,
            InspectorError::NoNameServers { .. } => true,
            InspectorError::Timeout { report } => {
                let unasked = report
                    .servers
                    .iter()
                    .filter(|row| row.server.reason().is_some())
                    .count();
                if report.unaskable_ignored > 0 {
                    // Left out of the condition; the wait needs one server that is asked.
                    unasked < report.servers.len()
                } else {
                    unasked == 0
                }
            }
        }
    }

    fn config(detail: &str) -> InspectorError {
        InspectorError::Config {
            detail: bounded(detail),
        }
    }

    fn invalid(detail: &str) -> InspectorError {
        InspectorError::InvalidInput {
            detail: bounded(detail),
        }
    }

    fn no_servers(zone: &DomainName, detail: &str) -> InspectorError {
        InspectorError::NoNameServers {
            zone: zone.clone(),
            detail: bounded(detail),
        }
    }
}

impl Inspector {
    /// An inspector with this configuration. Fails with [`InspectorError::Config`] for a zero
    /// timeout, `max_servers` of zero, `max_questions` of zero or above
    /// [`InspectorConfig::QUESTIONS_CEILING`], `max_questions_per_round` above
    /// [`InspectorConfig::QUESTIONS_PER_ROUND_CEILING`] or below `max_questions`, more than 16
    /// resolvers, a resolver listed twice, recursive discovery without resolvers, a static
    /// list that is empty or longer than `max_servers` or holds a server that is not asked, or
    /// a resolver or static name-server address no query can be sent to: port 0, the
    /// unspecified address (`0.0.0.0`, `::`) or a multicast address. Loopback and private
    /// addresses are accepted in both lists.
    ///
    /// No socket is opened here.
    pub fn new(config: InspectorConfig) -> Result<Inspector, InspectorError> {
        let transport = NetTransport::new(config.query_timeout);
        Ok(Inspector {
            engine: Engine::new(config, transport)?,
        })
    }

    /// The authoritative servers of `zone`, by the configured discovery. With recursive
    /// discovery the list also holds the servers that are not asked, with the reason
    /// ([`NameServer::not_asked`]); a static list is returned as given.
    pub async fn name_servers(&self, zone: &DomainName) -> Result<Vec<NameServer>, InspectorError> {
        self.engine.name_servers(zone).await
    }

    /// One question to one server, recursion not desired. A type that cannot be asked
    /// (ALIAS, ANAME, OPT, the query and meta types) is answered [`Answer::Failed`] without a
    /// query. The address is the caller's choice: no address policy applies, as for a static
    /// list. A [`NameServer`] that is not asked has no [`NameServer::query_addr`] to pass.
    ///
    /// The answer always needs the AA flag: without it, it is [`Answer::NotAuthoritative`].
    /// [`InspectorConfig::accept_static_without_aa`] does not reach this call, also when the
    /// address is one of the static list, because the address here is not taken from that
    /// list. A caller that wants a static list read without AA uses [`Inspector::observe`].
    pub async fn query_server(&self, server: SocketAddr, question: &Question) -> Answer {
        match ask_for(question, false) {
            Ok(ask) => {
                self.engine
                    .ask(server, &ask, Mode::Server { require_aa: true })
                    .await
            }
            Err(detail) => Answer::Failed(detail),
        }
    }

    /// One question to every configured resolver, recursion desired, all at once. The result
    /// is in the order of the configuration. A CNAME chain inside an answer is followed to the
    /// records of the asked type (at most 8 links). After a followed chain the response code
    /// describes its last name (RFC 6604): [`Answer::NxDomain`] or [`Answer::NoData`] then says
    /// that the name the chain ends at does not exist or has no data of the type, not that the
    /// asked name does not. An answer without the AA flag whose answer
    /// section is empty and whose authority section holds NS records and no SOA, a referral,
    /// means that the resolver did not recurse: it is [`Answer::Failed`], never
    /// [`Answer::NoData`] or [`Answer::NxDomain`].
    pub async fn query_recursive(&self, question: &Question) -> Vec<(SocketAddr, Answer)> {
        self.engine.query_recursive(question).await
    }

    /// One round: every question at every name server of the zone, at most 128 questions in
    /// flight at a time. The answers of a server are in the order of `questions`; a server that
    /// is not asked has an [`Answer::NotAsked`] for each. 1 to
    /// [`InspectorConfig::max_questions`] questions (default 32), every name within the zone;
    /// the servers that are asked times the questions at most
    /// [`InspectorConfig::max_questions_per_round`] (default 1024). Beyond either limit the
    /// call is [`InspectorError::InvalidInput`], naming the configured limit, and sends nothing
    /// to a name server. The round takes at most
    /// `ceil(asked servers × questions / 128) × query_timeout`. A question given twice is asked
    /// twice; only [`Inspector::wait`] asks identical questions once.
    ///
    /// `observe` returns the answers only and judges nothing: there is no "every server
    /// agrees" verdict, so [`WaitOptions::ignore_unaskable_name_servers`] has no counterpart
    /// here. A caller that wants the same rule leaves out the rows whose
    /// [`NameServer::not_asked`] is set and requires at least one row to remain.
    pub async fn observe(
        &self,
        zone: &DomainName,
        questions: &[Question],
    ) -> Result<Vec<(NameServer, Vec<Answer>)>, InspectorError> {
        self.engine.observe(zone, questions).await
    }

    /// Polls until every name server of the zone satisfies every expectation in the same round
    /// (design section 8.6, `docs/design/08-inspector.md` in the repository). A server that is not
    /// asked never satisfies anything, so with one the wait ends in [`InspectorError::Timeout`],
    /// whose report names the reason — unless [`WaitOptions::ignore_unaskable_name_servers`] is on,
    /// which leaves such servers out of the condition (but never all of them: a zone none of whose
    /// servers can be asked still ends in the timeout) and counts them in
    /// [`Report::unaskable_ignored`]. At least one round runs; the last round starts no later than
    /// `options.timeout` after the start. A pause is cut to the deadline but never below
    /// `options.interval` less the jitter: when less time than that is left, the wait ends without
    /// a further round. An `options.interval` below [`WaitOptions::MIN_INTERVAL`] is
    /// [`InspectorError::InvalidInput`], and so are more than [`InspectorConfig::max_questions`]
    /// expectations (default 32) and a round of more than
    /// [`InspectorConfig::max_questions_per_round`] questions (asked servers times distinct
    /// questions, default 1024), before anything is sent to a name server. Each round sends at most
    /// that many questions and takes at most `ceil(asked servers × distinct questions / 128) ×
    /// query_timeout`, so the call returns within discovery plus `options.timeout` plus one such
    /// round. Dropping the future cancels every query it started.
    ///
    /// The name servers are discovered once, before the first round, and the list is fixed for
    /// the whole wait; with recursive discovery it can be a cached list up to
    /// [`InspectorConfig::ns_cache_ttl`] old. A change of the zone's delegation made after that
    /// list was discovered is not seen: the wait keeps asking the servers it started with.
    pub async fn wait(
        &self,
        zone: &DomainName,
        expectations: &[Expectation],
        options: &WaitOptions,
    ) -> Result<Report, InspectorError> {
        self.engine.wait(zone, expectations, options).await
    }
}

/// The inspector's logic over any [`Transport`].
pub(crate) struct Engine<T> {
    config: InspectorConfig,
    transport: T,
    cache: NsCache,
}

impl<T: Transport> Engine<T> {
    pub(crate) fn new(config: InspectorConfig, transport: T) -> Result<Engine<T>, InspectorError> {
        config.validate()?;
        Ok(Engine {
            config,
            transport,
            cache: NsCache::default(),
        })
    }

    /// One question to one address, bounded by the query timeout, classified per `mode`.
    pub(crate) async fn ask(&self, server: SocketAddr, ask: &Ask, mode: Mode) -> Answer {
        self.ask_classified(server, ask, mode).await.answer
    }

    /// [`Engine::ask`], with what the public [`Answer`] does not say: whether an answer arrived
    /// that could not be read.
    pub(crate) async fn ask_classified(
        &self,
        server: SocketAddr,
        ask: &Ask,
        mode: Mode,
    ) -> Classified {
        let mut unanswered = Unanswered {
            server,
            rtype: ask.rtype,
            recursion: ask.recursion,
            started: Instant::now(),
            armed: true,
        };
        let outcome = tokio::time::timeout(
            self.config.query_timeout,
            self.transport.exchange(server, ask),
        )
        .await
        .unwrap_or(Err(exchange::Failure::Timeout));
        unanswered.armed = false;
        let classified = classify(outcome, ask, mode);
        unanswered.emit(classified.answer.kind());
        classified
    }

    async fn query_recursive(&self, question: &Question) -> Vec<(SocketAddr, Answer)> {
        let ask = match ask_for(question, true) {
            Ok(ask) => ask,
            Err(detail) => {
                return self
                    .config
                    .resolvers
                    .iter()
                    .map(|resolver| (*resolver, Answer::Failed(detail.clone())))
                    .collect();
            }
        };
        let ask = &ask;
        join_all(self.config.resolvers.iter().map(|resolver| async move {
            let answer = self
                .ask(*resolver, ask, Mode::Resolver { follow: true })
                .await;
            (*resolver, answer)
        }))
        .await
    }
}

/// A question that is out and has no answer yet. Dropped while armed, which is what dropping
/// the future of the question does, it emits the query event with the kind [`CANCELED`];
/// [`Engine::ask_classified`] disarms it when the exchange returns. A future that is never
/// polled has asked nothing and emits nothing.
struct Unanswered {
    server: SocketAddr,
    rtype: u16,
    recursion: bool,
    started: Instant,
    armed: bool,
}

impl Unanswered {
    /// Emits the event of the question, which ended with an answer of this kind.
    fn emit(&self, answer: &'static str) {
        tracing::debug!(
            target: TARGET,
            server = %self.server,
            rtype = %RecordType::from_code(self.rtype),
            recursion = self.recursion,
            answer,
            duration_ms = duration_ms(self.started.elapsed()),
            "dns query"
        );
    }
}

impl Drop for Unanswered {
    fn drop(&mut self) {
        // A panic that unwinds through the question is not a cancellation, and an event
        // emitted while unwinding could panic again.
        if self.armed && !std::thread::panicking() {
            self.emit(CANCELED);
        }
    }
}

/// Milliseconds for an event field, saturating.
fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// The transport's form of a question; refuses types that cannot be asked.
fn ask_for(question: &Question, recursion: bool) -> Result<Ask, String> {
    let rtype = askable(question.rtype)?;
    Ok(Ask {
        name: TargetName::from(&question.name).wire().to_vec(),
        rtype,
        recursion,
    })
}

/// The type code of a type that can be asked: not a pseudo-type, not OPT, not a query or meta
/// type (RFC 6895 section 3.1).
fn askable(rtype: RecordType) -> Result<u16, String> {
    match rtype.code() {
        Some(code) if !rtype.is_meta() => Ok(code),
        Some(_) => Err(format!(
            "{rtype} is a query or meta type and cannot be asked"
        )),
        None => Err(format!(
            "{rtype} is a provider pseudo-type and cannot be asked"
        )),
    }
}
