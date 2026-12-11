//! The propagation inspector: observe DNS at authoritative name servers and resolvers.
//!
//! Compiled with the feature `inspector`. The inspector holds no secrets and has no connection
//! to the provider clients. It
//!
//! - finds the authoritative name servers of a zone: through recursive resolvers, by following
//!   the delegations from the root, or from a list the application gives ([`NsDiscovery`]),
//!   and says which it was ([`Inspector::discover`], [`NsSource`]);
//! - finds the zone an arbitrary name belongs to, with that zone's name servers
//!   ([`Inspector::discover_zone_of`]): for an application that has a name (a mail exchanger,
//!   a PTR name, a subdomain) and does not know where its zone begins;
//! - follows a question through CNAME links at the authoritative servers, also into other
//!   zones, and reports every link with its zone and the answers of each server
//!   ([`Inspector::resolve`]);
//! - asks any question of any record type at one server ([`Inspector::query_server`]), at every
//!   configured resolver ([`Inspector::query_recursive`]) or at every server of a zone
//!   ([`Inspector::observe`]), also at the servers of one earlier discovery
//!   ([`Inspector::observe_at`]) and with one deadline for a group of calls
//!   ([`Inspector::within`]);
//! - waits until every server of a zone satisfies a set of [`Expectation`]s in the same round
//!   ([`Inspector::wait`]) and reports per server ([`Report`]), also under the deadline of a
//!   check ([`Within::wait`]);
//! - implements [`CnameLookup`](crate::dns01::CnameLookup) over the resolvers with a quorum of
//!   two, for [`follow_cname`](crate::dns01::follow_cname);
//! - ends a call early when the application's [`StopSignal`] fires, with
//!   what the call gathered so far ([`Inspector::with_stop`], [`Within::with_stop`]).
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
//! numbers left out ([`Report::unaskable_ignored`], [`Report::no_route_ignored`]), the rounds
//! and the elapsed time. NS names and their addresses are public
//! delegation data, not secrets; no event carries a value of a record the application asks
//! about.

mod answer;
mod chain;
mod cname;
mod config;
mod cuts;
mod discovery;
mod exchange;
#[cfg(test)]
mod harness;
mod iterative;
mod readiness;
#[cfg(test)]
mod readiness_tests;
#[cfg(test)]
mod stop_tests;
#[cfg(test)]
mod testing;
mod wait;
mod within;

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use futures_util::future::join_all;
use tokio::time::Instant;

pub use chain::{ChainEnd, ChainLink, Resolution};
pub use config::{
    AddressRefusal, InspectorConfig, IpFamilies, NameServer, NotAsked, NsDiscovery, NsSource,
    PUBLIC_RESOLVERS, ROOT_SERVERS,
};
pub use discovery::{Discovery, DiscoveryFailure};
pub use readiness::{ReadinessReport, ReadinessReset, ReadinessResetSource, ResolverReport};
pub use wait::{Report, ServerReport, WaitOptions};
pub use within::Within;

use answer::{Classified, Mode, classify};
use discovery::NsCache;
use exchange::{Ask, NetTransport, Reply, Transport, bounded};

use crate::ReadinessPolicy;
use crate::error::StopCause;
use crate::name::{DomainName, TargetName};
use crate::record::{CharacterStrings, RecordData, RecordType, Ttl, Txt, TxtBoundaries};
use crate::stop::{self, StopSignal};

/// The `tracing` target of the inspector's events.
const TARGET: &str = "zonewright::inspector";

/// The deadline of a call made through [`Inspector::within`]; `None` for a call without one.
pub(crate) type Until = Option<Instant>;

/// Where a call made under a [`StopSignal`] stopped (design section 8.15): the details of
/// [`InspectorError::Stopped`] and [`ChainEnd::Stopped`]. Constants, so that a detail names the
/// place and nothing of a question. A call stopped at its first poll has the detail of the view
/// of `src/stop.rs`.
pub(crate) mod at {
    /// The check before a question is sent.
    pub(crate) const QUESTION: &str = "stopped before a question was sent";
    /// A question in flight, abandoned.
    pub(crate) const IN_FLIGHT: &str = "stopped while a question was in flight; it was abandoned";
    /// A discovery of name servers or of the zone of a name, abandoned.
    pub(crate) const DISCOVERY: &str =
        "stopped while the name servers were being discovered; nothing of it was cached";
    /// The check before a round of a wait.
    pub(crate) const ROUND: &str = "stopped before a round of the wait";
    /// The pause between two rounds of a wait.
    pub(crate) const PAUSE: &str = "stopped in the pause between two rounds of the wait";
    /// The check before the next name of a chain is asked.
    pub(crate) const LINK: &str = "stopped before the next name of the chain was asked";
}

/// The kind of answer in the event of a question that was dropped before it had an answer. Not
/// the name of an [`Answer`] variant: nothing was returned.
const CANCELED: &str = "canceled";

/// The kind of answer in the event of a question of a discovery from the root that was
/// answered with a referral. Any other question with that answer is `not_authoritative`.
const REFERRAL: &str = "referral";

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
///
/// Two answers are equal when they say the same: [`Answer::Records`] compares its `ttl` and
/// its `records`, and not `served_txt`, which describes how the values were served and not
/// what they are (design section 8.5).
#[derive(Clone, Debug)]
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
        /// For an answer of type TXT read from a server: how each TXT record was served, one
        /// entry per record in the order the answer held them, a value the server sent twice
        /// included. Empty for every other type and in an answer built with
        /// [`Answer::records`].
        ///
        /// A TXT value is one value whatever character-strings it was served in: `records`
        /// holds it once, it is compared as one value, and it equals the value a provider
        /// client returned (design section 4.4). This field takes no part in comparing
        /// answers, nor in a [`Condition`] of the joined reading; an [`Expectation`] of the
        /// kept reading ([`Expectation::with_txt_boundaries`]) compares its values with the
        /// strings of each record served here ([`TxtStrings::strings`]).
        served_txt: Vec<TxtStrings>,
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
    /// No acceptable answer arrived within the query timeout, or before the deadline of a call
    /// made through [`Inspector::within`]; a question such a deadline left no time for is not
    /// sent and has this answer too ([`Within::remaining`] is then zero).
    Timeout,
    /// Anything else: another response code, a malformed message, a network error. The text is
    /// at most 512 bytes without control characters and quotes no record data.
    Failed(String),
    /// The server was not asked, for this reason (see [`NameServer`]). Appears in every result
    /// with a row per name server: [`Inspector::observe`], [`Inspector::observe_at`],
    /// [`Inspector::wait`], [`Inspector::wait_at`] and the links of [`Inspector::resolve`]; it
    /// satisfies nothing. With [`InspectorConfig::report_no_route`] on, also the answer to a
    /// question of such a round that could not be sent to a server that is asked
    /// ([`NotAsked::NoRoute`]).
    NotAsked(NotAsked),
    /// The call was stopped before this question had an answer: the [`StopSignal`] it ran under
    /// ([`Within::with_stop`]) fired while the question was in flight, which was abandoned, or
    /// before it was sent. It says nothing about the server and satisfies nothing. Only in the
    /// result of a call made under a signal (design section 8.15).
    Stopped,
}

impl Answer {
    /// An [`Answer::Records`] with this TTL and these values, sorted and without duplicates as
    /// the inspector reports them. For an application's own tests of code that reads answers;
    /// the inspector builds its answers itself.
    #[must_use]
    pub fn records(ttl: Ttl, mut records: Vec<RecordData>) -> Answer {
        records.sort();
        records.dedup();
        Answer::Records {
            ttl,
            records,
            served_txt: Vec::new(),
        }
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
            Answer::Stopped => "stopped",
        }
    }
}

impl PartialEq for Answer {
    /// Equal when the two say the same; `served_txt` of [`Answer::Records`] is not compared.
    fn eq(&self, other: &Answer) -> bool {
        match (self, other) {
            (
                Answer::Records { ttl, records, .. },
                Answer::Records {
                    ttl: other_ttl,
                    records: other_records,
                    ..
                },
            ) => ttl == other_ttl && records == other_records,
            (Answer::Cname(target), Answer::Cname(other)) => target == other,
            (Answer::Failed(detail), Answer::Failed(other)) => detail == other,
            (Answer::NotAsked(reason), Answer::NotAsked(other)) => reason == other,
            (Answer::NoData, Answer::NoData)
            | (Answer::NxDomain, Answer::NxDomain)
            | (Answer::Refused, Answer::Refused)
            | (Answer::ServFail, Answer::ServFail)
            | (Answer::NotAuthoritative, Answer::NotAuthoritative)
            | (Answer::Timeout, Answer::Timeout)
            | (Answer::Stopped, Answer::Stopped) => true,
            // Every variant is named, so that a new one cannot be forgotten above.
            (
                Answer::Records { .. }
                | Answer::NoData
                | Answer::NxDomain
                | Answer::Cname(_)
                | Answer::Refused
                | Answer::ServFail
                | Answer::NotAuthoritative
                | Answer::Timeout
                | Answer::Failed(_)
                | Answer::NotAsked(_)
                | Answer::Stopped,
                _,
            ) => false,
        }
    }
}

impl Eq for Answer {}

/// How one TXT record of an answer was served: its value, and the lengths of the
/// character-strings the server sent it in ([`Answer::Records`], field `served_txt`).
///
/// A value of 300 octets is usually served as two strings, of 255 and 45 octets; a value of 20
/// octets that arrives as `[7, 13]` was split by whoever wrote it. Either way `value` is the
/// same [`RecordData`] the record model gives for the data, which compares directly with a
/// value read from a provider (design section 8.5).
///
/// Built by the inspector; the struct can gain fields, so it has no literal form outside the
/// crate.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TxtStrings {
    /// The value of the record, as it appears in `records` of the answer.
    pub value: RecordData,
    /// The length in octets of each character-string of the record, in the order served:
    /// one entry for a value served as one string. Each is at most 255, there is at least one,
    /// and they add up to the length of the value's data.
    pub lengths: Vec<usize>,
}

impl TxtStrings {
    /// The record as the character-strings it was served in: the value's data cut at the
    /// served lengths. Its [`CharacterStrings::to_data`] is the value of the record in the kept
    /// reading ([`TxtBoundaries::Kept`]), which compares directly with a value a provider client
    /// read in that reading.
    #[must_use]
    pub fn strings(&self) -> CharacterStrings {
        let joined = Txt::from_data(&self.value).unwrap_or_else(|_| Txt::empty());
        let data = joined.as_bytes();
        let mut strings = Vec::with_capacity(self.lengths.len());
        let mut at = 0usize;
        for &length in &self.lengths {
            let end = at.saturating_add(length);
            match data.get(at..end) {
                Some(string) => strings.push(string.to_vec()),
                None => return CharacterStrings::from_txt(&joined),
            }
            at = end;
        }
        if at != data.len() {
            return CharacterStrings::from_txt(&joined);
        }
        // The lengths come from one RDATA, so the strings fit; the default split otherwise.
        CharacterStrings::new(strings).unwrap_or_else(|_| CharacterStrings::from_txt(&joined))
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
    /// The reading TXT values are compared in (design sections 4.4 and 8.6).
    /// [`TxtBoundaries::Joined`], the default: a value is its joined data, whatever strings a
    /// server serves it in, and every expected value is of that reading (a value whose strings
    /// are not the default split, [`CharacterStrings::is_default_split`], is refused as invalid
    /// input). [`TxtBoundaries::Kept`]: every served record is the character-strings it was
    /// served in ([`TxtStrings::strings`]), and the expected values are compared with those
    /// (values built with [`CharacterStrings::to_data`]). For a question of another type than
    /// TXT, both read the same.
    pub txt_boundaries: TxtBoundaries,
}

impl Expectation {
    /// The expectation that the answer to `question` satisfies `condition`, in the joined
    /// reading of TXT values.
    #[must_use]
    pub fn new(question: Question, condition: Condition) -> Expectation {
        Expectation {
            question,
            condition,
            txt_boundaries: TxtBoundaries::Joined,
        }
    }

    /// The same expectation in the given reading of TXT values.
    ///
    /// ```
    /// use zonewright::inspector::{Condition, Expectation, Question};
    /// use zonewright::{CharacterStrings, DomainName, RecordType, TxtBoundaries};
    ///
    /// let name = DomainName::parse("printer._ipp._tcp.example.org")?;
    /// let attributes = CharacterStrings::new(["txtvers=1", "rp=printers/1"])?.to_data()?;
    /// let served = Expectation::new(
    ///     Question::new(name, RecordType::TXT),
    ///     Condition::Exact(vec![attributes]),
    /// )
    /// .with_txt_boundaries(TxtBoundaries::Kept);
    /// assert_eq!(served.txt_boundaries, TxtBoundaries::Kept);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn with_txt_boundaries(self, txt: TxtBoundaries) -> Expectation {
        Expectation {
            txt_boundaries: txt,
            ..self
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
    /// an unreadable value, or the discovery timeout passed. From the root: no root server
    /// gave a usable answer, the delegations could not be followed down to the zone, a server
    /// answered with authority that the name is not a delegated zone, or the address of a name
    /// server could not be established. `cause` tells these apart. Usually transient. A failed
    /// discovery is not cached, with one exception the application turns on: a discovery from
    /// the root that ended with [`DiscoveryFailure::RootUnreachable`] is remembered for
    /// [`InspectorConfig::root_unreachable_ttl`] (zero by default), and `remembered` says so.
    #[error("no usable name servers for zone {zone}: {detail}")]
    #[non_exhaustive]
    NoNameServers {
        /// The zone; from [`Inspector::discover_zone_of`], the name whose zone was looked for,
        /// while that zone is not known.
        zone: DomainName,
        /// Why, for a person.
        detail: String,
        /// Why, for code: what an application reads to decide between repeating the call,
        /// asking a resolver instead ([`Inspector::query_recursive`]) and giving up.
        cause: DiscoveryFailure,
        /// `Some` when this call asked nothing: the inspector remembered that a discovery
        /// from the root found the root unreachable this long ago
        /// ([`InspectorConfig::root_unreachable_ttl`]), and the cause is
        /// [`DiscoveryFailure::RootUnreachable`]. `None` for a failure this call established
        /// itself.
        remembered: Option<Duration>,
        /// With [`DiscoveryFailure::RootUnreachable`]: true when at least one root address
        /// answered the discovery's question with a DNS message, and the answer was one a root
        /// server does not give: an answer without the AA flag that is not a referral toward
        /// the name, an authoritative answer about a name below a top-level domain, `REFUSED`,
        /// `SERVFAIL` or another error code. False when every root address that was asked
        /// stayed silent or could not be reached (a timeout, a network error).
        ///
        /// It tells a network that answers DNS at the root's addresses itself (a redirect of
        /// port 53 to a resolver of its own, a split-horizon server) from one that lets no DNS
        /// through. The inspector sees the answer, not who sent it: true says that something
        /// answered at a root address unlike a root server, not what it was. Some root
        /// addresses may also have stayed silent. With `remembered` set, the value is the one
        /// the remembered discovery found ([`InspectorConfig::root_unreachable_ttl`]). Always
        /// false for any other cause (design section 8.12).
        answered_unlike_a_root: bool,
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
    /// The wait did not satisfy its expectations or readiness policy within the timeout.
    #[error("expectations not met within the timeout")]
    #[non_exhaustive]
    Timeout {
        /// The report of the last round, or of a readiness wait that ran no rounds.
        report: Report,
    },
    /// The [`StopSignal`] the call ran under ([`Inspector::with_stop`], [`Within::with_stop`])
    /// fired, or its deadline passed, before the call completed (design section 8.15). The call
    /// only read DNS, so nothing is left to settle; no question of it is in flight any more, and
    /// nothing a stopped discovery found was cached.
    #[error("the call was stopped ({cause}): {detail}")]
    #[non_exhaustive]
    Stopped {
        /// What ended the call: the signal, or the deadline of the signal. The deadline of
        /// [`Inspector::within`] is not a stop: when it comes first, the call ends as described
        /// at [`Within`].
        cause: StopCause,
        /// Where the call stopped, for a person.
        detail: String,
        /// From a wait once a round has run: the report of the last round, as
        /// [`InspectorError::Timeout`] carries it. When the stop cut that round, the questions
        /// without an answer by then are [`Answer::Stopped`] and the answers that arrived are
        /// kept. [`Report::deadline_reached`] is false. A non-default readiness wait stopped
        /// after discovery but before its first round has an empty round report. Otherwise,
        /// `None` when no round ran and from every other call.
        report: Option<Report>,
        /// From [`Inspector::observe`] and [`Inspector::observe_at`] when the stop cut the
        /// round: one row per name server, as the call returns them, with the answers that
        /// arrived and [`Answer::Stopped`] for the others. Empty when the call stopped before
        /// the round, and for every other call.
        rows: Vec<(NameServer, Vec<Answer>)>,
    },
}

impl InspectorError {
    /// Whether repeating the same call later can succeed without anyone changing anything:
    /// not the configuration, not the request, not the zone's delegation.
    ///
    /// - [`Config`](InspectorError::Config) and [`InvalidInput`](InspectorError::InvalidInput):
    ///   false. The configuration or the request has to change.
    /// - [`NoNameServers`](InspectorError::NoNameServers): true, unless its `cause` is
    ///   [`DiscoveryFailure::NotDelegated`]. Its usual causes pass (a resolver or a root server
    ///   that did not answer, a failed address lookup, the discovery timeout, the deadline of a
    ///   call made through [`Inspector::within`]), and a failed discovery is not cached, so a
    ///   repeat discovers anew. The one failure the inspector can remember, when the
    ///   application sets [`InspectorConfig::root_unreachable_ttl`], is retryable too: the
    ///   repeat asks again once that time has passed. With discovery through resolvers a name that is not a
    ///   delegated zone fails the same way every time and the error does not tell the two
    ///   apart: bound the repeats. Discovery from the root does tell them apart: an
    ///   authoritative answer that the name is not a delegated zone is `NotDelegated`, and
    ///   repeating the call does not help until the delegation changes.
    /// - [`TooManyNameServers`](InspectorError::TooManyNameServers): false. The delegation or
    ///   the configured limits have to change.
    /// - [`Timeout`](InspectorError::Timeout): true when every name server the wait waited for
    ///   was asked; a later wait can find the expectations met. False when the report holds a
    ///   server that was waited for and cannot be asked ([`NameServer::not_asked`]): with
    ///   [`WaitOptions::ignore_unaskable_name_servers`] off, any such server; with it on, the
    ///   case that no server of the zone can be asked. While discovery finds the same servers,
    ///   no wait on the zone succeeds, however long it runs. A row of a server that is asked
    ///   and that a question could not be sent to ([`NotAsked::NoRoute`], with
    ///   [`InspectorConfig::report_no_route`]) does not count as one that cannot be asked
    ///   here: the host's route can come back.
    /// - [`Stopped`](InspectorError::Stopped): true, as for a stopped call of a provider client:
    ///   the application stopped the call, and the same call made later can complete.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            InspectorError::Config { .. }
            | InspectorError::InvalidInput { .. }
            | InspectorError::TooManyNameServers { .. } => false,
            InspectorError::NoNameServers { cause, .. } => {
                !matches!(cause, DiscoveryFailure::NotDelegated)
            }
            InspectorError::Stopped { .. } => true,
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

    /// The error of a call stopped at `at` for `cause`, with nothing gathered.
    fn stopped(cause: StopCause, at: &str) -> InspectorError {
        InspectorError::Stopped {
            cause,
            detail: bounded(at),
            report: None,
            rows: Vec::new(),
        }
    }

    /// The error of a call stopped at a safe point that returned `error` (an `Error::Stopped`
    /// of `src/stop.rs`).
    fn stopped_by(error: &crate::Error) -> InspectorError {
        InspectorError::stopped(
            error.stop_cause().unwrap_or(StopCause::Signal),
            error
                .detail()
                .map_or(at::QUESTION, |detail| detail.as_str()),
        )
    }

    /// `self`, or the stop the call being polled observed in its place: the error of a call
    /// that observed a stop is [`InspectorError::Stopped`], whatever error the code after the
    /// safe point made of it (the rule of `stop::conclude` for the clients). The report of a
    /// timeout is kept. Outside a call under a signal, `self`.
    fn or_stopped(self) -> InspectorError {
        if matches!(self, InspectorError::Stopped { .. }) {
            return self;
        }
        let Some((cause, at)) = stop::first_observed() else {
            return self;
        };
        let report = match self {
            InspectorError::Timeout { report } => Some(report),
            _ => None,
        };
        InspectorError::Stopped {
            cause,
            detail: bounded(at),
            report,
            rows: Vec::new(),
        }
    }

    fn no_servers(zone: &DomainName, detail: &str) -> InspectorError {
        InspectorError::no_servers_because(zone, DiscoveryFailure::Other, detail)
    }

    fn no_servers_because(
        zone: &DomainName,
        cause: DiscoveryFailure,
        detail: &str,
    ) -> InspectorError {
        InspectorError::NoNameServers {
            zone: zone.clone(),
            detail: bounded(detail),
            cause,
            remembered: None,
            answered_unlike_a_root: false,
        }
    }

    /// [`InspectorError::no_servers_because`] for a failure of a discovery from the root,
    /// with the flag `answered_unlike_a_root` (set only with
    /// [`DiscoveryFailure::RootUnreachable`]).
    fn root_failure(
        zone: &DomainName,
        cause: DiscoveryFailure,
        detail: &str,
        answered_unlike_a_root: bool,
    ) -> InspectorError {
        InspectorError::NoNameServers {
            zone: zone.clone(),
            detail: bounded(detail),
            cause,
            remembered: None,
            answered_unlike_a_root: answered_unlike_a_root
                && cause == DiscoveryFailure::RootUnreachable,
        }
    }

    /// The error of a discovery from the root that was not started, because the root was
    /// found unreachable `age` ago with `detail`, and with what answered at its addresses then.
    fn remembered_root_unreachable(
        zone: &DomainName,
        age: Duration,
        detail: &str,
        answered_unlike_a_root: bool,
    ) -> InspectorError {
        InspectorError::NoNameServers {
            zone: zone.clone(),
            detail: bounded(&format!(
                "the root was found unreachable {} s ago and is not asked again yet: {detail}",
                age.as_secs()
            )),
            cause: DiscoveryFailure::RootUnreachable,
            remembered: Some(age),
            answered_unlike_a_root,
        }
    }
}

impl Inspector {
    /// An inspector with this configuration. Fails with [`InspectorError::Config`] for a zero
    /// timeout, `max_servers` of zero, `max_questions` of zero or above
    /// [`InspectorConfig::QUESTIONS_CEILING`], `max_questions_per_round` above
    /// [`InspectorConfig::QUESTIONS_PER_ROUND_CEILING`] or below `max_questions`,
    /// `max_cname_links` above [`InspectorConfig::CNAME_LINKS_CEILING`], `servfail_retries`
    /// above [`InspectorConfig::SERVFAIL_RETRIES_CEILING`], more than 16
    /// resolvers, a resolver listed twice, recursive discovery without resolvers, a static
    /// list that is empty or longer than `max_servers` or holds a server that is not asked, or
    /// a resolver or static name-server address no query can be sent to: port 0, the
    /// unspecified address (`0.0.0.0`, `::`) or a multicast address. Loopback and private
    /// addresses are accepted in both lists. For discovery from the root: no root hint, more
    /// than 32, none in the configured address families, or one no query can be sent to.
    ///
    /// No socket is opened here.
    pub fn new(config: InspectorConfig) -> Result<Inspector, InspectorError> {
        let transport = NetTransport::new(config.query_timeout);
        Ok(Inspector {
            engine: Engine::new(config, transport)?,
        })
    }

    /// The authoritative servers of `zone`, by the configured discovery. A discovered list also
    /// holds the servers that are not asked, with the reason ([`NameServer::not_asked`]); a
    /// static list is returned as given. [`Inspector::discover`] returns the same list together
    /// with where it came from.
    pub async fn name_servers(&self, zone: &DomainName) -> Result<Vec<NameServer>, InspectorError> {
        self.engine.name_servers(zone).await
    }

    /// The authoritative servers of `zone` and where the list came from, as one value that
    /// later calls can be pinned to: [`Inspector::observe_at`] and [`Inspector::wait_at`] ask
    /// exactly the servers of a [`Discovery`] and discover nothing themselves.
    ///
    /// This is how one check reads all of its rows from one source: discover once, show
    /// [`Discovery::source`], and run every round of the check against that value. The servers
    /// are found as by [`Inspector::name_servers`], the cache included.
    ///
    /// ```no_run
    /// use zonewright::inspector::{Inspector, InspectorConfig, Question};
    /// use zonewright::{DomainName, RecordType};
    ///
    /// # async fn check() -> Result<(), Box<dyn std::error::Error>> {
    /// let inspector = Inspector::new(InspectorConfig::default())?;
    /// let zone = DomainName::parse("example.org")?;
    /// let servers = inspector.discover(&zone).await?;
    /// println!("asking the name servers found through {}", servers.source());
    /// let mx = [Question::new(zone.clone(), RecordType::MX)];
    /// let txt = [Question::new(zone.clone(), RecordType::TXT)];
    /// // Both rounds ask the same servers, whatever the cache or the delegation does meanwhile.
    /// let first = inspector.observe_at(&servers, &mx).await?;
    /// let second = inspector.observe_at(&servers, &txt).await?;
    /// # let _ = (first, second);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn discover(&self, zone: &DomainName) -> Result<Discovery, InspectorError> {
        self.engine.discovery(zone, None).await
    }

    /// The zone `name` belongs to and that zone's authoritative servers, in one call: for a
    /// name whose zone apex the application does not know (a mail exchanger, a PTR name, a
    /// subdomain, the target of a CNAME). [`Discovery::zone`] of the result is the apex; the
    /// value pins [`Inspector::observe_at`] and [`Inspector::wait_at`] like the result of
    /// [`Inspector::discover`], and any name at or below that apex can be asked through it.
    ///
    /// The name does not have to exist: a name that is not in the DNS still belongs to the
    /// zone whose servers say so. A name that is an apex is its own zone; a name below a
    /// delegated child zone belongs to the child, not to the parent; an empty non-terminal and
    /// a name that is a CNAME belong to the zone that holds them. The top of the tree is the
    /// root zone: a name under a top-level domain that does not exist belongs to it.
    ///
    /// How the zone is found depends on [`InspectorConfig::discovery`] (design section 8.13,
    /// `docs/design/08-inspector.md` in the repository):
    ///
    /// - [`NsDiscovery::Iterative`]: the delegations are followed from the root with the
    ///   question `name SOA`, down to the servers of the deepest zone cut at or above the
    ///   name. Their authoritative answer names the zone: the name itself when it has a SOA
    ///   record, otherwise the owner of the SOA record in the authority section of the
    ///   negative answer. The zone's NS set and the addresses are then established as by
    ///   [`Inspector::discover`]. When the deepest delegation leads to servers none of which
    ///   answers, the delegated zone is returned with the delegation's servers, as rows that
    ///   will say so, and is not cached.
    /// - [`NsDiscovery::Recursive`]: the resolvers are asked for `name SOA`, one at a time
    ///   until one answers, and the zone is read from the answer the same way; then its NS
    ///   set and the addresses, as by [`Inspector::discover`].
    /// - [`NsDiscovery::Static`]: the servers of the list are asked for `name SOA`, one at a
    ///   time until one answers, and the zone is read from the answer the same way. The list
    ///   itself is the result's servers. The answer needs the AA flag unless
    ///   [`InspectorConfig::accept_static_without_aa`] is set, and a server that never puts a
    ///   SOA record into its answers cannot name a zone.
    ///
    /// In every mode, an answer that does not name the zone although it says something about
    /// the name (the name is a CNAME, which cannot be an apex, or a negative answer carries no
    /// SOA record) moves the question one label up, at most 8 times. Nothing else climbs the
    /// labels: the usual cost over [`Inspector::discover`] is one question.
    ///
    /// Errors are those of [`Inspector::discover`], with the name in the place of the zone
    /// while the zone is not known. The zone found for a name is cached like the list of the
    /// zone ([`InspectorConfig::ns_cache_ttl`]; not for a static list), so a name added below
    /// a new delegation can be reported under the parent zone for that long.
    ///
    /// ```no_run
    /// use zonewright::inspector::{Inspector, InspectorConfig, NsDiscovery, Question};
    /// use zonewright::{DomainName, RecordType};
    ///
    /// # async fn check() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut config = InspectorConfig::default();
    /// config.discovery = NsDiscovery::from_root();
    /// let inspector = Inspector::new(config)?;
    /// let host = DomainName::parse("mx1.mail.example.org")?;
    /// let servers = inspector.discover_zone_of(&host).await?;
    /// println!("{host} is in the zone {}", servers.zone());
    /// let rows = inspector
    ///     .observe_at(&servers, &[Question::new(host, RecordType::A)])
    ///     .await?;
    /// # let _ = rows;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn discover_zone_of(&self, name: &DomainName) -> Result<Discovery, InspectorError> {
        self.engine.discovery_of(name, None).await
    }

    /// The zone whose servers answer `question` with authority, and that zone's servers: the
    /// value to pass to [`Inspector::observe_at`] and [`Inspector::wait_at`] together with the
    /// question (design section 8.13, `docs/design/08-inspector.md` in the repository).
    ///
    /// For every type but DS this is [`Inspector::discover_zone_of`] of the question's name. A
    /// DS rrset is data of the parent zone, at the name of a delegation (RFC 4034 section 5),
    /// and a resolver asks the parent's servers for it (RFC 4035 section 4.2): the servers of
    /// the child zone are authoritative for the name but do not hold the set, and answer that it
    /// does not exist (RFC 4035 section 3.1.4.1). For DS the result is therefore the zone of the
    /// name's parent, found as by [`Inspector::discover_zone_of`] of the parent, at the same
    /// cost:
    ///
    /// - a name that is a zone cut (a delegated child zone's apex): the parent zone;
    /// - a name that is not a cut: its own zone, the same as for any other type, where a DS set
    ///   is ordinary data of that zone (normally there is none);
    /// - a parent and a child zone served by the same servers: the parent zone, whose servers
    ///   answer a DS question from the parent's data (RFC 4035 section 3.1.4.1);
    /// - the root: [`InspectorError::InvalidInput`], since the root has no parent and no DS
    ///   rrset. Nothing is sent.
    ///
    /// [`Inspector::observe`], [`Inspector::wait`] and their `_at` forms refuse a DS question
    /// at the apex of the zone they ask, for the same reason.
    ///
    /// ```no_run
    /// use zonewright::inspector::{Inspector, InspectorConfig, Question};
    /// use zonewright::{DomainName, RecordType};
    ///
    /// # async fn check() -> Result<(), Box<dyn std::error::Error>> {
    /// let inspector = Inspector::new(InspectorConfig::default())?;
    /// let child = DomainName::parse("child.example.org")?;
    /// let question = Question::new(child, RecordType::DS);
    /// // The servers of example.org, where the delegation of child.example.org is.
    /// let parent = inspector.discover_zone_for(&question).await?;
    /// let rows = inspector.observe_at(&parent, &[question]).await?;
    /// # let _ = rows;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn discover_zone_for(
        &self,
        question: &Question,
    ) -> Result<Discovery, InspectorError> {
        self.engine.discovery_for(question, None).await
    }

    /// Asks `question` at the authoritative servers of the zone its name belongs to and
    /// follows CNAME records, also into other zones, until a name answers the question itself
    /// (design section 8.14, `docs/design/08-inspector.md` in the repository).
    ///
    /// For each name, starting with the name of the question: the zone of the name and its servers
    /// are found as by [`Inspector::discover_zone_for`] (for DS, the zone of the name's parent),
    /// every server is asked the question at that name, and when a server answers with a CNAME the
    /// walk goes on at the target. The [`Resolution`] holds one [`ChainLink`] per name asked, with
    /// the zone, the source of the server list and the answer of every server, and says how the
    /// walk ended ([`ChainEnd`]); [`Resolution::answers`] are the rows of the name it ended at.
    ///
    /// The rules of the chain are those of [`follow_cname`](crate::dns01::follow_cname),
    /// which this call runs: at most [`InspectorConfig::max_cname_links`] links (default 8),
    /// and a target that is a name already asked is a loop.
    ///
    /// A CNAME is followed when at least one server of the zone answers it and no server
    /// names another target. Servers that say different things about a name are therefore
    /// not an error, and not hidden: every row is in the link, and
    /// [`ChainLink::servers_agree`] is false for it. Two different targets end the walk
    /// ([`ChainEnd::Conflict`]).
    ///
    /// `Err` is [`InspectorError::InvalidInput`] only, for a type that cannot be asked and for
    /// DS at the root.
    /// Whatever goes wrong on the way is in the result: a zone that could not be found ends
    /// the walk with [`ChainEnd::Failed`] and its error, and the links before it are kept.
    ///
    /// Each name costs one discovery, bounded by [`InspectorConfig::discovery_timeout`], and
    /// one question to every server of its zone. Without a deadline a long chain of slow
    /// zones can take that many times those bounds: [`Within::resolve`] gives the whole walk
    /// one budget.
    pub async fn resolve(&self, question: &Question) -> Result<Resolution, InspectorError> {
        self.engine.resolve(question, None).await
    }

    /// How long ago a discovery from the root found the root unreachable, while the inspector
    /// remembers that ([`InspectorConfig::root_unreachable_ttl`]): until that time has passed,
    /// every discovery from the root fails at once with
    /// [`DiscoveryFailure::RootUnreachable`] and asks nothing. Asks nothing itself.
    ///
    /// `None` when nothing is remembered: the setting is zero (the default), the discovery is
    /// not from the root, no discovery found the root unreachable, the time has passed, or a
    /// root server has answered since (a discovery that was already under way when another one
    /// failed). An application that falls back to resolvers reads it to choose the source of a
    /// check before it starts, instead of learning it from the first error.
    ///
    /// ```
    /// use std::time::Duration;
    /// use zonewright::inspector::{Inspector, InspectorConfig, NsDiscovery};
    ///
    /// let mut config = InspectorConfig::default();
    /// config.discovery = NsDiscovery::from_root();
    /// config.root_unreachable_ttl = Duration::from_secs(60);
    /// let inspector = Inspector::new(config)?;
    /// // Nothing has been asked yet, so nothing is remembered.
    /// assert_eq!(inspector.root_unreachable(), None);
    /// # Ok::<(), zonewright::inspector::InspectorError>(())
    /// ```
    #[must_use]
    pub fn root_unreachable(&self) -> Option<Duration> {
        self.engine.remembered_root().map(|(age, ..)| age)
    }

    /// The same calls with one deadline for all of them: `budget` from now.
    ///
    /// The value returned is a view of this inspector whose calls, taken together, do not run
    /// past the deadline: discovery, every question to a name server or a resolver, and every
    /// link of a CNAME chain followed through it ([`Within`] implements
    /// [`CnameLookup`](crate::dns01::CnameLookup)). The clock starts here, not at the first
    /// call. The limits of the configuration stay in force: the deadline only ever shortens a
    /// call. A zero budget is accepted; every call then returns at once with nothing sent.
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use zonewright::dns01::follow_cname;
    /// use zonewright::inspector::{Inspector, InspectorConfig, Question};
    /// use zonewright::{DomainName, RecordType};
    ///
    /// # async fn check() -> Result<(), Box<dyn std::error::Error>> {
    /// let inspector = Inspector::new(InspectorConfig::default())?;
    /// let zone = DomainName::parse("example.org")?;
    /// let name = DomainName::parse("_acme-challenge.example.org")?;
    /// // Eight seconds for the whole check of this name.
    /// let check = inspector.within(Duration::from_secs(8));
    /// let chain = follow_cname(&check, &name, 8).await?;
    /// let servers = check.discover(&zone).await?;
    /// let rows = check
    ///     .observe_at(&servers, &[Question::new(name, RecordType::TXT)])
    ///     .await?;
    /// # let _ = (chain, rows);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn within(&self, budget: Duration) -> Within<'_> {
        Within::new(self, budget)
    }

    /// The same calls under `stop`, without a deadline of the view's own: a [`Within`] whose
    /// every call ends at its next safe point once the signal fires or its deadline passes
    /// ([`Within::with_stop`], design section 8.15). The application gives the inspector the
    /// [`StopSignal`] it gives its provider clients through [`Stoppable`](crate::Stoppable),
    /// so one shutdown ends both. [`Inspector::within`] followed by [`Within::with_stop`] gives
    /// a view both a budget and a stop.
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use zonewright::inspector::{
    ///     Condition, Expectation, Inspector, InspectorConfig, InspectorError, Question,
    ///     WaitOptions,
    /// };
    /// use zonewright::{DomainName, RecordData, RecordType, StopSignal};
    ///
    /// # async fn check() -> Result<(), Box<dyn std::error::Error>> {
    /// let inspector = Inspector::new(InspectorConfig::default())?;
    /// // Fired by the service's stop handler.
    /// let shutdown = StopSignal::new();
    /// let zone = DomainName::parse("example.org")?;
    /// let name = DomainName::parse("_acme-challenge.example.org")?;
    /// let expected = Expectation::new(
    ///     Question::new(name, RecordType::TXT),
    ///     Condition::Present(vec![RecordData::parse(RecordType::TXT, "\"token\"")?]),
    /// );
    /// let options = WaitOptions::new(Duration::from_secs(600));
    /// match inspector.with_stop(shutdown.clone()).wait(&zone, &[expected], &options).await {
    ///     Ok(report) => println!("published after {} rounds", report.rounds),
    ///     Err(InspectorError::Stopped { report, .. }) => {
    ///         // Shutting down: the rows of the last round, if one ran.
    ///         let _ = report;
    ///     }
    ///     Err(other) => return Err(other.into()),
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn with_stop(&self, stop: StopSignal) -> Within<'_> {
        Within::unbounded(self).with_stop(stop)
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
        self.engine.query_server(server, question, None).await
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
    ///
    /// The source of these answers is the resolvers, each named by its address in the result,
    /// not the zone's name servers: no discovery runs and no name server is asked.
    pub async fn query_recursive(&self, question: &Question) -> Vec<(SocketAddr, Answer)> {
        self.engine.query_recursive(question, None).await
    }

    /// One round: every question at every name server of the zone, at most 128 questions in
    /// flight at a time. The answers of a server are in the order of `questions`; a server that
    /// is not asked has an [`Answer::NotAsked`] for each. 1 to
    /// [`InspectorConfig::max_questions`] questions (default 32), every name within the zone,
    /// and no DS question at the zone's apex: a DS rrset is asked at the servers of the parent
    /// zone ([`Inspector::discover_zone_for`]);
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

    /// [`Inspector::observe`] at the servers of an earlier [`Inspector::discover`]: one round
    /// of every question at every server of `servers`, with no discovery and no look at the
    /// cache. Every name must be within [`Discovery::zone`], and a DS question not at its apex;
    /// the limits are those of [`Inspector::observe`].
    ///
    /// Answers need the AA flag, unless the list is a static one
    /// ([`NsSource::Static`]) and [`InspectorConfig::accept_static_without_aa`] is set.
    pub async fn observe_at(
        &self,
        servers: &Discovery,
        questions: &[Question],
    ) -> Result<Vec<(NameServer, Vec<Answer>)>, InspectorError> {
        self.engine.observe_at(servers, questions, None).await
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

    /// [`Inspector::wait`] at the servers of an earlier [`Inspector::discover`]: no discovery
    /// runs, and every round asks exactly the servers of `servers`. Every name must be within
    /// [`Discovery::zone`], and a DS question not at its apex ([`Inspector::observe`]).
    /// [`Report::source`] repeats [`Discovery::source`].
    pub async fn wait_at(
        &self,
        servers: &Discovery,
        expectations: &[Expectation],
        options: &WaitOptions,
    ) -> Result<Report, InspectorError> {
        self.engine
            .wait_at(servers, expectations, options, None)
            .await
    }

    /// Waits for a single expectation at its effective owner, with optional recursive and
    /// stability checks. `zone` serves the effective owner; `original_name` may be outside it.
    ///
    /// Each round first checks the zone's name servers, using the same validation, retry and
    /// ignore rules as [`Self::wait`]. Only if they agree are the first `required_resolvers`
    /// configured resolver endpoints queried concurrently for the same record type at
    /// `original_name`. CNAMEs are followed within each recursive reply. Each selected endpoint
    /// must satisfy the same condition and TXT boundaries. No resolver failure is ignored.
    /// An insufficient number of configured resolvers is [`InspectorError::InvalidInput`]
    /// before discovery.
    ///
    /// The stability window begins when the first fully successful round completes. A failed
    /// round resets it, including when a previously counted name server can no longer be asked.
    /// A positive window is confirmed only by a successful round that starts at or after its
    /// end. With a zero window the first fully successful round suffices.
    ///
    /// With a non-default policy, discovery and both stages of every round share one strict
    /// [`WaitOptions::timeout`] from the start of the operation. Reports include readiness
    /// diagnostics. Discovery failures retain their usual error without a report. With the
    /// default policy (zero for both fields), this is exactly [`Self::wait`] for one expectation:
    /// no recursive readiness checks, no readiness diagnostics, and unchanged timeout rules.
    pub async fn wait_ready(
        &self,
        zone: &DomainName,
        expectation: &Expectation,
        original_name: &DomainName,
        policy: &ReadinessPolicy,
        options: &WaitOptions,
    ) -> Result<Report, InspectorError> {
        if *policy == ReadinessPolicy::DISABLED {
            return self
                .wait(zone, std::slice::from_ref(expectation), options)
                .await;
        }
        Within::unbounded(self)
            .wait_ready(zone, expectation, original_name, policy, options)
            .await
    }

    /// [`Self::wait_ready`] at the servers of an earlier [`Self::discover`], without discovery.
    pub async fn wait_ready_at(
        &self,
        discovery: &Discovery,
        expectation: &Expectation,
        original_name: &DomainName,
        policy: &ReadinessPolicy,
        options: &WaitOptions,
    ) -> Result<Report, InspectorError> {
        if *policy == ReadinessPolicy::DISABLED {
            return self
                .wait_at(discovery, std::slice::from_ref(expectation), options)
                .await;
        }
        Within::unbounded(self)
            .wait_ready_at(discovery, expectation, original_name, policy, options)
            .await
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

    /// One question to one address, bounded by the query timeout and by `until`, classified
    /// per `mode`.
    pub(crate) async fn ask(
        &self,
        server: SocketAddr,
        ask: &Ask,
        mode: Mode,
        until: Until,
    ) -> Answer {
        self.ask_classified(server, ask, mode, until).await.answer
    }

    async fn query_server(&self, server: SocketAddr, question: &Question, until: Until) -> Answer {
        match ask_for(question, false) {
            Ok(ask) => {
                self.ask(server, &ask, Mode::Server { require_aa: true }, until)
                    .await
            }
            Err(detail) => Answer::Failed(detail),
        }
    }

    /// [`Engine::ask`], with what the public [`Answer`] does not say: whether an answer arrived
    /// that could not be read.
    pub(crate) async fn ask_classified(
        &self,
        server: SocketAddr,
        ask: &Ask,
        mode: Mode,
        until: Until,
    ) -> Classified {
        self.ask_reply(server, ask, mode, until, false).await.0
    }

    /// [`Engine::ask_classified`], with the reply the classification was made from when one
    /// arrived: discovery from the root reads the delegation in it.
    ///
    /// The question is bounded by the query timeout and by `until`, whichever is earlier. A
    /// question `until` leaves no time for is not sent: it is [`Answer::Timeout`] without an
    /// exchange and without an event, since nothing went out.
    ///
    /// With `descent`, the question is one of a discovery from the root, and the event of a
    /// question that was answered with a referral says so.
    pub(crate) async fn ask_reply(
        &self,
        server: SocketAddr,
        ask: &Ask,
        mode: Mode,
        until: Until,
        descent: bool,
    ) -> (Classified, Option<Reply>) {
        // Under a fired stop the question is not sent, and emits no event (design section 8.15).
        if stop::point(at::QUESTION).is_err() {
            return (Classified::of(Answer::Stopped), None);
        }
        let now = Instant::now();
        if until.is_some_and(|at| at <= now) {
            return (Classified::of(Answer::Timeout), None);
        }
        // An instant that cannot be represented is one the other bound ends first.
        let limit = match (now.checked_add(self.config.query_timeout), until) {
            (Some(own), Some(at)) => Some(own.min(at)),
            (own, at) => own.or(at),
        };
        let mut unanswered = Unanswered {
            server,
            rtype: ask.rtype,
            recursion: ask.recursion,
            started: Instant::now(),
            armed: true,
        };
        let exchange = async {
            let mut exchange = std::pin::pin!(self.transport.exchange(server, ask));
            match limit {
                Some(at) => within::before(at, exchange.as_mut()).await,
                None => Some(exchange.await),
            }
            .unwrap_or(Err(exchange::Failure::Timeout))
        };
        // A stop while the question is in flight abandons it; `unanswered` is still armed, so
        // its event says `canceled`, as for a dropped question.
        let Ok(outcome) = stop::interruptible(at::IN_FLIGHT, exchange).await else {
            return (Classified::of(Answer::Stopped), None);
        };
        unanswered.armed = false;
        let (classified, reply) = classify(outcome, ask, mode);
        let referral = descent
            && classified.answer == Answer::NotAuthoritative
            && reply.as_ref().is_some_and(|reply| reply.referral);
        unanswered.emit(if referral {
            REFERRAL
        } else {
            classified.answer.kind()
        });
        (classified, reply)
    }

    async fn query_recursive(
        &self,
        question: &Question,
        until: Until,
    ) -> Vec<(SocketAddr, Answer)> {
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
        self.ask_resolvers(&self.config.resolvers, &ask, until)
            .await
    }

    async fn ask_resolvers(
        &self,
        resolvers: &[SocketAddr],
        ask: &Ask,
        until: Until,
    ) -> Vec<(SocketAddr, Answer)> {
        join_all(resolvers.iter().map(|&resolver| async move {
            let answer = self
                .ask(resolver, ask, Mode::Resolver { follow: true }, until)
                .await;
            (resolver, answer)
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

/// The name whose zone's servers answer `question` with authority: the question's name, or for
/// DS its parent. A DS rrset is data of the parent zone, at the name of a delegation (RFC 4034
/// section 5); the servers of the child zone are authoritative for the name but do not hold the
/// set, and a resolver asks the parent's servers for it (RFC 4035 sections 3.1.4.1 and 4.2). The
/// zone of the parent is the parent zone when the name is a cut, and the name's own zone when it
/// is not. The root has no parent and no DS rrset: `InvalidInput`.
pub(crate) fn authority_name(question: &Question) -> Result<DomainName, InspectorError> {
    if question.rtype != RecordType::DS {
        return Ok(question.name.clone());
    }
    question.name.parent().ok_or_else(|| {
        InspectorError::invalid("the root has no parent zone and so no DS rrset to ask for")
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
