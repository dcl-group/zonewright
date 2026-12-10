//! Helpers shared by the live tests (design section 12.5; run only by the maintainer).
//!
//! What a live test needs beyond its client: the environment, a random tag, a record of the
//! requests the client sent, the lines that let a person find what a failed run left in the zone,
//! and a look at the zone's authoritative name servers.
//!
//! Nothing here prints a setting or a credential. The request log holds what the transport's
//! `tracing` event holds (method, path without the query string, status) and nothing else.

// The output of a live run is its record: these helpers print to standard error on purpose.
#![allow(clippy::print_stderr)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tracing::field::{Field, Visit};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::SubscriberExt as _;
use zonewright::{
    AnyProvider, CharacterStrings, Context, ContextOptions, DeleteOutcome, DomainName, Error,
    ErrorKind, Expect, Operation, Provider, ProviderId, RecordData, RecordType, RrSet, RrsetTtl,
    SetOutcome, TargetName, TtlSupport, Txt, TxtBoundaries,
};

/// The target of the transport's events (`src/http/retry.rs`).
const HTTP_TARGET: &str = "zonewright::http";

/// The target of the RFC 2136 client's events (`src/providers/rfc2136/transport.rs` and
/// `axfr.rs`): one per message exchange, with the operation (`op`), the attempt, the RCODE of
/// the answer where there was one and the time; never the message.
const RFC2136_TARGET: &str = "zonewright::rfc2136";

/// The `op` of an RFC 2136 event that changes the zone: an UPDATE with an update section. The
/// others (`check`, an UPDATE with a prerequisite alone; `query`; `transfer`, an AXFR) change
/// nothing.
pub const RFC2136_WRITE: &str = "update";

/// The wait for the name servers where the provider's metadata states no propagation timeout.
const DNS_TIMEOUT: Duration = Duration::from_secs(300);

/// The request log of a live run, set by [`log`]. A live test calls [`log`] before its first
/// request (`TESTING_PROVIDERS.md`, section 4, rule 2), and no test of the default run calls it,
/// so a set log is what tells a live run from a mock-backed one ([`is_live`]).
static LOG: OnceLock<RequestLog> = OnceLock::new();

/// Set when a request of the live run was refused for its rate in a way the request log cannot
/// show (a refusal with another status than `429`, such as Route 53's `400 Throttling`): by
/// [`note`] and by the `settle` helpers, which see the error of every write.
static RATE_REFUSED: AtomicBool = AtomicBool::new(false);

/// Whether this process is a live run: [`log`] was called. In a mock-backed run (a twin of the
/// assumptions test) it is false, and the helpers below are strict where a live run is lenient.
pub fn is_live() -> bool {
    LOG.get().is_some()
}

thread_local! {
    /// Set by [`settle_injected_losses`] on the thread of a mock-backed test that injects lost
    /// answers on purpose.
    static INJECTED_LOSSES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Turns the settling by a read on for a mock-backed test whose mock loses answers on purpose
/// (a fault that applies a write and drops the connection), on the thread that calls it: the
/// test's own (`#[tokio::test]` runs its tasks on one thread). Without it, an unknown outcome
/// under the mock is returned as it is ([`settle`]).
pub fn settle_injected_losses() {
    INJECTED_LOSSES.with(|set| set.set(true));
}

/// Notes an error a live test met: a rate refusal (`ErrorKind::RateLimited`) makes
/// [`rate_refused`] true for the rest of the run. Does nothing in a mock-backed run, so that a
/// twin's injected refusal cannot reach another test of the process.
pub fn note(e: &Error) {
    if is_live() && e.kind() == ErrorKind::RateLimited {
        RATE_REFUSED.store(true, Ordering::SeqCst);
    }
}

/// Whether the provider refused a request of this live run for its rate: a `429` in the request
/// log, or a refusal noted by [`note`] (the `settle` helpers note every error of a write). From
/// then on the run sends nothing more, not even its cleanup (`TESTING_PROVIDERS.md`, section 4,
/// rule 5). A `429` the transport repeated until the request succeeded counts as well: the log
/// holds the refused attempt, and the run stops before its next write all the same. Always false
/// in a mock-backed run.
pub fn rate_refused() -> bool {
    let Some(log) = LOG.get() else {
        return false;
    };
    RATE_REFUSED.load(Ordering::SeqCst) || log.since(0).iter().any(|s| s.status == Some(429))
}

/// Panics, before a request is sent, when the run was refused for its rate (section 4, rule 5):
/// the body of a live test ends there, and [`body_ended`] then keeps its cleanup from sending.
pub fn stop_if_rate_refused(test: &str) {
    if rate_refused() {
        panic!(
            "live: {test}: RATE REFUSED: the provider refused a request for its rate; no further \
             request is sent"
        );
    }
}

/// Whether a text of a body (its panic, or a failure it recorded) tells of a rate refusal: it
/// holds `RateLimited`, the name of the error's variant and kind in their `Debug` form, or the
/// `RATE REFUSED` of [`stop_if_rate_refused`].
fn tells_of_rate(text: &str) -> bool {
    text.contains("RateLimited") || text.contains("RATE REFUSED")
}

/// How a live test's body ended, before its cleanup (`TESTING_PROVIDERS.md`, section 4, rules 3
/// and 5). After a rate refusal (a `429` in the request log, a refusal [`note`]d, a body that
/// panicked on one, or a body that returned failures, `Vec<String>`, one of which tells of one)
/// it prints the announced `names` for removal once the refusal has ended and raises the body's
/// panic again, or panics itself: the cleanup is never reached. Otherwise it returns what the
/// body returned, or its panic for the test to raise again after its cleanup.
pub fn body_ended<T: 'static>(
    test: &str,
    names: &[&DomainName],
    outcome: Result<T, tokio::task::JoinError>,
) -> Result<T, Box<dyn std::any::Any + Send>> {
    let outcome = match outcome {
        Ok(value) => Ok(value),
        Err(e) if e.is_panic() => Err(e.into_panic()),
        Err(e) => panic!("live: {test}: the body did not run to its end: {e}"),
    };
    let told = match &outcome {
        Ok(value) => (value as &dyn std::any::Any)
            .downcast_ref::<Vec<String>>()
            .is_some_and(|failed| failed.iter().any(|f| tells_of_rate(f))),
        Err(panic) => panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .is_some_and(tells_of_rate),
    };
    if rate_refused() || told {
        eprintln!(
            "live: {test}: RATE REFUSED: no further request is sent, the cleanup included; \
             remove these names by hand once the refusal has ended:"
        );
        for name in names {
            eprintln!("live: {test}:   {name}");
        }
        match outcome {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(_) => panic!("live: {test}: the provider refused a request for its rate"),
        }
    }
    outcome
}

/// Whether the cleanup of a live test may send its next request: not after a rate refusal
/// (`TESTING_PROVIDERS.md`, section 4, rule 5). When it may not, `what` is added to `left` as
/// not sent. An error of the cleanup is passed to [`note`] by the caller.
pub fn cleanup_may_send(left: &mut Vec<String>, what: &str) -> bool {
    if rate_refused() {
        left.push(format!("{what}: not sent after a rate refusal"));
        return false;
    }
    true
}

/// A variable of the environment; a missing one fails the test with a message naming it.
pub fn env(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| panic!("set {key} to run the live test"))
}

/// A random 64-bit number without a dependency: the standard library seeds its hasher keys
/// randomly per process.
pub fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    hasher.finish()
}

/// One attempt of a request, as the transport reported it.
///
/// For the RFC 2136 client, which speaks DNS rather than HTTP, `method` is the event's `op`
/// (`check`, `query`, `transfer` or [`RFC2136_WRITE`]), `path` is empty and `status` is the
/// RCODE of the answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    /// The HTTP method, or the operation of an RFC 2136 exchange.
    pub method: String,
    /// The path, without the query string; empty for an RFC 2136 exchange.
    pub path: String,
    /// The status of the answer, or the RCODE of an RFC 2136 answer; `None` when the attempt
    /// ended without one.
    pub status: Option<u16>,
}

impl Sent {
    /// Whether this is an RFC 2136 exchange that changes the zone.
    pub fn is_rfc2136_write(&self) -> bool {
        self.path.is_empty() && self.method == RFC2136_WRITE
    }
}

/// The attempts the clients of this process sent, in order.
#[derive(Clone, Default)]
pub struct RequestLog {
    entries: Arc<Mutex<Vec<Sent>>>,
}

impl RequestLog {
    /// A position in the log, to read from later.
    pub fn mark(&self) -> usize {
        self.entries.lock().expect("request log poisoned").len()
    }

    /// The attempts recorded since `mark`.
    pub fn since(&self, mark: usize) -> Vec<Sent> {
        let entries = self.entries.lock().expect("request log poisoned");
        entries
            .get(mark..)
            .map(<[Sent]>::to_vec)
            .unwrap_or_default()
    }

    /// The statuses recorded since `mark`, each with the number of attempts that got it, in
    /// ascending order; an attempt without an answer counts under `None`.
    pub fn statuses_since(&self, mark: usize) -> Vec<(Option<u16>, usize)> {
        let mut counts = std::collections::BTreeMap::new();
        for sent in self.since(mark) {
            *counts.entry(sent.status).or_insert(0_usize) += 1;
        }
        counts.into_iter().collect()
    }
}

#[derive(Default)]
struct SentVisitor {
    method: Option<String>,
    path: Option<String>,
    status: Option<u16>,
    op: Option<String>,
    rcode: Option<u16>,
}

impl Visit for SentVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "method" => self.method = Some(value.to_owned()),
            "path" => self.path = Some(value.to_owned()),
            "op" => self.op = Some(value.to_owned()),
            _ => {}
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        match field.name() {
            "status" => self.status = u16::try_from(value).ok(),
            "rcode" => self.rcode = u16::try_from(value).ok(),
            _ => {}
        }
    }

    fn record_debug(&mut self, _field: &Field, _value: &dyn std::fmt::Debug) {}
}

impl<S: tracing::Subscriber> Layer<S> for RequestLog {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let target = event.metadata().target();
        if target != HTTP_TARGET && target != RFC2136_TARGET {
            return;
        }
        let mut visitor = SentVisitor::default();
        event.record(&mut visitor);
        if target == RFC2136_TARGET {
            if let Some(op) = visitor.op {
                self.entries
                    .lock()
                    .expect("request log poisoned")
                    .push(Sent {
                        method: op,
                        path: String::new(),
                        status: visitor.rcode,
                    });
            }
            return;
        }
        if let (Some(method), Some(path)) = (visitor.method, visitor.path) {
            self.entries
                .lock()
                .expect("request log poisoned")
                .push(Sent {
                    method,
                    path,
                    status: visitor.status,
                });
        }
    }
}

/// Starts the record of a live run and returns the request log: every `tracing` event of the
/// crate from `DEBUG` up goes to standard error, so the kept output of a run shows method, path
/// and status of each request, and the transport's events are also collected for the test to
/// read. Installed once per process, as the global subscriber: a live test runs alone in its
/// process (`--exact`), and a scoped subscriber can miss events of call sites another thread
/// registered first.
pub fn log() -> &'static RequestLog {
    LOG.get_or_init(|| {
        let log = RequestLog::default();
        let subscriber = tracing_subscriber::registry()
            // Only the crate's own events: those of the HTTP stack below it are not part of the
            // record and are not held to hard rule 1.
            .with(
                tracing_subscriber::filter::Targets::new()
                    .with_target("zonewright", tracing::Level::DEBUG),
            )
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(std::io::stderr),
            )
            .with(log.clone());
        tracing::subscriber::set_global_default(subscriber)
            .expect("no other global subscriber in a live test's process");
        print_run();
        log
    })
}

/// Prints the line every live log begins with: the commit the test was built from and whether the
/// tree was clean, from `ZONEWRIGHT_LIVE_COMMIT` and `ZONEWRIGHT_LIVE_TREE`, which the runner sets
/// (`TESTING_PROVIDERS.md`, section 3); `unknown` for a variable that is not set. Called once per
/// process by [`log`].
pub fn print_run() {
    let var = |key: &str| std::env::var(key).unwrap_or_else(|_| "unknown".to_owned());
    eprintln!(
        "live: run: commit {} tree {}",
        var("ZONEWRIGHT_LIVE_COMMIT"),
        var("ZONEWRIGHT_LIVE_TREE")
    );
}

/// Settles a write whose outcome is unknown, the one honest way: one gateway error or timeout on
/// one request must not fail a live test that runs for forty minutes, and an unknown outcome is
/// settled by a read (`TESTING_PROVIDERS.md`, "Deciding what a failing step means").
///
/// In a live run ([`is_live`]), after a rate refusal ([`rate_refused`]) nothing is sent: the
/// call panics before the write ([`stop_if_rate_refused`]), and a rate refusal of the write is
/// [`note`]d and returned as it is (`TESTING_PROVIDERS.md`, section 4, rule 5).
///
/// `write` is sent; its answer is returned as it is, unless it is an error with
/// [`Error::maybe_applied`] in a live run. Then the set at `zone`, `name` and `rtype` is read
/// through `reader`. When `holds` finds it as the write would have left it, the line
/// `live: <test>: NOTE: the <what> of <name> <type> ended in <error kind> and was applied` is
/// printed and `applied` is returned as the write's outcome. Otherwise the write is sent once
/// more and its answer is returned: an error then is the test's to record as `FAILED:`. An error
/// of the read is returned as it is.
///
/// In a mock-backed run (a twin) the error is returned as it is, with a printed line: a mock
/// without an injected fault answers every request, so an unknown outcome there is a defect of
/// the client, and settling it by a read would hide it. A twin that injects lost answers on
/// purpose turns the settling on with [`settle_injected_losses`].
///
/// [`settle_set`], [`settle_delete`] and [`settle_value`] are this with the check of a create or
/// replacement, of a delete and of a TXT value operation.
#[allow(clippy::too_many_arguments)]
pub async fn settle<T, Fut>(
    test: &str,
    what: &str,
    reader: &AnyProvider,
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    holds: impl Fn(Option<&RrSet>) -> bool,
    applied: T,
    write: impl Fn() -> Fut,
) -> Result<T, Error>
where
    Fut: std::future::Future<Output = Result<T, Error>>,
{
    settle_in(
        test,
        what,
        reader,
        zone,
        name,
        rtype,
        TxtBoundaries::Joined,
        holds,
        applied,
        write,
    )
    .await
}

/// [`settle`] with the set read in the TXT reading `txt` (`get_rrset_with`): for a write of the
/// kept reading, whose effect a joined read may not show (a change of the cuts alone).
#[allow(clippy::too_many_arguments)]
pub async fn settle_in<T, Fut>(
    test: &str,
    what: &str,
    reader: &AnyProvider,
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    txt: TxtBoundaries,
    holds: impl Fn(Option<&RrSet>) -> bool,
    applied: T,
    write: impl Fn() -> Fut,
) -> Result<T, Error>
where
    Fut: std::future::Future<Output = Result<T, Error>>,
{
    stop_if_rate_refused(test);
    let e = match write().await {
        Err(e) if e.kind() == ErrorKind::RateLimited => {
            note(&e);
            return Err(e);
        }
        Err(e) if e.maybe_applied() => e,
        other => return other,
    };
    let kind = e.kind().as_str();
    if !is_live() && !INJECTED_LOSSES.with(std::cell::Cell::get) {
        eprintln!(
            "live: {test}: FAILED: the {what} of {name} {rtype} ended in {kind} ({e}) with \
             nothing injected: an unknown outcome against the mock is a defect of the client"
        );
        return Err(e);
    }
    eprintln!(
        "live: {test}: NOTE: the {what} of {name} {rtype} ended in {kind} ({e}): an unknown \
         outcome; the set is read"
    );
    let read = reader
        .get_rrset_with(zone, name, rtype, txt)
        .await
        .inspect_err(note)?;
    if holds(read.as_ref()) {
        eprintln!(
            "live: {test}: NOTE: the {what} of {name} {rtype} ended in {kind} and was applied"
        );
        return Ok(applied);
    }
    eprintln!(
        "live: {test}: NOTE: the {what} of {name} {rtype} ended in {kind} and was not applied; \
         it is sent once more"
    );
    stop_if_rate_refused(test);
    write().await.inspect_err(note)
}

/// [`settle`] for a create or a replacement: settled when the set reads with the records of
/// `written` (the TTL is not compared).
pub async fn settle_set<T, Fut>(
    test: &str,
    what: &str,
    reader: &AnyProvider,
    zone: &DomainName,
    written: &RrSet,
    applied: T,
    write: impl Fn() -> Fut,
) -> Result<T, Error>
where
    Fut: std::future::Future<Output = Result<T, Error>>,
{
    let holds = |read: Option<&RrSet>| read.is_some_and(|r| r.same_records(written));
    settle(
        test,
        what,
        reader,
        zone,
        written.name(),
        written.rtype(),
        holds,
        applied,
        write,
    )
    .await
}

/// [`settle`] for a change of the TTL: settled when the set reads with the records of `written`
/// and its TTL (a change of the TTL alone is applied only when the TTL changed).
pub async fn settle_ttl<T, Fut>(
    test: &str,
    what: &str,
    reader: &AnyProvider,
    zone: &DomainName,
    written: &RrSet,
    applied: T,
    write: impl Fn() -> Fut,
) -> Result<T, Error>
where
    Fut: std::future::Future<Output = Result<T, Error>>,
{
    let holds = |read: Option<&RrSet>| {
        read.is_some_and(|r| r.same_records(written) && r.ttl() == written.ttl())
    };
    settle(
        test,
        what,
        reader,
        zone,
        written.name(),
        written.rtype(),
        holds,
        applied,
        write,
    )
    .await
}

/// [`settle`] for a delete: settled when the set at `name` and `rtype` is gone.
#[allow(clippy::too_many_arguments)]
pub async fn settle_delete<T, Fut>(
    test: &str,
    what: &str,
    reader: &AnyProvider,
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    applied: T,
    write: impl Fn() -> Fut,
) -> Result<T, Error>
where
    Fut: std::future::Future<Output = Result<T, Error>>,
{
    let holds = |read: Option<&RrSet>| read.is_none();
    settle(test, what, reader, zone, name, rtype, holds, applied, write).await
}

/// [`settle`] for a TXT value operation at `name`: settled when the TXT set holds `value`
/// (`present`, after an add) or does not (after a removal).
#[allow(clippy::too_many_arguments)]
pub async fn settle_value<T, Fut>(
    test: &str,
    what: &str,
    reader: &AnyProvider,
    zone: &DomainName,
    name: &DomainName,
    value: &Txt,
    present: bool,
    applied: T,
    write: impl Fn() -> Fut,
) -> Result<T, Error>
where
    Fut: std::future::Future<Output = Result<T, Error>>,
{
    let data = value.to_data().ok();
    let holds = |read: Option<&RrSet>| {
        let held = matches!((read, &data), (Some(set), Some(data)) if set.contains(data));
        held == present
    };
    settle(
        test,
        what,
        reader,
        zone,
        name,
        RecordType::TXT,
        holds,
        applied,
        write,
    )
    .await
}

/// The smallest TTL the client of `id` accepts, or `None` where the TTL cannot be set: the TTL of
/// every set a live test will change or remove (`TESTING_PROVIDERS.md`, section 5, item 8), since
/// a name server may serve a changed or deleted set from its cache for the TTL it had.
pub fn smallest_ttl(id: ProviderId) -> Option<RrsetTtl> {
    match id.meta().capabilities.ttl {
        TtlSupport::PerRrset { min, .. } | TtlSupport::PerRecord { min, .. } => {
            RrsetTtl::from_secs(min).ok()
        }
        _ => None,
    }
}

/// Prints that the name servers are not asked about a set, with the reason: after a write or
/// delete that failed, the state it would have made is not waited for
/// (`TESTING_PROVIDERS.md`, section 5, item 9).
pub fn not_asked(test: &str, name: &DomainName, rtype: RecordType, why: &str) {
    eprintln!("live: {test}: NOT ASKED: {name} {rtype} at the name servers ({why})");
}

/// Says which names a test is about to write, before it writes: after a run that was killed or
/// whose cleanup failed, these lines are how a person finds what is left in the zone.
pub fn announce(test: &str, names: &[&DomainName]) {
    for name in names {
        eprintln!("live: {test}: writes at {name}");
    }
}

/// Prints what a cleanup could not remove. Called before the panic of a failed body is raised
/// again, so that the list is in the output whether the body passed or not.
pub fn report_cleanup(test: &str, left: &[String]) {
    if left.is_empty() {
        eprintln!("live: {test}: cleanup removed everything the test wrote");
    }
    for entry in left {
        eprintln!("live: {test}: CLEANUP FAILED, still in the zone: {entry}");
    }
}

/// What the zone's authoritative name servers are expected to answer.
#[derive(Clone, Debug)]
pub enum Dns {
    /// Every one of these records is in the rrset.
    Present(Vec<RecordData>),
    /// The rrset is exactly these records; an empty list means there is no such rrset.
    Exact(Vec<RecordData>),
    /// None of these records is in the rrset.
    Absent(Vec<RecordData>),
}

/// Waits until every authoritative name server of `zone` answers the question for `name` and
/// `rtype` as `expected`, and prints how long each took; fails with each server's last answer
/// when they do not agree within the provider's default propagation timeout (or five minutes
/// where its metadata states none; `ZONEWRIGHT_LIVE_DNS_TIMEOUT_SECS` overrides both).
///
/// This is the only step of a live test that does not go through the provider's API: it shows
/// that what the API accepted is what the name servers serve. `ZONEWRIGHT_LIVE_DNS=off` skips
/// it, for a zone that is not delegated to the provider; the skip is printed.
pub async fn dns(
    id: ProviderId,
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    expected: Dns,
) {
    dns_in(id, zone, name, rtype, expected, TxtBoundaries::Joined).await;
}

/// [`dns`] with the TXT data of `expected` compared in the reading `txt`
/// (`Expectation::with_txt_boundaries`): string for string in the kept one.
#[cfg(feature = "inspector")]
pub async fn dns_in(
    id: ProviderId,
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    expected: Dns,
    txt: TxtBoundaries,
) {
    use zonewright::inspector::{
        Condition, Expectation, Inspector, InspectorConfig, InspectorError, Question, WaitOptions,
    };

    if std::env::var("ZONEWRIGHT_LIVE_DNS").is_ok_and(|v| v == "off") {
        eprintln!("live: dns: SKIPPED for {name} {rtype} (ZONEWRIGHT_LIVE_DNS=off)");
        return;
    }
    let timeout = std::env::var("ZONEWRIGHT_LIVE_DNS_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_secs)
        .or(id.meta().default_propagation_timeout)
        .unwrap_or(DNS_TIMEOUT);
    let what = format!("{expected:?}");
    let condition = match expected {
        Dns::Present(records) => Condition::Present(records),
        Dns::Exact(records) => Condition::Exact(records),
        Dns::Absent(records) => Condition::Absent(records),
    };
    let inspector = Inspector::new(InspectorConfig::default()).unwrap();
    let expectation =
        Expectation::new(Question::new(name.clone(), rtype), condition).with_txt_boundaries(txt);
    let describe = |report: &zonewright::inspector::Report| {
        report
            .servers
            .iter()
            .map(|row| {
                format!(
                    "  {:?} {:?}: satisfied={} after={:?} answers={:?} not_asked={:?}",
                    row.server.name,
                    row.server.addr,
                    row.satisfied,
                    row.first_satisfied_after,
                    row.answers,
                    row.server.not_asked,
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    match inspector
        .wait(zone, &[expectation], &WaitOptions::new(timeout))
        .await
    {
        Ok(report) => eprintln!(
            "live: dns: {name} {rtype} is {what} at every name server after {:?} ({} rounds)\n{}",
            report.elapsed,
            report.rounds,
            describe(&report)
        ),
        Err(InspectorError::Timeout { report, .. }) => panic!(
            "dns: {name} {rtype} is not {what} at every name server within {timeout:?}\n{}",
            describe(&report)
        ),
        Err(e) => panic!("dns: {name} {rtype}: the name servers could not be asked: {e:?}"),
    }
}

/// Without the `inspector` feature the name servers are not asked; the skip is printed, so a
/// kept log never reads as if they had been.
#[cfg(not(feature = "inspector"))]
pub async fn dns_in(
    _id: ProviderId,
    _zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    _expected: Dns,
    _txt: TxtBoundaries,
) {
    eprintln!("live: dns: SKIPPED for {name} {rtype} (built without the inspector feature)");
}

/// The name of a provider's live variable: `ZONEWRIGHT_LIVE_<ID>_<what>`.
fn variable(id: ProviderId, what: &str) -> String {
    format!("ZONEWRIGHT_LIVE_{}_{what}", id.as_str().to_uppercase())
}

/// The client and the zone of a provider's live tests, from its variables. Starts the record of
/// the run first, so that the client's first request is in it.
pub fn client(id: ProviderId) -> (Arc<AnyProvider>, DomainName) {
    log();
    let settings = env(&variable(id, "SETTINGS"));
    let credentials = env(&variable(id, "CREDENTIALS"));
    let zone = DomainName::parse(&env(&variable(id, "ZONE"))).unwrap();
    let ctx = Context::new(ContextOptions::default()).unwrap();
    let client = AnyProvider::from_json(
        id,
        &settings,
        &secrecy::SecretString::from(credentials),
        &ctx,
    )
    .unwrap();
    (Arc::new(client), zone)
}

/// The live test that writes nothing, the first to run against a new account: the connection
/// check with the zone, and the zone listing and the record listing where the client offers
/// them. It prints the counts, the record types met, what the record listing skipped, and the
/// number of requests each step sent (for a listing of several pages, one per page).
///
/// Where the client offers `get_soa`, it reads the zone's SOA and prints every field and the TTL.
///
/// It is `live_<id>_read_only` of `TESTING_PROVIDERS.md` (section 4), step 3 of its procedure,
/// whose count of rrsets and records is the count before a series.
pub async fn read_only(id: ProviderId) {
    let (client, zone) = client(id);
    let log = log();
    read_only_at(&*client, &zone, || log.mark()).await;
}

/// The steps of [`read_only`] with `client` in `zone`; `mark` is the number of requests sent so
/// far (the request log's position in a live run, the mock's log in a twin).
pub async fn read_only_at(client: &impl Provider, zone: &DomainName, mark: impl Fn() -> usize) {
    let zone = zone.clone();
    let capabilities = client.capabilities();
    let start = mark();
    let requests = |from: usize| mark() - from;
    stop_if_rate_refused("read_only");
    let report = client.check([&zone]).await.unwrap();
    eprintln!(
        "live: read_only: the check sent {} requests",
        requests(start)
    );
    eprintln!(
        "live: read_only: check: credentials_verified={} zone found={} detail={:?}",
        report.credentials_verified, report.zones[0].found, report.zones[0].detail
    );
    assert!(report.zones[0].found, "{report:?}");
    if capabilities.supports(Operation::ListZones) {
        let from = mark();
        stop_if_rate_refused("read_only");
        let zones = client.list_zones().await.unwrap();
        eprintln!(
            "live: read_only: the zone listing holds {} zones, {} requests",
            zones.len(),
            requests(from)
        );
        assert!(
            zones.iter().any(|z| z.name == zone),
            "the zone listing does not hold the zone of the test"
        );
    } else {
        eprintln!("live: read_only: the client offers no zone listing");
    }
    if capabilities.supports(Operation::ListRrsets) {
        let from = mark();
        stop_if_rate_refused("read_only");
        let listing = client.list_rrsets(&zone).await.unwrap();
        eprintln!(
            "live: read_only: the record listing holds {} rrsets ({} records), {} skipped, {} \
             requests",
            listing.rrsets.len(),
            listing
                .rrsets
                .iter()
                .map(|set| set.records().len())
                .sum::<usize>(),
            listing.skipped.len(),
            requests(from)
        );
        let mut types = std::collections::BTreeMap::new();
        for set in &listing.rrsets {
            *types.entry(set.rtype().to_string()).or_insert(0_usize) += 1;
        }
        eprintln!("live: read_only: rrsets by type: {types:?}");
        for skipped in &listing.skipped {
            eprintln!(
                "live: read_only: skipped a {} rrset: {:?}",
                skipped.type_name, skipped.reason
            );
        }
    } else {
        eprintln!("live: read_only: the client offers no record listing");
    }
    if capabilities.supports(Operation::GetSoa) {
        let from = mark();
        stop_if_rate_refused("read_only");
        let soa = client.get_soa(&zone).await.unwrap();
        eprintln!(
            "live: read_only: get_soa: mname={:?} rname={:?} serial={:?} refresh={:?} \
             retry={:?} expire={:?} minimum={:?} ttl={:?}, {} requests",
            soa.mname.as_ref().map(TargetName::as_str),
            soa.rname.as_ref().map(TargetName::as_str),
            soa.serial,
            soa.refresh,
            soa.retry,
            soa.expire,
            soa.minimum,
            soa.ttl,
            requests(from)
        );
    } else {
        eprintln!("live: read_only: the client offers no get_soa");
    }
    stop_if_rate_refused("read_only");
    eprintln!("live: read_only: {} requests in all", requests(start));
}

/// `set_rrset` of a new set (`Expect::Absent`), sent only while the run has not been refused for
/// its rate (`TESTING_PROVIDERS.md`, section 4, rule 5: after a rate refusal nothing more is sent,
/// the cleanup included). Observed against the live API of Porkbun on 2026-12-07
/// (`live_porkbun_probes`): a create was answered with the rate limit of the provider's proxy,
/// which states no wait. The probe then repeated the create; it no longer does: the client paces
/// its requests, and a refusal ends the probe with the names printed.
async fn create_probe(
    client: &AnyProvider,
    zone: &DomainName,
    set: &RrSet,
) -> Result<SetOutcome, zonewright::Error> {
    stop_if_rate_refused("probes");
    client
        .set_rrset(zone, set, Expect::Absent)
        .await
        .inspect_err(note)
}

/// Probes of what a provider's documentation leaves open, for any client; every step prints
/// what it met, with the statuses of the requests it sent. It is `live_<id>_probes` of
/// `TESTING_PROVIDERS.md` (section 4), step 7 of its procedure; it asks no name server (section
/// 4, rule 7: what it writes is asked by the assumptions test):
///
/// - the check of a zone the account does not hold (`zw-live-<random>.invalid`), which must
///   report it as not found, and, where the client reads rrsets, a read in that zone;
/// - where the client writes the type: an AAAA set and an NS set (a delegation of a name of the
///   test's own) created and read back equal;
/// - where the TTL can be set: an A set with the smallest and one with the largest TTL the
///   client accepts. A provider or a plan may have a narrower range, so a refusal is an
///   observation here and not a failure, as long as it is an error of the kind `InvalidInput`
///   or `Rejected`.
///
/// The names are `<label>.<prefix>-<random>` below the zone, with the prefix from
/// `ZONEWRIGHT_LIVE_<ID>_PREFIX`. Everything it created is deleted afterwards by name and type,
/// also when a step failed. After a rate refusal nothing more is sent, the cleanup included, and
/// the announced names are printed for removal (`TESTING_PROVIDERS.md`, section 4, rule 5).
pub async fn probes(id: ProviderId) {
    let (client, zone) = client(id);
    let capabilities = id.meta().capabilities;
    let prefix = env(&variable(id, "PREFIX"));
    let base = zone
        .prepend(&format!("{prefix}-{:016x}", random_u64()))
        .unwrap();
    let owner = |label: &str| base.prepend(label).unwrap();
    let data = |rtype: RecordType, text: &str| RecordData::parse(rtype, text).unwrap();
    let writes = capabilities.supports(Operation::SetRrset)
        && capabilities.supports(Operation::GetRrset)
        && capabilities.supports(Operation::DeleteRrset);
    let mut typed = Vec::new();
    if writes && capabilities.can_write(RecordType::AAAA) {
        typed.push(
            RrSet::new(
                owner("v6"),
                RecordType::AAAA,
                None,
                [data(RecordType::AAAA, "2001:db8::10")],
            )
            .unwrap(),
        );
    }
    if writes && capabilities.can_write(RecordType::NS) {
        // A name server outside the zone. Observed against the live API of nic.ru on
        // 2026-12-06 (`live_nicru_probes`): a delegation to a name inside the zone that has no
        // address record there was staged, then refused at the commit (`409`, code 4019), and
        // the staged record blocked every later change of the zone until a rollback.
        typed.push(
            RrSet::new(
                owner("sub"),
                RecordType::NS,
                None,
                [data(RecordType::NS, "ns.zw-live.example.net.")],
            )
            .unwrap(),
        );
    }
    let mut ttls = Vec::new();
    if writes
        && capabilities.can_write(RecordType::A)
        && let TtlSupport::PerRrset { min, max } | TtlSupport::PerRecord { min, max } =
            capabilities.ttl
    {
        ttls.push((owner("ttl-min"), min));
        ttls.push((owner("ttl-max"), max));
    }
    let mut created: Vec<(DomainName, RecordType)> = typed
        .iter()
        .map(|set| (set.name().clone(), set.rtype()))
        .collect();
    created.extend(ttls.iter().map(|(name, _)| (name.clone(), RecordType::A)));
    announce(
        "probes",
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
    );
    if !writes {
        eprintln!("live: probes: the client has no record-level writes: only the missing zone");
    }
    let body = {
        let (client, zone, typed, ttls) =
            (client.clone(), zone.clone(), typed.clone(), ttls.clone());
        tokio::spawn(async move {
            let log = log();
            // A zone the account does not hold.
            let missing =
                DomainName::parse(&format!("zw-live-{:016x}.invalid", random_u64())).unwrap();
            let mark = log.mark();
            let report = client.check([&missing]).await;
            eprintln!("live: probes: check of a zone the account does not hold: {report:?}");
            for sent in log.since(mark) {
                eprintln!("live: probes: missing zone sent {sent:?}");
            }
            assert!(!report.unwrap().zones[0].found);
            if capabilities.supports(Operation::GetRrset) {
                let mark = log.mark();
                let read = client.get_rrset(&missing, &missing, RecordType::A).await;
                eprintln!("live: probes: read in a zone the account does not hold: {read:?}");
                for sent in log.since(mark) {
                    eprintln!("live: probes: missing zone read sent {sent:?}");
                }
                assert!(!matches!(read, Ok(Some(_))), "{read:?}");
            }
            // Types the common tests do not write.
            for set in &typed {
                let rtype = set.rtype();
                let mark = log.mark();
                stop_if_rate_refused("probes");
                let outcome = create_probe(&client, &zone, set).await;
                eprintln!("live: probes: a create of {rtype} gave {outcome:?}");
                for sent in log.since(mark) {
                    eprintln!("live: probes: {rtype} sent {sent:?}");
                }
                assert_eq!(outcome.unwrap(), SetOutcome::Created);
                stop_if_rate_refused("probes");
                let read = client.get_rrset(&zone, set.name(), rtype).await.unwrap();
                eprintln!("live: probes: {rtype} reads back as {read:?}");
                let read = read.unwrap();
                assert_eq!(read.records(), set.records(), "{rtype}");
            }
            // The bounds of the TTL.
            for (name, secs) in &ttls {
                let set = RrSet::new(
                    name.clone(),
                    RecordType::A,
                    Some(RrsetTtl::from_secs(*secs).unwrap()),
                    [RecordData::parse(RecordType::A, "192.0.2.30").unwrap()],
                )
                .unwrap();
                let mark = log.mark();
                stop_if_rate_refused("probes");
                let outcome = create_probe(&client, &zone, &set).await;
                eprintln!("live: probes: a create with TTL {secs} gave {outcome:?}");
                for sent in log.since(mark) {
                    eprintln!("live: probes: TTL {secs} sent {sent:?}");
                }
                match outcome {
                    Ok(SetOutcome::Created) => {
                        stop_if_rate_refused("probes");
                        let read = client.get_rrset(&zone, name, RecordType::A).await.unwrap();
                        eprintln!(
                            "live: probes: written with TTL {secs}, read back with TTL {:?}",
                            read.map(|r| r.ttl())
                        );
                    }
                    Ok(other) => panic!("unexpected outcome {other:?}"),
                    Err(e) => assert!(
                        matches!(e.kind(), ErrorKind::InvalidInput | ErrorKind::Rejected),
                        "{e:?}"
                    ),
                }
            }
        })
        .await
    };
    let names: Vec<&DomainName> = created.iter().map(|(name, _)| name).collect();
    let body = body_ended("probes", &names, body);
    let mut left = Vec::new();
    for (name, rtype) in &created {
        if !cleanup_may_send(&mut left, &format!("{name} {rtype}")) {
            continue;
        }
        if let Err(e) = client.delete_rrset(&zone, name, *rtype, Expect::Any).await {
            note(&e);
            left.push(format!("{name} {rtype}: {e}"));
        }
    }
    report_cleanup("probes", &left);
    if let Err(panic) = body {
        std::panic::resume_unwind(panic);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

// ---- The apex test (design section 6.3; `TESTING_PROVIDERS.md`, section 14) ---------------------

/// What the apex test changes and its cleanup puts back, as read before the test: the SOA
/// fields where the client offers `get_soa`, and the NS rrset at the apex where the client
/// writes it.
#[derive(Clone, Debug)]
pub struct ApexState {
    /// The SOA fields, `None` where `get_soa` is not offered.
    pub soa: Option<zonewright::SoaFields>,
    /// The apex NS rrset, `None` where the client does not write it.
    pub ns: Option<RrSet>,
}

/// Reads the [`ApexState`] of `zone`.
pub async fn apex_state(client: &impl Provider, zone: &DomainName) -> Result<ApexState, Error> {
    let caps = client.capabilities();
    let soa = if caps.get_soa {
        stop_if_rate_refused("apex");
        Some(client.get_soa(zone).await?)
    } else {
        None
    };
    let ns = if caps.apex_ns.is_writable() {
        stop_if_rate_refused("apex");
        client.get_rrset(zone, zone, RecordType::NS).await?
    } else {
        None
    };
    Ok(ApexState { soa, ns })
}

/// Puts back what the apex test may have changed in `zone`: every SOA field `update_soa`
/// changes, the serial excepted, as `original` holds it (`update_soa` reads first and writes
/// nothing when they hold), and the apex NS rrset where it no longer has the records read
/// first. Returns what could not be put back. After a rate refusal nothing is sent
/// ([`cleanup_may_send`]).
pub async fn restore_apex(
    client: &impl Provider,
    zone: &DomainName,
    original: &ApexState,
) -> Vec<String> {
    use zonewright::{SoaField, SoaFields};
    let caps = client.capabilities();
    let mut left = Vec::new();
    if let Some(soa) = &original.soa {
        let offered = |field: SoaField| caps.can_update_soa(field);
        let restore = SoaFields {
            mname: soa.mname.clone().filter(|_| offered(SoaField::Mname)),
            rname: soa.rname.clone().filter(|_| offered(SoaField::Rname)),
            serial: None,
            refresh: soa.refresh.filter(|_| offered(SoaField::Refresh)),
            retry: soa.retry.filter(|_| offered(SoaField::Retry)),
            expire: soa.expire.filter(|_| offered(SoaField::Expire)),
            minimum: soa.minimum.filter(|_| offered(SoaField::Minimum)),
            // A TTL is set as a number only.
            ttl: soa
                .ttl
                .filter(|ttl| offered(SoaField::Ttl) && ttl.explicit().is_some()),
        };
        if !restore.is_empty()
            && cleanup_may_send(&mut left, "the SOA fields of the zone")
            && let Err(e) = client.update_soa(zone, &restore).await
        {
            note(&e);
            left.push(format!(
                "the SOA fields of the zone, to be set back to {restore:?}: {e}"
            ));
        }
    }
    if let Some(ns) = &original.ns {
        let mut now = None;
        if cleanup_may_send(&mut left, "the apex NS rrset, read") {
            match client.get_rrset(zone, zone, RecordType::NS).await {
                Ok(read) => now = Some(read),
                Err(e) => {
                    note(&e);
                    left.push(format!("the apex NS rrset, read: {e}"));
                }
            }
        }
        match now {
            Some(Some(read)) if !read.same_records(ns) => {
                if cleanup_may_send(&mut left, "the apex NS rrset")
                    && let Err(e) = client.set_rrset(zone, ns, Expect::Matches(&read)).await
                {
                    note(&e);
                    left.push(format!("the apex NS rrset, to be set back to {ns:?}: {e}"));
                }
            }
            Some(None) => left.push(format!(
                "the apex NS rrset is gone; it held {ns:?} before the test"
            )),
            _ => {}
        }
    }
    left
}

/// The zone of a provider's apex test: `ZONEWRIGHT_LIVE_<ID>_APEX_ZONE`, a throwaway zone the
/// maintainer created for it. Refused when it equals, contains or lies within the zone of the
/// series (`ZONEWRIGHT_LIVE_<ID>_ZONE`), and when the public DNS delegates it
/// ([`refuse_delegated`]): an apex write runs only in a zone no parent delegates
/// (`TESTING_PROVIDERS.md`, sections 10 and 14).
pub async fn apex_client(id: ProviderId) -> (Arc<AnyProvider>, DomainName) {
    let (client, series) = client(id);
    let zone = DomainName::parse(&env(&variable(id, "APEX_ZONE"))).unwrap();
    assert!(
        !zone.is_within(&series) && !series.is_within(&zone),
        "the apex test refuses a zone that equals, contains or lies within the zone of the series"
    );
    refuse_delegated(&zone).await;
    (client, zone)
}

/// Refuses a zone the public DNS delegates: the inspector's default discovery finds the zone a
/// name belongs to, and a delegated zone is its own. A zone that is not delegated is answered by
/// a parent (a negative answer with the parent's SOA). A discovery that fails refuses too: the
/// test cannot tell.
#[cfg(feature = "inspector")]
pub async fn refuse_delegated(zone: &DomainName) {
    use zonewright::inspector::{Inspector, InspectorConfig};
    let inspector = Inspector::new(InspectorConfig::default()).unwrap();
    match inspector.discover_zone_of(zone).await {
        Ok(found) if found.zone() == zone => panic!(
            "the apex test refuses {zone}: the public DNS delegates it, and a delegated zone is \
             never written at its apex"
        ),
        Ok(found) => eprintln!(
            "live: apex: {zone} is not delegated: the public DNS answers for it from {}",
            found.zone()
        ),
        Err(e) => panic!("the apex test cannot establish that {zone} is not delegated: {e}"),
    }
}

/// Without the `inspector` feature the delegation cannot be checked, so the apex test refuses
/// to run.
#[cfg(not(feature = "inspector"))]
pub async fn refuse_delegated(zone: &DomainName) {
    panic!(
        "the apex test needs the inspector feature to check that {zone} is not delegated; build \
         with --features <id>,inspector"
    );
}

/// The apex test of a provider (`live_<id>_apex`) in its throwaway zone ([`apex_client`]):
/// [`apex_at`].
pub async fn apex(id: ProviderId) {
    let (client, zone) = apex_client(id).await;
    apex_at(client, zone).await;
}

/// The apex test in `zone`: the steps of `common::apex::apex_steps` (`get_soa`; each offered SOA
/// field changed and read back, its repeat `Unchanged`; the fields not offered refused without a
/// request; the apex NS rrset widened by `ns-zw-<16 hex digits>.<zone>` under `Expect::Matches`
/// and put back), recorded rather than stopped at a refusal, then judged: every offered field
/// taken, but a field the account's plan decides (`soa_fields_by_plan`) may be refused with
/// `Rejected`; the apex NS replacement done where the client offers it. What the steps changed
/// is put back afterwards, also when the body failed ([`restore_apex`]), and what was read
/// first is printed, so that it can be put back by hand when the cleanup cannot.
///
/// After a rate refusal nothing more is sent, the cleanup included (`TESTING_PROVIDERS.md`,
/// section 4, rule 5).
pub async fn apex_at(client: Arc<AnyProvider>, zone: DomainName) {
    const TEST: &str = "apex";
    let log = log();
    let original = apex_state(&*client, &zone).await;
    if let Err(e) = &original {
        note(e);
    }
    let original = original.unwrap();
    eprintln!("live: {TEST}: the apex of {zone} before the test: {original:?}");
    announce(TEST, &[&zone]);
    let body = {
        let (client, zone) = (client.clone(), zone.clone());
        tokio::spawn(async move {
            let caps = client.capabilities();
            let extra = format!("ns-zw-{:016x}.{zone}", random_u64());
            stop_if_rate_refused(TEST);
            let report =
                super::apex::apex_steps(&*client, &zone, &extra, false, "live: apex", || {
                    log.mark()
                })
                .await;
            eprintln!("live: {TEST}: {report:?}");
            let refused: Vec<_> = report
                .refused
                .iter()
                .filter(|(field, kind)| {
                    !(*kind == ErrorKind::Rejected && caps.soa_fields_by_plan.contains(field))
                })
                .collect();
            assert!(refused.is_empty(), "offered fields refused: {refused:?}");
            assert_eq!(
                report.apex_ns_replaced,
                caps.apex_ns.is_writable(),
                "the apex NS rrset: {report:?}"
            );
        })
    };
    let outcome = body_ended(TEST, &[&zone], body.await);

    // Cleanup: what was read first.
    let left = restore_apex(&*client, &zone, &original).await;
    report_cleanup(TEST, &left);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// The name of item 12 of the assumptions test ([`kept_txt`]) below the test's label `base`.
pub fn kept_txt_name(base: &DomainName) -> DomainName {
    base.prepend("txt-kept").unwrap()
}

/// The records of item 12 of the assumptions test: a DNS-SD attribute list of two strings
/// (RFC 6763 section 6), three one-octet strings, and a string of `long` octets followed by
/// another. `long` is 255 where the client writes a string of 255 octets followed by another. The
/// nic.ru client writes fewer forms (decision 149 (8)); its test passes its own.
pub fn kept_txt_forms(long: usize) -> Vec<CharacterStrings> {
    vec![
        CharacterStrings::new(["txtvers=1", "rp=printers/1"]).unwrap(),
        CharacterStrings::new(["a", "b", "c"]).unwrap(),
        CharacterStrings::new(["x".repeat(long), "tail".to_owned()]).unwrap(),
    ]
}

/// Item 12 of the assumptions test (`TESTING_PROVIDERS.md`, section 6), the TXT strings kept, at
/// `name` ([`kept_txt_name`]) through the client, for a client whose `txt_boundaries` is `Kept`:
///
/// 1. A TXT set of the kept reading with the records `forms` ([`kept_txt_forms`]) and the TTL
///    `ttl` is created; read back with `get_rrset_with(.., TxtBoundaries::Kept)` string for string
///    and with its TTL; set again under `Expect::Matches` of that read, `Unchanged` with no write
///    (`wrote` since `mark`); listed by `list_rrsets_with(.., TxtBoundaries::Kept)` as read; and,
///    where `dns`, served exactly so, string for string, by every authoritative name server.
/// 2. A change of the TTL alone, to `raised`, in the joined reading: the set read joined and
///    written back joined with the other TTL under `Expect::Matches` of that read is `Replaced`,
///    and the kept read afterwards has every record's strings as before (design section 3.5: a
///    joined write never changes the strings of a record it keeps).
/// 3. A change of the cuts alone: the first record written as its joined value in one string,
///    under `Expect::Matches` of the kept read, is `Replaced`, reads back so, and, where `dns`, is
///    served so.
/// 4. The set is deleted under `Expect::Matches` of the kept read; a read at once finds nothing.
///
/// Every write goes through the `settle` helpers and every request after one is guarded by
/// [`stop_if_rate_refused`]: after a rate refusal nothing more is sent (`TESTING_PROVIDERS.md`,
/// section 4, rule 5). The caller's cleanup deletes `name` TXT whatever
/// happened here. Returns what did not hold, for the caller to record as its own findings.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn kept_txt(
    test: &str,
    client: &AnyProvider,
    zone: &DomainName,
    name: &DomainName,
    forms: &[CharacterStrings],
    (ttl, raised): (u32, u32),
    dns: bool,
    mark: impl Fn() -> usize,
    wrote: impl Fn(usize) -> bool,
) -> Vec<String> {
    let mut failed: Vec<String> = Vec::new();
    let mut check = |ok: bool, what: String| {
        if !ok {
            failed.push(format!("kept TXT: {what}"));
        }
        ok
    };
    let id = client.id();
    let secs = |n: u32| Some(RrsetTtl::from_secs(n).unwrap());
    let kept_read = || client.get_rrset_with(zone, name, RecordType::TXT, TxtBoundaries::Kept);
    let wanted = RrSet::new_txt_kept(name.clone(), secs(ttl), forms.iter().cloned()).unwrap();

    // 1. Created, read back string for string, unchanged on a repeat, listed, served.
    let created = settle_in(
        test,
        "create of the kept set",
        client,
        zone,
        name,
        RecordType::TXT,
        TxtBoundaries::Kept,
        |read| read.is_some_and(|r| r.same_records(&wanted)),
        SetOutcome::Created,
        || client.set_rrset(zone, &wanted, Expect::Absent),
    )
    .await;
    eprintln!(
        "live: {test}: kept TXT: create {name} {:?} TTL {ttl}: {created:?}",
        wanted.records()
    );
    if !check(
        matches!(created, Ok(SetOutcome::Created)),
        format!("create {name}: {created:?}"),
    ) {
        return failed;
    }
    stop_if_rate_refused(test);
    let read = kept_read().await.inspect_err(note);
    eprintln!("live: {test}: kept TXT: read {name}: {read:?}");
    let Ok(Some(read)) = read else {
        check(false, format!("{name} does not read back: {read:?}"));
        return failed;
    };
    check(
        read.txt_boundaries() == TxtBoundaries::Kept
            && read.same_records(&wanted)
            && read.ttl() == secs(ttl),
        format!("{name} does not read back string for string with its TTL: {read:?}"),
    );
    let from = mark();
    stop_if_rate_refused(test);
    let repeat = client
        .set_rrset(zone, &wanted, Expect::Matches(&read))
        .await
        .inspect_err(note);
    eprintln!("live: {test}: kept TXT: repeat {name}: {repeat:?}");
    check(
        matches!(repeat, Ok(SetOutcome::Unchanged)) && !wrote(from),
        format!("a repeat of {name} is not unchanged without a write: {repeat:?}"),
    );
    stop_if_rate_refused(test);
    let listing = client
        .list_rrsets_with(zone, TxtBoundaries::Kept)
        .await
        .inspect_err(note);
    let listed = listing.as_ref().map(|l| {
        l.rrsets
            .iter()
            .find(|s| s.name() == name && s.rtype() == RecordType::TXT)
            .cloned()
    });
    eprintln!("live: {test}: kept TXT: the kept listing holds {name} as {listed:?}");
    check(
        matches!(&listed, Ok(Some(set)) if set == &read),
        format!("the kept listing does not hold {name} as read: {listed:?}"),
    );
    if dns {
        check(
            served_kept(id, zone, name, read.records().to_vec()).await,
            format!("the name servers do not serve {name} string for string"),
        );
    } else {
        eprintln!("live: dns: not asked for {name} TXT (a run against the mock)");
    }

    // 2. A change of the TTL alone in the joined reading keeps every record's strings.
    stop_if_rate_refused(test);
    let joined = client
        .get_rrset(zone, name, RecordType::TXT)
        .await
        .inspect_err(note);
    let Ok(Some(joined)) = joined else {
        check(
            false,
            format!("{name} does not read in the joined reading: {joined:?}"),
        );
        return failed;
    };
    let retuned = joined.clone().with_ttl(secs(raised));
    let outcome = settle_in(
        test,
        "joined TTL change of the kept set",
        client,
        zone,
        name,
        RecordType::TXT,
        TxtBoundaries::Kept,
        |now| now.is_some_and(|r| r.same_records(&read) && r.ttl() == secs(raised)),
        SetOutcome::Replaced,
        || client.set_rrset(zone, &retuned, Expect::Matches(&joined)),
    )
    .await;
    stop_if_rate_refused(test);
    let after = kept_read().await.inspect_err(note);
    eprintln!(
        "live: {test}: kept TXT: joined TTL change of {name} to {raised}: {outcome:?}, the kept \
         read afterwards: {after:?}"
    );
    check(
        matches!(outcome, Ok(SetOutcome::Replaced)),
        format!("the joined TTL change of {name}: {outcome:?}"),
    );
    let Ok(Some(after)) = after else {
        check(
            false,
            format!("{name} does not read back after the TTL change: {after:?}"),
        );
        return failed;
    };
    check(
        after.same_records(&read) && after.ttl() == secs(raised),
        format!(
            "the joined TTL change changed the strings of {name}: {:?} before, {:?} after",
            read.records(),
            after.records()
        ),
    );

    // 3. A change of the cuts alone is a write.
    let mut recut_forms = forms.to_vec();
    if let Some(first) = recut_forms.first_mut() {
        *first = CharacterStrings::new([first.strings().concat()]).unwrap();
    }
    let recut =
        RrSet::new_txt_kept(name.clone(), secs(raised), recut_forms.iter().cloned()).unwrap();
    let outcome = settle_in(
        test,
        "change of the cuts of the kept set",
        client,
        zone,
        name,
        RecordType::TXT,
        TxtBoundaries::Kept,
        |now| now.is_some_and(|r| r.same_records(&recut)),
        SetOutcome::Replaced,
        || client.set_rrset(zone, &recut, Expect::Matches(&after)),
    )
    .await;
    stop_if_rate_refused(test);
    let now = kept_read().await.inspect_err(note);
    eprintln!(
        "live: {test}: kept TXT: the cuts of {name} changed to {:?}: {outcome:?}, read {now:?}",
        recut.records()
    );
    check(
        matches!(outcome, Ok(SetOutcome::Replaced))
            && matches!(&now, Ok(Some(now)) if now.same_records(&recut)),
        format!("a change of the cuts alone of {name} did not hold: {outcome:?}, {now:?}"),
    );
    if dns && matches!(outcome, Ok(SetOutcome::Replaced)) {
        check(
            served_kept(id, zone, name, recut.records().to_vec()).await,
            format!("the name servers do not serve {name} with its new cuts"),
        );
    }

    // 4. Deleted under the kept expectation.
    let current = match now {
        Ok(Some(now)) => now,
        _ => after,
    };
    let deleted = settle_delete(
        test,
        "delete of the kept set",
        client,
        zone,
        name,
        RecordType::TXT,
        DeleteOutcome::Deleted,
        || client.delete_rrset(zone, name, RecordType::TXT, Expect::Matches(&current)),
    )
    .await;
    stop_if_rate_refused(test);
    let gone = client
        .get_rrset(zone, name, RecordType::TXT)
        .await
        .inspect_err(note);
    eprintln!("live: {test}: kept TXT: delete {name}: {deleted:?}, a read at once: {gone:?}");
    check(
        matches!(deleted, Ok(DeleteOutcome::Deleted)) && matches!(gone, Ok(None)),
        format!("the delete of {name}: {deleted:?}, then {gone:?}"),
    );
    failed
}

/// Whether every authoritative name server of `zone` serves the TXT records `expected` at `name`
/// exactly, string for string ([`dns_in`] in the kept reading), as a result instead of a panic.
async fn served_kept(
    id: ProviderId,
    zone: &DomainName,
    name: &DomainName,
    expected: Vec<RecordData>,
) -> bool {
    let (zone, name) = (zone.clone(), name.clone());
    tokio::spawn(async move {
        dns_in(
            id,
            &zone,
            &name,
            RecordType::TXT,
            Dns::Exact(expected),
            TxtBoundaries::Kept,
        )
        .await;
    })
    .await
    .is_ok()
}
