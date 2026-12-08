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

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tracing::field::{Field, Visit};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::SubscriberExt as _;
use zonewright::{
    AnyProvider, Context, ContextOptions, DomainName, Error, ErrorKind, Expect, Operation,
    Provider, ProviderId, RecordData, RecordType, RrSet, RrsetTtl, SetOutcome, TtlSupport, Txt,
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
    static LOG: OnceLock<RequestLog> = OnceLock::new();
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
/// `write` is sent; its answer is returned as it is, unless it is an error with
/// [`Error::maybe_applied`] (a rate refusal excepted: nothing may follow it). Then the set at
/// `zone`, `name` and `rtype` is read through `reader`. When `holds` finds it as the write would
/// have left it, the line `live: <test>: NOTE: the <what> of <name> <type> ended in <error kind>
/// and was applied` is printed and `applied` is returned as the write's outcome. Otherwise the
/// write is sent once more and its answer is returned: an error then is the test's to record as
/// `FAILED:`. An error of the read is returned as it is.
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
    let e = match write().await {
        Err(e) if e.maybe_applied() && e.kind() != ErrorKind::RateLimited => e,
        other => return other,
    };
    let kind = e.kind().as_str();
    eprintln!(
        "live: {test}: NOTE: the {what} of {name} {rtype} ended in {kind} ({e}): an unknown \
         outcome; the set is read"
    );
    let read = reader.get_rrset(zone, name, rtype).await?;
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
    write().await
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
#[cfg(feature = "inspector")]
pub async fn dns(
    id: ProviderId,
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    expected: Dns,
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
    let expectation = Expectation::new(Question::new(name.clone(), rtype), condition);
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
pub async fn dns(
    _id: ProviderId,
    _zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    _expected: Dns,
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
/// It is `live_<id>_read_only` of `TESTING_PROVIDERS.md` (section 4), step 3 of its procedure,
/// whose count of rrsets and records is the count before a series.
pub async fn read_only(id: ProviderId) {
    let (client, zone) = client(id);
    let capabilities = id.meta().capabilities;
    let log = log();
    let start = log.mark();
    let requests = |mark: usize| log.since(mark).len();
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
        let mark = log.mark();
        let zones = client.list_zones().await.unwrap();
        eprintln!(
            "live: read_only: the zone listing holds {} zones, {} requests",
            zones.len(),
            requests(mark)
        );
        assert!(
            zones.iter().any(|z| z.name == zone),
            "the zone listing does not hold the zone of the test"
        );
    } else {
        eprintln!("live: read_only: the client offers no zone listing");
    }
    if capabilities.supports(Operation::ListRrsets) {
        let mark = log.mark();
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
            requests(mark)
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
    eprintln!("live: read_only: {} requests in all", requests(start));
}

/// `set_rrset` of a new set (`Expect::Absent`), repeated up to twice after `Error::RateLimited`
/// once the wait it states has passed (five seconds when it states none), with a printed line:
/// a probe is about what the provider does with the set, and a refused request rate says
/// nothing about that. Observed against the live API of Porkbun on 2026-12-07
/// (`live_porkbun_probes`): a create was answered with the rate limit of the provider's proxy,
/// which states no wait, and the probe ended there.
async fn create_paced(
    client: &AnyProvider,
    zone: &DomainName,
    set: &RrSet,
) -> Result<SetOutcome, zonewright::Error> {
    let mut left = 2;
    loop {
        let outcome = client.set_rrset(zone, set, Expect::Absent).await;
        match &outcome {
            Err(e) if e.kind() == ErrorKind::RateLimited && left > 0 => {
                left -= 1;
                let wait = e.retry_after().unwrap_or(Duration::from_secs(5));
                eprintln!(
                    "live: probes: a create of {} {} was refused for the request rate; again in \
                     {wait:?}",
                    set.name(),
                    set.rtype()
                );
                tokio::time::sleep(wait).await;
            }
            _ => return outcome,
        }
    }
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
/// also when a step failed.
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
                let outcome = create_paced(&client, &zone, set).await;
                eprintln!("live: probes: a create of {rtype} gave {outcome:?}");
                for sent in log.since(mark) {
                    eprintln!("live: probes: {rtype} sent {sent:?}");
                }
                assert_eq!(outcome.unwrap(), SetOutcome::Created);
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
                let outcome = create_paced(&client, &zone, &set).await;
                eprintln!("live: probes: a create with TTL {secs} gave {outcome:?}");
                for sent in log.since(mark) {
                    eprintln!("live: probes: TTL {secs} sent {sent:?}");
                }
                match outcome {
                    Ok(SetOutcome::Created) => {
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
    let mut left = Vec::new();
    for (name, rtype) in &created {
        if let Err(e) = client.delete_rrset(&zone, name, *rtype, Expect::Any).await {
            left.push(format!("{name} {rtype}: {e}"));
        }
    }
    report_cleanup("probes", &left);
    if let Err(e) = body {
        std::panic::resume_unwind(e.into_panic());
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}
