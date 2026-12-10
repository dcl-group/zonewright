//! Tests of the EdgeCenter client (`edgecenter`) against its mock. The cases it shares with the other
//! client of the same API are in `common/gcore_shared.rs`; this file runs them for EdgeCenter under
//! the test names `tests/conformance.rs` looks for, and holds the cases of its own.
#![cfg(feature = "edgecenter")]
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    // The live tests print what they observed: their output is the record of a run.
    clippy::print_stderr
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;
use zonewright::providers::edgecenter::{EdgeCenter, EdgeCenterConfig, EdgeCenterCredentials};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome, Txt,
};
use zonewright_mock::edgecenter::{Control, EdgeCenterMock, Seed};

use common::dn;
use common::gcore_shared;
use common::live::Dns;

/// EdgeCenter for the shared cases.
struct Family;

impl gcore_shared::Family for Family {
    type Mock = EdgeCenterMock;
    type Client = EdgeCenter;
    const ID: ProviderId = ProviderId::EdgeCenter;
    const LIVE: &'static str = "ZONEWRIGHT_LIVE_EDGECENTER";
    const DEFAULT_URL: &'static str = "https://api.edgecenter.ru/dns";
    const SELECTION: &'static str = "filters";
    const ZONE_WRAPPED: bool = true;
    const GCORE_OBSERVED: bool = false;
    const TXT_ESCAPED: bool = false;

    async fn start(seed: Seed) -> EdgeCenterMock {
        EdgeCenterMock::start(seed).await
    }

    fn control(mock: &EdgeCenterMock) -> &Control {
        mock.control()
    }

    fn base_url(mock: &EdgeCenterMock) -> String {
        mock.base_url()
    }

    /// Without request spacing: one test checks the spacing.
    fn client(base_url: String, token: &str, ctx: &Context) -> EdgeCenter {
        let mut config = EdgeCenterConfig::default();
        config.base_url = base_url;
        config.min_request_interval_ms = 0;
        EdgeCenter::new(
            config,
            EdgeCenterCredentials::new(SecretString::from(token.to_owned())),
            ctx,
        )
        .unwrap()
    }
}

/// Neither client type nor credentials type can be printed with `Display` or serialized.
/// Checked at compile time: the call is ambiguous if the trait is implemented.
macro_rules! assert_not_impl {
    ($ty:ty: $($tr:path),+ $(,)?) => {
        $(
            const _: () = {
                trait AmbiguousIfImpl<A> {
                    fn some_item() {}
                }
                impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
                #[allow(dead_code)] // Reason: a marker type that is never built.
                struct Invalid;
                impl<T: ?Sized + $tr> AmbiguousIfImpl<Invalid> for T {}
                let _ = <$ty as AmbiguousIfImpl<_>>::some_item;
            };
        )+
    };
}

assert_not_impl!(EdgeCenter: std::fmt::Display, serde::Serialize);
assert_not_impl!(EdgeCenterCredentials: std::fmt::Display, serde::Serialize);

// ---- The shared cases --------------------------------------------------------------------------

#[tokio::test]
async fn edgecenter_secret_echo() {
    gcore_shared::secret_echo::<Family>().await;
}

#[tokio::test(flavor = "current_thread")]
async fn edgecenter_no_secret_in_logs() {
    gcore_shared::no_secret_in_logs::<Family>().await;
}

#[tokio::test]
async fn edgecenter_token_is_sent_as_apikey() {
    gcore_shared::token_is_sent_as_apikey::<Family>().await;
}

#[tokio::test]
async fn edgecenter_name_outside_zone_sends_nothing() {
    gcore_shared::name_outside_zone_sends_nothing::<Family>().await;
}

#[tokio::test]
async fn edgecenter_invalid_input_sends_nothing() {
    gcore_shared::invalid_input_sends_nothing::<Family>().await;
}

#[tokio::test]
async fn edgecenter_add_is_idempotent() {
    gcore_shared::add_is_idempotent::<Family>().await;
}

#[tokio::test]
async fn edgecenter_never_removes_foreign_value() {
    gcore_shared::never_removes_foreign_value::<Family>().await;
}

#[tokio::test]
async fn edgecenter_remove_last_value_deletes_rrset() {
    gcore_shared::remove_last_value_deletes_rrset::<Family>().await;
}

#[tokio::test]
async fn edgecenter_remove_is_idempotent() {
    gcore_shared::remove_is_idempotent::<Family>().await;
}

#[tokio::test]
async fn edgecenter_concurrent_adds_are_serialized() {
    gcore_shared::concurrent_adds_are_serialized::<Family>().await;
}

#[tokio::test]
async fn edgecenter_writes_are_sent_once() {
    gcore_shared::writes_are_sent_once::<Family>().await;
}

#[tokio::test]
async fn edgecenter_delete_not_found_reads_again() {
    gcore_shared::delete_not_found_reads_again::<Family>().await;
}

#[tokio::test]
async fn edgecenter_failed_expectation_is_precondition_failed() {
    gcore_shared::failed_expectation_is_precondition_failed::<Family>().await;
}

#[tokio::test(flavor = "current_thread")]
async fn edgecenter_listing_reports_skipped_sets() {
    gcore_shared::listing_reports_skipped_sets::<Family>().await;
}

#[tokio::test]
async fn edgecenter_request_shapes() {
    gcore_shared::request_shapes::<Family>().await;
}

#[tokio::test]
async fn edgecenter_add_enables_disabled_same_value() {
    gcore_shared::add_enables_disabled_same_value::<Family>().await;
}

#[tokio::test]
async fn edgecenter_dynamic_rrsets_are_not_written() {
    gcore_shared::dynamic_rrsets_are_not_written::<Family>().await;
}

#[tokio::test]
async fn edgecenter_txt_dialect() {
    gcore_shared::txt_dialect::<Family>().await;
}

#[tokio::test]
async fn edgecenter_unknown_write_outcome_is_settled_by_a_read() {
    gcore_shared::unknown_write_outcome_is_settled_by_a_read::<Family>().await;
}

#[tokio::test]
async fn edgecenter_create_race_is_conflict() {
    gcore_shared::create_race_is_conflict::<Family>().await;
}

#[tokio::test]
async fn edgecenter_replacement_of_a_vanished_rrset_is_conflict() {
    gcore_shared::replacement_of_a_vanished_rrset_is_conflict::<Family>().await;
}

#[tokio::test]
async fn edgecenter_check_reports_zones() {
    gcore_shared::check_reports_zones::<Family>().await;
}

#[tokio::test]
async fn edgecenter_list_zones_reads_every_page() {
    gcore_shared::list_zones_reads_every_page::<Family>().await;
}

#[tokio::test]
async fn edgecenter_listing_reads_every_page() {
    gcore_shared::listing_reads_every_page::<Family>().await;
}

#[tokio::test]
async fn edgecenter_listing_ends_under_every_paging_reading() {
    gcore_shared::listing_ends_under_every_paging_reading::<Family>().await;
}

#[tokio::test]
async fn edgecenter_single_rrset_answer_may_omit_name_and_type() {
    gcore_shared::single_rrset_answer_may_omit_name_and_type::<Family>().await;
}

#[tokio::test]
async fn edgecenter_zone_not_found() {
    gcore_shared::zone_not_found::<Family>().await;
}

#[tokio::test]
async fn edgecenter_rate_limit() {
    gcore_shared::rate_limit::<Family>().await;
}

#[tokio::test]
async fn edgecenter_server_errors_are_retried_then_transient() {
    gcore_shared::server_errors_are_retried_then_transient::<Family>().await;
}

#[tokio::test]
async fn edgecenter_refusals_are_classified() {
    gcore_shared::refusals_are_classified::<Family>().await;
}

#[tokio::test]
async fn edgecenter_from_json_builds_the_client() {
    gcore_shared::from_json_builds_the_client::<Family>().await;
}

#[test]
fn edgecenter_config_errors_name_no_value() {
    gcore_shared::config_errors_name_no_value::<Family>();
}

#[tokio::test]
async fn edgecenter_record_round_trips() {
    gcore_shared::record_round_trips::<Family>().await;
}

#[tokio::test]
async fn edgecenter_reads_provider_spellings() {
    gcore_shared::reads_provider_spellings::<Family>().await;
}

#[tokio::test]
async fn edgecenter_escapes_and_non_canonical_data() {
    gcore_shared::escapes_and_non_canonical_data::<Family>().await;
}

#[tokio::test]
async fn edgecenter_protected_sets_send_nothing() {
    gcore_shared::protected_sets_send_nothing::<Family>().await;
}

#[tokio::test]
async fn edgecenter_record_ttl_bounds() {
    gcore_shared::record_ttl_bounds::<Family>().await;
}

#[tokio::test]
async fn edgecenter_concurrent_sets_are_serialized() {
    gcore_shared::concurrent_sets_are_serialized::<Family>().await;
}

#[cfg(feature = "inspector")]
mod dns_link {
    use super::Family;
    use crate::common::gcore_shared::dns_link;

    #[tokio::test]
    async fn edgecenter_txt_value_is_served_over_dns() {
        dns_link::txt_value_is_served_over_dns::<Family>().await;
    }

    #[tokio::test]
    async fn edgecenter_names_in_values_are_served_fully_qualified() {
        dns_link::names_in_values_are_served_fully_qualified::<Family>().await;
    }

    #[tokio::test]
    async fn edgecenter_reset_returns_the_mock_to_its_seed() {
        dns_link::reset_returns_the_mock_to_its_seed::<Family>().await;
    }
}

// ---- EdgeCenter's own --------------------------------------------------------------------------

// The SOA as the zone's settings (design section 3.10: offered from the EdgeCenter spec), through
// the shared cases of `common/gcore_shared.rs`.

#[tokio::test]
async fn edgecenter_get_soa() {
    gcore_shared::get_soa::<Family>().await;
}

#[tokio::test]
async fn edgecenter_update_soa_fields() {
    gcore_shared::update_soa_fields::<Family>().await;
}

#[tokio::test]
async fn edgecenter_update_soa_refusals() {
    gcore_shared::update_soa_refusals::<Family>().await;
}

#[tokio::test]
async fn edgecenter_update_soa_read_back() {
    gcore_shared::update_soa_read_back::<Family>().await;
}

/// The twin of `live_edgecenter_apex`.
#[tokio::test]
async fn edgecenter_apex_steps_hold_against_the_mock() {
    gcore_shared::apex_steps_hold_against_the_mock::<Family>().await;
}

/// Requests are spaced by `min_request_interval_ms`, 250 ms by default: the API allows 4
/// requests per second.
#[tokio::test]
async fn edgecenter_requests_are_spaced() {
    let mock = EdgeCenterMock::start(Seed::standard()).await;
    let mut config = EdgeCenterConfig::default();
    config.base_url = mock.base_url();
    assert_eq!(config.min_request_interval_ms, 250);
    let credentials = EdgeCenterCredentials::new(SecretString::from("test-only-token".to_owned()));
    let client = EdgeCenter::new(config, credentials, &common::context()).unwrap();
    let start = std::time::Instant::now();
    // Two checks of one zone: four requests, three intervals between them.
    let zone = common::dn("example.org");
    client.check(std::slice::from_ref(&zone)).await.unwrap();
    client.check(&[zone]).await.unwrap();
    assert_eq!(mock.log().len(), 4);
    assert!(
        start.elapsed() >= std::time::Duration::from_millis(750),
        "{:?}",
        start.elapsed()
    );
}

// ---- Live (design section 12.5, TESTING_PROVIDERS.md; run only by the maintainer) --------------
//
// The five tests of the standard (TESTING_PROVIDERS.md, section 4), by their fixed names. No run
// against EdgeCenter's live API has happened: every duration below is an estimate, and nothing
// these tests assert comes from an observation of that API. What Gcore's API was observed to do
// (the TXT escapes, the `409` of a create race, the `404` of the apex SOA, the minimum TTL of its
// Free plan, `*` as `%2A`) is not assumed here: where the client's own documented behavior
// settles a step, the step checks it; where only the API can settle it, the step prints what it
// met.

/// The provider of the live tests.
const ID: ProviderId = ProviderId::EdgeCenter;

/// The variable that names the start of the generated labels.
const PREFIX: &str = "ZONEWRIGHT_LIVE_EDGECENTER_PREFIX";

/// The TTL the live tests write sets with. The client accepts 1 to 2147483647 and leaves the
/// plan's minimum (`min_ttl` of `GET /v2/tarifflimits`) to the API (`meta.rs`); that minimum is
/// not known before a run. 120 is the TTL lego's EdgeCenter provider writes with
/// (`EDGECENTER_TTL`, default `dns01.DefaultTTL`, as `config.rs` records). `live_edgecenter_probes`
/// prints whether the plan takes the client's smallest (1); a changed or deleted set can be served
/// from caches for the TTL it had, so the smallest the plan was seen to take belongs here once a
/// run has shown it.
const LIVE_TTL: u32 = 120;

/// The TTL the changes of the TTL alone ask for.
const LIVE_RAISED_TTL: u32 = 180;

/// Name-server waits that may fail in one test before every remaining question is printed as
/// not asked (TESTING_PROVIDERS.md, section 5, item 10): each failed wait lasts the whole
/// propagation timeout.
const DNS_FAILURES: usize = 2;

/// Data of `rtype` from text that is known to be valid.
fn rd(rtype: RecordType, text: &str) -> RecordData {
    RecordData::parse(rtype, text).unwrap()
}

/// A TXT value from text.
fn tv(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// An rrset of `rtype` at `name` with `ttl` and the records of `texts`.
fn live_set(name: &DomainName, rtype: RecordType, ttl: Option<u32>, texts: &[String]) -> RrSet {
    RrSet::new(
        name.clone(),
        rtype,
        ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
        texts.iter().map(|t| rd(rtype, t)),
    )
    .unwrap()
}

/// `Some` explicit TTL of `secs`.
fn secs(secs: u32) -> Option<RrsetTtl> {
    Some(RrsetTtl::from_secs(secs).unwrap())
}

/// A generated label below `zone`: `<prefix>-<16 hex digits>`.
fn label(zone: &DomainName, prefix: &str) -> DomainName {
    zone.prepend(&format!("{prefix}-{:016x}", common::live::random_u64()))
        .unwrap()
}

/// True when a request since `mark` of the live request record was a write.
fn live_wrote(mark: usize) -> bool {
    common::live::log()
        .since(mark)
        .iter()
        .any(|s| s.method != "GET")
}

/// One set to ask the name servers for: its name, its type and all its records (none for a set
/// that is removed).
type Asked = (DomainName, RecordType, Vec<RecordData>);

/// Waits until every authoritative name server of `zone` serves exactly each of `sets`, in waits
/// of at most 32 questions (the inspector's default per wait), each up to the provider's
/// propagation timeout (`ZONEWRIGHT_LIVE_DNS_TIMEOUT_SECS` overrides it), and prints what every
/// server answered in the last round and when it first held. EdgeCenter's timeout is above five
/// minutes, so the sets of one phase are asked in one wait (TESTING_PROVIDERS.md, section 5, item
/// 3). Returns the sets of a wait that did not hold in time. `ZONEWRIGHT_LIVE_DNS=off` skips it,
/// printed.
#[cfg(feature = "inspector")]
async fn served_all(zone: &DomainName, sets: &[Asked]) -> Result<(), String> {
    use zonewright::inspector::{
        Condition, Expectation, Inspector, InspectorConfig, InspectorError, Question, Report,
        WaitOptions,
    };

    if std::env::var("ZONEWRIGHT_LIVE_DNS").is_ok_and(|v| v == "off") {
        eprintln!(
            "live: dns: SKIPPED for {} sets (ZONEWRIGHT_LIVE_DNS=off)",
            sets.len()
        );
        return Ok(());
    }
    let timeout = std::env::var("ZONEWRIGHT_LIVE_DNS_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_secs)
        .or(ID.meta().default_propagation_timeout)
        .unwrap_or(Duration::from_secs(300));
    let inspector = Inspector::new(InspectorConfig::default()).map_err(|e| format!("{e:?}"))?;
    let rows = |report: &Report| {
        for row in &report.servers {
            eprintln!(
                "  {:?} {:?}: satisfied={} after={:?} answers={:?} not_asked={:?}",
                row.server.name,
                row.server.addr,
                row.satisfied,
                row.first_satisfied_after,
                row.answers,
                row.server.not_asked,
            );
        }
    };
    for chunk in sets.chunks(32) {
        let names: Vec<String> = chunk
            .iter()
            .map(|(name, rtype, records)| format!("{name} {rtype} {records:?}"))
            .collect();
        let expectations: Vec<Expectation> = chunk
            .iter()
            .map(|(name, rtype, records)| {
                Expectation::new(
                    Question::new(name.clone(), *rtype),
                    Condition::Exact(records.clone()),
                )
            })
            .collect();
        match inspector
            .wait(zone, &expectations, &WaitOptions::new(timeout))
            .await
        {
            Ok(report) => {
                eprintln!(
                    "live: dns: {} sets are served exactly at every name server after {:?} ({} \
                     rounds): {}",
                    chunk.len(),
                    report.elapsed,
                    report.rounds,
                    names.join("; ")
                );
                rows(&report);
            }
            Err(InspectorError::Timeout { report, .. }) => {
                eprintln!(
                    "live: dns: NOT served exactly at every name server within {timeout:?}; each \
                     server's answers in the last round follow: {}",
                    names.join("; ")
                );
                rows(&report);
                return Err(format!("not within {timeout:?}: {}", names.join("; ")));
            }
            Err(e) => return Err(format!("the name servers could not be asked: {e:?}")),
        }
    }
    Ok(())
}

/// Without the `inspector` feature the name servers are not asked; the skip is printed, and a
/// series does not count.
#[cfg(not(feature = "inspector"))]
async fn served_all(_zone: &DomainName, sets: &[Asked]) -> Result<(), String> {
    eprintln!(
        "live: dns: SKIPPED for {} sets (built without the inspector feature)",
        sets.len()
    );
    Ok(())
}

/// Asks every authoritative name server of `zone` for `name` and `rtype` until each answers
/// exactly `expected` or `timeout` has passed, and prints what each server answered last and when
/// it first answered as expected. An observation: it fails nothing, whatever the servers say.
/// `ZONEWRIGHT_LIVE_DNS=off` skips it, as it skips `common::live::dns`.
#[cfg(feature = "inspector")]
async fn live_observe(
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    expected: Vec<RecordData>,
    timeout: Duration,
) {
    use zonewright::inspector::{
        Condition, Expectation, Inspector, InspectorConfig, InspectorError, Question, Report,
        WaitOptions,
    };

    if std::env::var("ZONEWRIGHT_LIVE_DNS").is_ok_and(|v| v == "off") {
        eprintln!("live: observe: SKIPPED for {name} {rtype} (ZONEWRIGHT_LIVE_DNS=off)");
        return;
    }
    let rows = |report: &Report| {
        for row in &report.servers {
            eprintln!(
                "live: observe:   {:?} {:?}: satisfied={} first_satisfied_after={:?} last={:?}",
                row.server.name,
                row.server.addr,
                row.satisfied,
                row.first_satisfied_after,
                row.answers
            );
        }
    };
    let inspector = match Inspector::new(InspectorConfig::default()) {
        Ok(inspector) => inspector,
        Err(e) => {
            eprintln!("live: observe: {name} {rtype}: no inspector: {e:?}");
            return;
        }
    };
    let what = format!("{expected:?}");
    let expectation = Expectation::new(
        Question::new(name.clone(), rtype),
        Condition::Exact(expected),
    );
    match inspector
        .wait(zone, &[expectation], &WaitOptions::new(timeout))
        .await
    {
        Ok(report) => {
            eprintln!(
                "live: observe: {name} {rtype} is {what} at every name server after {:?} ({} \
                 rounds)",
                report.elapsed, report.rounds
            );
            rows(&report);
        }
        Err(InspectorError::Timeout { report, .. }) => {
            eprintln!(
                "live: observe: {name} {rtype} is NOT {what} at every name server within \
                 {timeout:?}"
            );
            rows(&report);
        }
        Err(e) => {
            eprintln!("live: observe: {name} {rtype}: the name servers were not asked: {e:?}");
        }
    }
}

/// Without the `inspector` feature the name servers are not asked; the skip is printed.
#[cfg(not(feature = "inspector"))]
async fn live_observe(
    _zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    _expected: Vec<RecordData>,
    _timeout: Duration,
) {
    eprintln!("live: observe: SKIPPED for {name} {rtype} (built without the inspector feature)");
}

/// [`live_observe`] when `dns` is on; otherwise nothing is asked.
async fn observe(
    dns: bool,
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    expected: Vec<RecordData>,
    timeout: Duration,
) {
    if dns {
        live_observe(zone, name, rtype, expected, timeout).await;
    } else {
        eprintln!("live: observe: NOT ASKED for {name} {rtype} (a run against the mock)");
    }
}

/// The connection check and the listings; writes nothing (`common::live::read_only`): the check
/// with the zone, the zone listing, the record listing with its counts by type, what it skipped
/// and the requests each step sent. About 3 requests plus one per page of each listing, spaced by
/// 250 ms; no name-server wait. Expected duration (estimate): under 10 s. Leaves nothing behind.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_edgecenter_read_only() {
    common::live::read_only(ID).await;
}

/// Two TXT values at `_zw-live-<16 hex digits>` with the value operations, TTL 120: `Created`,
/// `Appended`, `AlreadyPresent`; the name servers asked for exactly both values; `Removed`,
/// `NotPresent`, `RrsetDeleted`; the name servers asked for no TXT set at the name. Every write
/// goes through `common::live::settle_value`.
///
/// Requests: the check (2), three adds (a read each, a create and a replacement), three removals
/// (a read each, a replacement and a delete): about 10, spaced by 250 ms. Name-server waits: 2,
/// each up to 360 s (the provider's propagation timeout). Expected duration (estimate): under a
/// minute when the servers follow within seconds, up to 12 minutes at the timeout.
///
/// The cleanup removes exactly the two values it added, by the value operation, also when the
/// body failed; nothing is left behind by design. Not applicable: nothing. Not covered: what
/// the API answers to a TXT form other than a plain value (the value operations send nothing
/// else: `Capabilities::txt_plain_only`; probe P1).
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_edgecenter_add_and_remove() {
    const TEST: &str = "add_and_remove";
    let (client, zone) = common::live::client(ID);
    let tag = common::live::random_u64();
    let name = zone.prepend(&format!("_zw-live-{tag:016x}")).unwrap();
    let values = [
        tv(&format!("zw-live-{tag:016x}-a")),
        tv(&format!("zw-live-{tag:016x}-b")),
    ];
    common::live::announce(TEST, &[&name]);
    let body = {
        let (client, zone, name, values) =
            (client.clone(), zone.clone(), name.clone(), values.clone());
        tokio::spawn(async move {
            let report = client.check([&zone]).await.unwrap();
            assert!(report.credentials_verified, "{report:?}");
            assert!(report.zones[0].found, "{report:?}");
            let [a, b] = &values;
            for (value, expected) in [
                (a, AddOutcome::Created),
                (b, AddOutcome::Appended),
                (b, AddOutcome::AlreadyPresent),
            ] {
                let outcome = common::live::settle_value(
                    TEST,
                    "add",
                    &client,
                    &zone,
                    &name,
                    value,
                    true,
                    expected,
                    || client.add_txt_value(&zone, &name, value, secs(LIVE_TTL)),
                )
                .await
                .unwrap();
                eprintln!("live: {TEST}: add {value:?}: {outcome:?}");
                assert_eq!(outcome, expected);
            }
            common::live::dns(
                ID,
                &zone,
                &name,
                RecordType::TXT,
                Dns::Exact(values.iter().map(|v| v.to_data().unwrap()).collect()),
            )
            .await;
            for (value, expected) in [
                (a, RemoveOutcome::Removed),
                (a, RemoveOutcome::NotPresent),
                (b, RemoveOutcome::RrsetDeleted),
            ] {
                let outcome = common::live::settle_value(
                    TEST,
                    "removal",
                    &client,
                    &zone,
                    &name,
                    value,
                    false,
                    expected,
                    || client.remove_txt_value(&zone, &name, value),
                )
                .await
                .unwrap();
                eprintln!("live: {TEST}: remove {value:?}: {outcome:?}");
                assert_eq!(outcome, expected);
            }
            common::live::dns(ID, &zone, &name, RecordType::TXT, Dns::Exact(Vec::new())).await;
        })
        .await
    };
    let body = common::live::body_ended(TEST, &[&name], body);

    // Cleanup: exactly the values this test added, with the value operations.
    let mut left = Vec::new();
    for value in &values {
        if !common::live::cleanup_may_send(&mut left, &format!("{name} TXT")) {
            continue;
        }
        if let Err(e) = client.remove_txt_value(&zone, &name, value).await {
            common::live::note(&e);
            left.push(format!("{name} TXT: {e}"));
        }
    }
    common::live::report_cleanup(TEST, &left);
    if let Err(e) = body {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// A record-level round trip on an A rrset at `<prefix>-<16 hex digits>`: create with TTL 120
/// and two records, read back equal, found in the listing, the name servers; a replacement
/// without a TTL that keeps one record and loses one (read back with the TTL kept), an unchanged
/// repeat that sends no write, the name servers; a change of the TTL alone to 180, read back with
/// the records as they were, the name servers; a delete with `Expect::Matches`, a read at once
/// that finds nothing, the name servers. Every write goes through `common::live::settle_set` or
/// `settle_delete`.
///
/// Requests: about 20, spaced by 250 ms, plus one per page of the listing. Name-server waits: 4,
/// each up to 360 s. Expected duration (estimate): under a minute when the servers follow within
/// seconds, up to 24 minutes at the timeout.
///
/// The cleanup deletes that rrset, the only one the test wrote, also when the body failed;
/// nothing is left behind by design. Not applicable: nothing (the TTL can be set). Not covered:
/// nothing.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_edgecenter_record_round_trip() {
    const TEST: &str = "record_round_trip";
    let (client, zone) = common::live::client(ID);
    let name = label(&zone, &common::live::env(PREFIX));
    let first = live_set(
        &name,
        RecordType::A,
        Some(LIVE_TTL),
        &["192.0.2.10".to_owned(), "192.0.2.11".to_owned()],
    );
    let second = live_set(
        &name,
        RecordType::A,
        None,
        &["192.0.2.11".to_owned(), "192.0.2.12".to_owned()],
    );
    let third = second.clone().with_ttl(secs(LIVE_RAISED_TTL));
    common::live::announce(TEST, &[&name]);
    let body = {
        let (client, zone, name) = (client.clone(), zone.clone(), name.clone());
        tokio::spawn(async move {
            let served = |records: &[RecordData]| {
                common::live::dns(
                    ID,
                    &zone,
                    &name,
                    RecordType::A,
                    Dns::Exact(records.to_vec()),
                )
            };
            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "create",
                    &client,
                    &zone,
                    &first,
                    SetOutcome::Created,
                    || client.set_rrset(&zone, &first, Expect::Absent)
                )
                .await
                .unwrap(),
                SetOutcome::Created
            );
            let read = client.get_rrset(&zone, &name, RecordType::A).await.unwrap();
            assert_eq!(read.as_ref(), Some(&first));
            let listing = client.list_rrsets(&zone).await.unwrap();
            assert!(listing.rrsets.contains(&first), "{listing:?}");
            served(first.records()).await;
            // A replacement without a TTL keeps the set's.
            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "replacement",
                    &client,
                    &zone,
                    &second,
                    SetOutcome::Replaced,
                    || client.set_rrset(&zone, &second, Expect::Matches(&first))
                )
                .await
                .unwrap(),
                SetOutcome::Replaced
            );
            let read = client
                .get_rrset(&zone, &name, RecordType::A)
                .await
                .unwrap()
                .unwrap();
            assert!(read.same_records(&second), "{read:?}");
            assert_eq!(read.ttl(), first.ttl(), "{read:?}");
            let mark = common::live::log().mark();
            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "unchanged repeat",
                    &client,
                    &zone,
                    &second,
                    SetOutcome::Unchanged,
                    || client.set_rrset(&zone, &second, Expect::Any),
                )
                .await
                .unwrap(),
                SetOutcome::Unchanged
            );
            assert!(!live_wrote(mark), "an unchanged repeat sent a write");
            served(second.records()).await;
            // The TTL alone.
            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "TTL change",
                    &client,
                    &zone,
                    &third,
                    SetOutcome::Replaced,
                    || client.set_rrset(&zone, &third, Expect::Any)
                )
                .await
                .unwrap(),
                SetOutcome::Replaced
            );
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                Some(third.clone())
            );
            served(third.records()).await;
            assert_eq!(
                common::live::settle_delete(
                    TEST,
                    "delete",
                    &client,
                    &zone,
                    &name,
                    RecordType::A,
                    DeleteOutcome::Deleted,
                    || client.delete_rrset(&zone, &name, RecordType::A, Expect::Matches(&third))
                )
                .await
                .unwrap(),
                DeleteOutcome::Deleted
            );
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                None
            );
            served(&[]).await;
        })
        .await
    };
    let body = common::live::body_ended(TEST, &[&name], body);
    let mut left = Vec::new();
    if common::live::cleanup_may_send(&mut left, &format!("{name} A"))
        && let Err(e) = client
            .delete_rrset(&zone, &name, RecordType::A, Expect::Any)
            .await
    {
        common::live::note(&e);
        left.push(format!("{name} A: {e}"));
    }
    common::live::report_cleanup(TEST, &left);
    if let Err(e) = body {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// The probes of the standard (`common::live::probes`), under `<prefix>-<16 hex digits>`: the
/// check of a zone the account does not hold (`zw-live-<random>.invalid`), which must be reported
/// as not found, and a read in it, which must find nothing; an AAAA set and an NS set (a
/// delegation to a name outside the zone) created without a TTL and read back equal; A sets with
/// the smallest (1) and the largest (2147483647) TTL the client accepts, each printed as written
/// or refused (`InvalidInput` or `Rejected`: the plan's minimum is the API's to check). It asks no
/// name server (TESTING_PROVIDERS.md, section 4, rule 7).
///
/// Requests: about 20, spaced by 250 ms. No name-server wait. Expected duration (estimate): under
/// 30 s. Everything it created is deleted afterwards by name and type, also when a step failed;
/// nothing is left behind by design. Not applicable: nothing. Not covered: nothing.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_edgecenter_probes() {
    common::live::probes(ID).await;
}

/// Where the requests of a run of the assumptions are recorded: the live request record
/// (`common::live::log`), or the request log of the mock the twin runs against.
#[derive(Clone)]
enum Requests {
    Live,
    Mock(zonewright_mock::RequestLog),
}

impl Requests {
    /// A position in the record, to read from later.
    fn mark(&self) -> usize {
        match self {
            Requests::Live => common::live::log().mark(),
            Requests::Mock(log) => log.len(),
        }
    }

    /// Method and status of every request since `mark`.
    fn since(&self, mark: usize) -> Vec<(String, Option<u16>)> {
        match self {
            Requests::Live => common::live::log()
                .since(mark)
                .into_iter()
                .map(|s| (s.method, s.status))
                .collect(),
            Requests::Mock(log) => log
                .entries()
                .into_iter()
                .skip(mark)
                .map(|r| (r.method.to_string(), r.status))
                .collect(),
        }
    }

    /// Method and status of every request since `mark`, as one line of the run's record.
    fn sent(&self, mark: usize) -> String {
        let sent: Vec<String> = self
            .since(mark)
            .into_iter()
            .map(|(method, status)| match status {
                Some(status) => format!("{method} {status}"),
                None => format!("{method} no answer"),
            })
            .collect();
        format!("[{}]", sent.join(", "))
    }

    /// True when a request since `mark` was a write (anything but a `GET`).
    fn wrote(&self, mark: usize) -> bool {
        self.since(mark).iter().any(|(method, _)| method != "GET")
    }
}

/// What a run of the assumptions has found so far, and the state of its name-server questions.
struct Findings {
    /// What did not hold; the run goes on.
    failed: Vec<String>,
    /// The zone whose name servers are asked.
    zone: DomainName,
    /// Whether the name servers are asked at all (not against the mock).
    dns: bool,
    /// Waits that failed so far.
    dns_failures: usize,
}

impl Findings {
    /// Records `what` as `FAILED` unless `ok`; returns `ok`.
    fn note(&mut self, ok: bool, what: String) -> bool {
        if !ok {
            eprintln!("live: assumptions: FAILED: {what}");
            self.failed.push(what);
        }
        ok
    }

    /// Asks the name servers for the final state of the sets of one phase, in one wait
    /// (TESTING_PROVIDERS.md, section 5). An NS set below the zone is a delegation, answered
    /// with a referral: it is not asked, with a printed line.
    async fn ask(&mut self, what: &str, sets: Vec<Asked>) {
        let mut asked = Vec::new();
        for (name, rtype, records) in sets {
            if rtype == RecordType::NS {
                eprintln!(
                    "live: assumptions: NOT APPLICABLE: {name} NS {what} at the name servers: a \
                     delegation is answered with a referral, so it is read through the API only"
                );
            } else {
                asked.push((name, rtype, records));
            }
        }
        if asked.is_empty() {
            return;
        }
        if self.dns_failures >= DNS_FAILURES {
            for (name, rtype, _) in &asked {
                eprintln!("live: dns: NOT ASKED: {name} {rtype} {what}: two waits failed before");
            }
            self.note(
                false,
                format!("the sets {what} were not asked: two waits failed"),
            );
            return;
        }
        if !self.dns {
            eprintln!(
                "live: dns: NOT ASKED for {} sets {what} (a run against the mock)",
                asked.len()
            );
            return;
        }
        if let Err(e) = served_all(&self.zone, &asked).await {
            self.dns_failures += 1;
            self.note(
                false,
                format!("the name servers do not serve the sets {what}: {e}"),
            );
        }
    }
}

/// What a run of the assumptions writes, built once for the run and for its cleanup.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    base: DomainName,
    host: DomainName,
    sets: Vec<RrSet>,
    /// The sets whose acceptance only the API can show: a target equal to the zone. A refusal
    /// of one is printed, not failed.
    observed: Vec<(DomainName, RecordType)>,
    txt_name: DomainName,
    /// The plain values the value operations add at `value_name`.
    plain_values: Vec<Txt>,
    value_name: DomainName,
    race_value_name: DomainName,
    refused_name: DomainName,
    raced: DomainName,
    experiment: [RrSet; 2],
}

impl Plan {
    /// The plan of a run in `zone` under labels that begin with `prefix`. Checks that every type
    /// the capabilities call writable has a set and that nothing is written at the zone itself.
    // One list of every set the run writes.
    #[allow(clippy::too_many_lines)]
    fn new(zone: &DomainName, prefix: &str) -> Plan {
        let capabilities = ID.meta().capabilities;
        let base = label(zone, prefix);
        assert_ne!(&base, zone);
        // `prepend` takes one label, and some of the names below have two.
        let owner = |labels: &str| {
            labels
                .rsplit('.')
                .fold(base.clone(), |name, label| name.prepend(label).unwrap())
        };
        let ttl = Some(LIVE_TTL);
        let host = owner("host");
        let experiment_base = label(zone, prefix);
        assert_ne!(experiment_base, base);
        let experiment = [
            live_set(
                &experiment_base.prepend("asked-first").unwrap(),
                RecordType::A,
                ttl,
                &["192.0.2.30".to_owned()],
            ),
            live_set(
                &experiment_base.prepend("*").unwrap(),
                RecordType::A,
                ttl,
                &["192.0.2.31".to_owned()],
            ),
        ];
        // The TXT classes the record level writes at EdgeCenter (`TxtForm::Plain`): 1 to 255
        // printable ASCII octets without `"` or `\` and without a space at either end. A space
        // inside is the shared `content.rs`'s assumption for EdgeCenter (item 10).
        let txt_values = [
            tv("zw-live-plain"),
            tv("zw-live two words"),
            tv("v=DKIM1; k=rsa; p=zw-live"),
            tv("zw-live  two  spaces"),
            tv(&"y".repeat(255)),
        ];
        let txt_name = owner("txt");
        let value_name = owner("txt-values");
        let race_value_name = owner("txt-race");
        let refused_name = owner("refused");
        let raced = owner("race");
        let sets: Vec<RrSet> = vec![
            // The address of the name the targets inside the zone point at; written first.
            live_set(
                &host,
                RecordType::A,
                ttl,
                &["192.0.2.1".to_owned(), "192.0.2.2".to_owned()],
            ),
            live_set(&owner("*"), RecordType::A, ttl, &["192.0.2.20".to_owned()]),
            live_set(
                &owner("v6"),
                RecordType::AAAA,
                ttl,
                &["2001:db8::10".to_owned(), "2001:db8::11".to_owned()],
            ),
            live_set(
                &base,
                RecordType::CAA,
                ttl,
                &[
                    "0 issue \"letsencrypt.org\"".to_owned(),
                    "0 issuewild \"ca.example.net\"".to_owned(),
                ],
            ),
            live_set(
                &owner("caa-iodef"),
                RecordType::CAA,
                ttl,
                &["0 iodef \"mailto:security@example.net\"".to_owned()],
            ),
            // The one set written without a TTL: the configured one.
            live_set(
                &owner("caa-critical"),
                RecordType::CAA,
                None,
                &["128 issue \"ca.example.net\"".to_owned()],
            ),
            live_set(
                &owner("alias"),
                RecordType::CNAME,
                ttl,
                &["target.example.net.".to_owned()],
            ),
            live_set(
                &owner("alias-in"),
                RecordType::CNAME,
                ttl,
                &[host.to_string()],
            ),
            live_set(
                &owner("alias-apex"),
                RecordType::CNAME,
                ttl,
                &[zone.to_string()],
            ),
            live_set(
                &owner("mx"),
                RecordType::MX,
                ttl,
                &[format!("10 {host}"), "20 mx.example.net.".to_owned()],
            ),
            live_set(
                &owner("mx-apex"),
                RecordType::MX,
                ttl,
                &[format!("10 {zone}")],
            ),
            live_set(
                &owner("sub"),
                RecordType::NS,
                ttl,
                &[host.to_string(), "ns.zw-live.example.net.".to_owned()],
            ),
            live_set(&owner("sub-apex"), RecordType::NS, ttl, &[zone.to_string()]),
            live_set(
                &owner("_svc._tcp"),
                RecordType::SRV,
                ttl,
                &[
                    format!("10 20 5060 {host}"),
                    "20 0 5061 sip.example.net.".to_owned(),
                ],
            ),
            live_set(
                &owner("_apex._tcp"),
                RecordType::SRV,
                ttl,
                &[format!("10 20 5060 {zone}")],
            ),
            RrSet::new(
                txt_name.clone(),
                RecordType::TXT,
                secs(LIVE_TTL),
                txt_values.iter().map(|v| v.to_data().unwrap()),
            )
            .unwrap(),
        ];
        let observed = vec![
            (owner("alias-apex"), RecordType::CNAME),
            (owner("mx-apex"), RecordType::MX),
            (owner("sub-apex"), RecordType::NS),
            (owner("_apex._tcp"), RecordType::SRV),
        ];
        // Every type the capabilities call writable has a set.
        let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
            panic!("the client's record types are not a list");
        };
        for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
            assert!(
                sets.iter().any(|s| s.rtype() == *rtype),
                "no set of type {rtype}"
            );
        }
        for s in &sets {
            assert!(capabilities.can_write(s.rtype()), "{}", s.rtype());
            assert!(s.name() != zone, "a set at the zone itself");
        }
        // The value operations take plain values only (`Capabilities::txt_plain_only`).
        let plain_values = vec![
            tv("zw-live-plain"),
            tv("v=DKIM1;k=rsa;p=zw-live"),
            tv(&"x".repeat(255)),
        ];
        assert!(plain_values.iter().all(Txt::is_plain));
        Plan {
            zone: zone.clone(),
            base,
            host,
            sets,
            observed,
            txt_name,
            plain_values,
            value_name,
            race_value_name,
            refused_name,
            raced,
            experiment,
        }
    }

    /// Every name and type a run may write at, for the announcement and the cleanup. The inputs
    /// of the refusals (item 7) are not in it: the client never writes them.
    fn created(&self) -> Vec<(DomainName, RecordType)> {
        let mut created: Vec<(DomainName, RecordType)> = self
            .sets
            .iter()
            .map(|s| (s.name().clone(), s.rtype()))
            .collect();
        created.push((self.raced.clone(), RecordType::A));
        created.push((self.value_name.clone(), RecordType::TXT));
        created.push((self.race_value_name.clone(), RecordType::TXT));
        created.extend(
            self.experiment
                .iter()
                .map(|s| (s.name().clone(), s.rtype())),
        );
        created
    }
}

/// The items of the assumptions (`TESTING_PROVIDERS.md`, section 6), run by
/// `live_edgecenter_assumptions` against the live API and by
/// `edgecenter_assumptions_steps_hold_against_the_mock` against the mock. Returns what did not
/// hold. `dns` asks the zone's name servers; without it every question is printed as not asked.
/// The documentation of the live test says what each item does.
// The output of a run is its record.
#[allow(clippy::too_many_lines)]
async fn assumptions_steps(
    plan: Plan,
    client: Arc<AnyProvider>,
    other: Arc<AnyProvider>,
    requests: Requests,
    dns: bool,
) -> Vec<String> {
    const TEST: &str = "assumptions";
    let capabilities = ID.meta().capabilities;
    let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
        panic!("the client's record types are not a list");
    };
    let Plan {
        zone,
        base,
        host,
        sets,
        observed,
        txt_name,
        plain_values,
        value_name,
        race_value_name,
        refused_name,
        raced,
        experiment,
    } = plan;
    let ttl = Some(LIVE_TTL);
    let owner = |labels: &str| {
        labels
            .rsplit('.')
            .fold(base.clone(), |name, label| name.prepend(label).unwrap())
    };
    let below = |name: &DomainName| name.is_within(&base);
    let mut f = Findings {
        failed: Vec::new(),
        zone: zone.clone(),
        dns,
        dns_failures: 0,
    };
    let not_applicable = |what: &str, reason: &str| {
        eprintln!("live: {TEST}: NOT APPLICABLE: {what}: {reason}");
    };
    let asked = |set: &RrSet| (set.name().clone(), set.rtype(), set.records().to_vec());
    eprintln!("live: {TEST}: works below {base}");

    // 1. The zone itself, read only.
    let report = client.check([&zone]).await.unwrap();
    eprintln!("live: {TEST}: check of the zone: {report:?}");
    assert!(
        report.credentials_verified && report.zones[0].found,
        "{report:?}"
    );
    // SOA is a read-only type of the client (`meta.rs`): the API must hold one.
    let mark = requests.mark();
    let soa = client.get_rrset(&zone, &zone, RecordType::SOA).await;
    eprintln!(
        "live: {TEST}: the zone's SOA reads as {soa:?}, sent {}",
        requests.sent(mark)
    );
    if let Ok(Some(soa)) = &soa {
        // The form of SOA `content` has no source of its own (the specs' rule of one element per
        // field): what the client made of it is printed.
        eprintln!(
            "live: {TEST}: the zone's SOA is canonical: {}",
            soa.records().iter().all(RecordData::is_canonical)
        );
    }
    let soa_found = matches!(&soa, Ok(Some(_)));
    f.note(
        soa_found,
        format!("the client offers SOA as read-only, and a read of the zone's SOA gave {soa:?}"),
    );
    let apex_ns = client.get_rrset(&zone, &zone, RecordType::NS).await;
    eprintln!("live: {TEST}: the zone's NS rrset reads as {apex_ns:?}");
    if let Ok(Some(apex_ns)) = &apex_ns {
        f.note(
            apex_ns.records().iter().all(RecordData::is_canonical),
            "the zone's NS rrset holds non-canonical data".to_owned(),
        );
        // An observation (TESTING_PROVIDERS.md, section 5, item 5): one round of questions.
        observe(
            dns,
            &zone,
            &zone,
            RecordType::NS,
            apex_ns.records().to_vec(),
            Duration::from_secs(1),
        )
        .await;
    } else {
        f.note(
            false,
            format!("the zone's NS rrset cannot be read: {apex_ns:?}"),
        );
    }

    // 2. Every set: created, read back equal and canonical, unchanged on a repeat.
    not_applicable(
        "a set written with the provider's default TTL",
        "the client offers none (`ProviderDefaultTtl::Absent`: an rrset reads with a number); \
         the refusal is in item 7",
    );
    let mut written: Vec<RrSet> = Vec::new();
    for set in &sets {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        let outcome = common::live::settle_set(
            TEST,
            "create",
            &client,
            &zone,
            set,
            SetOutcome::Created,
            || client.set_rrset(&zone, set, Expect::Absent),
        )
        .await;
        eprintln!(
            "live: {TEST}: create {name} {rtype} {:?}: {outcome:?}, sent {}",
            set.records(),
            requests.sent(mark)
        );
        let observation = observed.iter().any(|(n, t)| n == name && *t == rtype);
        // Only the live API's refusal is an observation: under the mock it is FAILED.
        if observation
            && common::live::is_live()
            && matches!(&outcome, Err(e) if e.kind() == ErrorKind::Rejected)
        {
            eprintln!(
                "live: {TEST}: OBSERVED: the API refused {name} {rtype}, whose target is the zone \
                 itself: {outcome:?}"
            );
            continue;
        }
        if observation {
            eprintln!(
                "live: {TEST}: OBSERVED: {name} {rtype}, whose target is the zone itself, gave \
                 {outcome:?}"
            );
        }
        if !f.note(
            matches!(outcome, Ok(SetOutcome::Created)),
            format!("create {name} {rtype}: {outcome:?}"),
        ) {
            common::live::not_asked(TEST, name, rtype, "its create failed");
            continue;
        }
        let mark = requests.mark();
        let read = client.get_rrset(&zone, name, rtype).await;
        eprintln!(
            "live: {TEST}: read {name} {rtype}: {read:?}, sent {}",
            requests.sent(mark)
        );
        // The set as it stands, with the TTL the API states for a set written without.
        let stands = match &read {
            Ok(Some(read)) => set.clone().with_ttl(read.ttl()),
            _ => set.clone(),
        };
        written.push(stands);
        let equal = matches!(&read, Ok(Some(read)) if read.same_records(set)
                    && read.records().iter().all(RecordData::is_canonical));
        f.note(
            equal,
            format!("{name} {rtype} does not read back as written: {read:?}"),
        );
        if let (Some(asked), Ok(Some(read))) = (set.ttl(), &read) {
            f.note(
                read.ttl() == Some(asked),
                format!(
                    "{name} {rtype} written with TTL {asked:?} reads {:?}",
                    read.ttl()
                ),
            );
        } else if let Ok(Some(read)) = &read {
            eprintln!(
                "live: {TEST}: {name} {rtype}, written without a TTL (the configured one), reads \
                 with TTL {:?}",
                read.ttl()
            );
        }
        if !equal {
            common::live::not_asked(TEST, name, rtype, "it does not read back as written");
            continue;
        }
        let mark = requests.mark();
        let repeat = common::live::settle_set(
            TEST,
            "unchanged repeat",
            &client,
            &zone,
            set,
            SetOutcome::Unchanged,
            || client.set_rrset(&zone, set, Expect::Any),
        )
        .await;
        eprintln!(
            "live: {TEST}: repeat {name} {rtype}: {repeat:?}, sent {}",
            requests.sent(mark)
        );
        f.note(
            matches!(repeat, Ok(SetOutcome::Unchanged)) && !requests.wrote(mark),
            format!("a repeat of {name} {rtype} is not unchanged: {repeat:?}"),
        );
    }
    // Two creates of one name and type by clients that do not share a lock. The client follows
    // any refused create with a new read (the shared `mod.rs`): each gives `Created`,
    // `Replaced` or `Conflict`. What the API answers the slower one is printed.
    let first = live_set(&raced, RecordType::A, ttl, &["192.0.2.21".to_owned()]);
    let second = live_set(&raced, RecordType::A, ttl, &["192.0.2.22".to_owned()]);
    let mark = requests.mark();
    let (a, b) = tokio::join!(
        common::live::settle_set(
            TEST,
            "racing create",
            &client,
            &zone,
            &first,
            SetOutcome::Created,
            || client.set_rrset(&zone, &first, Expect::Any)
        ),
        common::live::settle_set(
            TEST,
            "racing create",
            &other,
            &zone,
            &second,
            SetOutcome::Created,
            || other.set_rrset(&zone, &second, Expect::Any)
        ),
    );
    eprintln!(
        "live: {TEST}: two creates of {raced} A at once gave {a:?} and {b:?}, sent {}",
        requests.sent(mark)
    );
    for outcome in [&a, &b] {
        f.note(
            matches!(outcome, Ok(SetOutcome::Created | SetOutcome::Replaced))
                || matches!(outcome, Err(e) if e.kind() == ErrorKind::Conflict),
            format!("a racing create of {raced} A: {outcome:?}"),
        );
    }
    match client.get_rrset(&zone, &raced, RecordType::A).await {
        Ok(Some(raced_set)) => {
            eprintln!("live: {TEST}: after the race {raced} A reads {raced_set:?}");
            f.note(
                raced_set.same_records(&first) || raced_set.same_records(&second),
                format!("after the race {raced} A holds neither write: {raced_set:?}"),
            );
            written.push(raced_set);
        }
        other => {
            f.note(false, format!("after the race {raced} A reads {other:?}"));
        }
    }

    // 3. The listing of the zone.
    let mark = requests.mark();
    let listing = client.list_rrsets(&zone).await;
    eprintln!(
        "live: {TEST}: the listing: {:?}, sent {} ({} requests)",
        listing
            .as_ref()
            .map(|l| (l.rrsets.len(), l.skipped.len()))
            .map_err(ToString::to_string),
        requests.sent(mark),
        requests.since(mark).len()
    );
    match &listing {
        Ok(listing) => {
            for skipped in &listing.skipped {
                eprintln!(
                    "live: {TEST}: the listing skipped {} {}: {:?}",
                    skipped.name, skipped.type_name, skipped.reason
                );
            }
            // The listing holds the provider's SOA (`EdgeCenter::list_rrsets`), as the read does.
            let soa_listed = listing
                .rrsets
                .iter()
                .any(|l| l.name() == &zone && l.rtype() == RecordType::SOA);
            eprintln!("live: {TEST}: the listing holds the zone's SOA rrset: {soa_listed}");
            f.note(
                soa_listed == soa_found,
                format!(
                    "the listing holds an SOA rrset: {soa_listed}; a read of it found one: \
                     {soa_found}"
                ),
            );
            let listed: Vec<&RrSet> = listing.rrsets.iter().filter(|l| below(l.name())).collect();
            for set in &listed {
                eprintln!(
                    "live: {TEST}: listed {} {} TTL {:?}: {:?}",
                    set.name(),
                    set.rtype(),
                    set.ttl(),
                    set.records()
                );
            }
            for set in &written {
                f.note(
                    listed.contains(&set),
                    format!(
                        "{} {} is not in the listing as written, with its TTL",
                        set.name(),
                        set.rtype()
                    ),
                );
            }
            f.note(
                listed.len() == written.len(),
                format!(
                    "the listing holds {} rrsets under the label, {} were written",
                    listed.len(),
                    written.len()
                ),
            );
        }
        Err(e) => {
            f.note(false, format!("the listing failed: {e:?}"));
        }
    }

    // 4. The name servers serve exactly each set, in one wait.
    f.ask("as written", written.iter().map(asked).collect())
        .await;

    // 5. Replacements without a TTL, each read back; then the name servers, in one wait. A
    // replacement that held takes the place of its set in `written`.
    let txt_changed: Vec<String> = written
        .iter()
        .find(|w| w.name() == &txt_name && w.rtype() == RecordType::TXT)
        .map(|w| {
            w.records()
                .iter()
                .skip(1)
                .map(|r| r.as_str().to_owned())
                .chain(["\"zw-live-changed\"".to_owned()])
                .collect()
        })
        .unwrap_or_default();
    let mut replacements = vec![
        live_set(
            &host,
            RecordType::A,
            None,
            &["192.0.2.2".to_owned(), "192.0.2.3".to_owned()],
        ),
        live_set(
            &owner("alias"),
            RecordType::CNAME,
            None,
            &[host.to_string()],
        ),
        // The priority of one member alone.
        live_set(
            &owner("mx"),
            RecordType::MX,
            None,
            &[format!("30 {host}"), "20 mx.example.net.".to_owned()],
        ),
        // The port of one member alone.
        live_set(
            &owner("_svc._tcp"),
            RecordType::SRV,
            None,
            &[
                format!("10 20 5070 {host}"),
                "20 0 5061 sip.example.net.".to_owned(),
            ],
        ),
    ];
    if !txt_changed.is_empty() {
        replacements.push(live_set(&txt_name, RecordType::TXT, None, &txt_changed));
    }
    let mut replaced = Vec::new();
    for after in &replacements {
        let (name, rtype) = (after.name(), after.rtype());
        let Some(position) = written
            .iter()
            .position(|w| w.name() == name && w.rtype() == rtype)
        else {
            continue;
        };
        let mark = requests.mark();
        let outcome = common::live::settle_set(
            TEST,
            "replacement",
            &client,
            &zone,
            after,
            SetOutcome::Replaced,
            || client.set_rrset(&zone, after, Expect::Any),
        )
        .await;
        eprintln!(
            "live: {TEST}: replace {name} {rtype} with {:?}: {outcome:?}, sent {}",
            after.records(),
            requests.sent(mark)
        );
        let read = client.get_rrset(&zone, name, rtype).await;
        eprintln!("live: {TEST}: after the replacement {name} {rtype} reads {read:?}");
        let ok = matches!(outcome, Ok(SetOutcome::Replaced))
            && matches!(&read, Ok(Some(read)) if read.same_records(after));
        f.note(
            ok,
            format!("the replacement of {name} {rtype} did not hold"),
        );
        if let Ok(Some(read)) = &read {
            f.note(
                read.ttl() == secs(LIVE_TTL),
                format!(
                    "{name} {rtype} replaced without a TTL reads {:?}, the set had {LIVE_TTL}",
                    read.ttl()
                ),
            );
        }
        if !ok {
            common::live::not_asked(TEST, name, rtype, "its replacement failed");
            continue;
        }
        let now = after.clone().with_ttl(secs(LIVE_TTL));
        replaced.push(asked(&now));
        if let Some(slot) = written.get_mut(position) {
            *slot = now;
        }
    }
    f.ask("as replaced", replaced).await;

    // 6. A change of the TTL alone, on one set of every writable type; then the name servers, in
    // one wait.
    not_applicable(
        "a change from the provider's default TTL to a number and back",
        "the client offers no provider's default TTL (`ProviderDefaultTtl::Absent`)",
    );
    let mut retuned_types = Vec::new();
    let mut retuned_sets = Vec::new();
    for (name, rtype) in [
        (host.clone(), RecordType::A),
        (owner("v6"), RecordType::AAAA),
        (base.clone(), RecordType::CAA),
        (owner("alias-in"), RecordType::CNAME),
        (owner("mx"), RecordType::MX),
        (owner("sub"), RecordType::NS),
        (owner("_svc._tcp"), RecordType::SRV),
        (txt_name.clone(), RecordType::TXT),
    ] {
        let Some(position) = written
            .iter()
            .position(|w| w.name() == &name && w.rtype() == rtype)
        else {
            continue;
        };
        let Some(retuned) = written
            .get(position)
            .map(|w| w.clone().with_ttl(secs(LIVE_RAISED_TTL)))
        else {
            continue;
        };
        let mark = requests.mark();
        let outcome = common::live::settle_set(
            TEST,
            "TTL change",
            &client,
            &zone,
            &retuned,
            SetOutcome::Replaced,
            || client.set_rrset(&zone, &retuned, Expect::Any),
        )
        .await;
        eprintln!(
            "live: {TEST}: TTL alone on {name} {rtype}: {outcome:?}, sent {}",
            requests.sent(mark)
        );
        let read = client.get_rrset(&zone, &name, rtype).await;
        eprintln!("live: {TEST}: after the TTL change {name} {rtype} reads {read:?}");
        let ok = matches!(outcome, Ok(SetOutcome::Replaced))
            && matches!(&read, Ok(Some(read)) if read == &retuned);
        f.note(
            ok,
            format!("a TTL change of {name} {rtype} did not leave the set with the new TTL"),
        );
        if !ok {
            common::live::not_asked(TEST, &name, rtype, "a change of its TTL failed");
            continue;
        }
        retuned_types.push(rtype);
        retuned_sets.push(asked(&retuned));
        if let Some(slot) = written.get_mut(position) {
            *slot = retuned;
        }
    }
    for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
        f.note(
            retuned_types.contains(rtype),
            format!("no TTL change of a set of type {rtype} held"),
        );
    }
    f.ask("after the TTL change", retuned_sets).await;

    // 7. What the client refuses before any write (reads are allowed).
    let txt_refused: Vec<(&str, Txt)> = vec![
        (
            "a TXT value with a double quote inside",
            tv("zw-live say \"hi\""),
        ),
        (
            "a TXT value wrapped in double quotes",
            tv("\"zw-live in quotes\""),
        ),
        ("a TXT value with a backslash", tv("zw-live back\\slash")),
        ("a TXT value outside ASCII", tv("zw-live-café")),
        ("a TXT value with a space at the start", tv(" zw-live-lead")),
        ("a TXT value with a space at the end", tv("zw-live-trail ")),
        ("a TXT value with a tab", tv("zw-live\ttab")),
        ("the empty TXT value", tv("")),
        ("a TXT value of 256 octets", tv(&"z".repeat(256))),
        (
            "a TXT value that is not UTF-8",
            Txt::new(vec![b'z', 0xff]).unwrap(),
        ),
    ];
    fn refused_kind<T>(outcome: &Result<T, Error>, kinds: &[ErrorKind]) -> bool {
        matches!(outcome, Err(e) if kinds.contains(&e.kind()))
    }
    let input_kinds = [ErrorKind::InvalidInput, ErrorKind::UnsupportedRecordType];
    for (what, value) in &txt_refused {
        let set = RrSet::new(
            refused_name.clone(),
            RecordType::TXT,
            secs(LIVE_TTL),
            [value.to_data().unwrap()],
        )
        .unwrap();
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(&zone, &set, Expect::Any).await;
        eprintln!(
            "live: {TEST}: {what} through set_rrset: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        f.note(
            refused_kind(&outcome, &input_kinds) && !requests.wrote(mark),
            format!("{what} was not refused by set_rrset before a write: {outcome:?}"),
        );
    }
    // The value operations take plain values only: a space inside too is refused there.
    let mut value_refused = txt_refused.clone();
    value_refused.push((
        "a TXT value with a space inside (not plain)",
        tv("zw-live two words"),
    ));
    for (what, value) in &value_refused {
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client
            .add_txt_value(&zone, &refused_name, value, secs(LIVE_TTL))
            .await;
        eprintln!(
            "live: {TEST}: {what} through add_txt_value: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        f.note(
            refused_kind(&outcome, &[ErrorKind::InvalidInput]) && !requests.wrote(mark),
            format!("{what} was not refused by add_txt_value before a write: {outcome:?}"),
        );
    }
    let mark = requests.mark();
    common::live::stop_if_rate_refused(TEST);
    let outcome = client
        .add_txt_value(&zone, &refused_name, &tv("zw-live-ttl"), secs(0))
        .await;
    eprintln!(
        "live: {TEST}: TTL 0 through add_txt_value: {:?}, sent {}",
        outcome.as_ref().map_err(Error::kind),
        requests.sent(mark)
    );
    f.note(
        refused_kind(&outcome, &[ErrorKind::InvalidInput]) && !requests.wrote(mark),
        format!("TTL 0 was not refused by add_txt_value before a write: {outcome:?}"),
    );
    // A name outside the zone, through both operations.
    let outside = dn(&format!(
        "zw-live-{:016x}.invalid",
        common::live::random_u64()
    ));
    let mark = requests.mark();
    let outcome = client
        .set_rrset(
            &zone,
            &live_set(&outside, RecordType::A, ttl, &["192.0.2.40".to_owned()]),
            Expect::Any,
        )
        .await;
    eprintln!(
        "live: {TEST}: a name outside the zone through set_rrset: {:?}, sent {}",
        outcome.as_ref().map_err(Error::kind),
        requests.sent(mark)
    );
    f.note(
        refused_kind(&outcome, &[ErrorKind::NameOutsideZone]) && requests.since(mark).is_empty(),
        format!(
            "a name outside the zone was not refused by set_rrset before any request: {outcome:?}"
        ),
    );
    let mark = requests.mark();
    let outcome = client
        .add_txt_value(&zone, &outside, &tv("zw-live-outside"), secs(LIVE_TTL))
        .await;
    eprintln!(
        "live: {TEST}: a name outside the zone through add_txt_value: {:?}, sent {}",
        outcome.as_ref().map_err(Error::kind),
        requests.sent(mark)
    );
    f.note(
        refused_kind(&outcome, &[ErrorKind::NameOutsideZone]) && requests.since(mark).is_empty(),
        format!(
            "a name outside the zone was not refused by add_txt_value before any request: \
             {outcome:?}"
        ),
    );
    f.note(
        RrsetTtl::from_secs(2_147_483_648).is_err(),
        "a TTL above 2147483647 can be built".to_owned(),
    );
    not_applicable(
        "a TTL above the largest the client accepts (2147483647)",
        "the crate's TTL type cannot hold one, so no caller can send it",
    );
    not_applicable(
        "a write of the zone's NS rrset",
        "a live test never writes at the zone apex; the mock test \
         `edgecenter_protected_sets_send_nothing` covers the refusal",
    );
    let refusals = [
        (
            "an A set with TTL 0",
            live_set(
                &refused_name,
                RecordType::A,
                Some(0),
                &["192.0.2.40".to_owned()],
            ),
        ),
        (
            "an A set with the provider's default TTL",
            RrSet::new(
                refused_name.clone(),
                RecordType::A,
                Some(RrsetTtl::ProviderDefault),
                [rd(RecordType::A, "192.0.2.40")],
            )
            .unwrap(),
        ),
        (
            "a CAA value with a double quote",
            live_set(
                &refused_name,
                RecordType::CAA,
                ttl,
                &["0 issue \"ca.example.net; account=\\\"zw-live\\\"\"".to_owned()],
            ),
        ),
        (
            "a CAA value with a backslash",
            live_set(
                &refused_name,
                RecordType::CAA,
                ttl,
                &["0 issue \"ca\\\\example.net\"".to_owned()],
            ),
        ),
        (
            "a CAA value outside ASCII",
            live_set(
                &refused_name,
                RecordType::CAA,
                ttl,
                &["0 issuewild \"caf\\195\\169.example\"".to_owned()],
            ),
        ),
        (
            "a null MX (the root as target)",
            live_set(&refused_name, RecordType::MX, ttl, &["0 .".to_owned()]),
        ),
        (
            "an SRV with the root as target",
            live_set(&refused_name, RecordType::SRV, ttl, &["0 0 0 .".to_owned()]),
        ),
        (
            "a CNAME target with an escaped octet",
            live_set(
                &refused_name,
                RecordType::CNAME,
                ttl,
                &["we\\.ird.example.net.".to_owned()],
            ),
        ),
        (
            "an SOA set (a type the client reads but does not write)",
            live_set(
                &refused_name,
                RecordType::SOA,
                ttl,
                &["ns1.example.net. hostmaster.example.net. 1 7200 3600 1209600 300".to_owned()],
            ),
        ),
        (
            "a PTR set",
            live_set(
                &refused_name,
                RecordType::PTR,
                ttl,
                &["host.example.net.".to_owned()],
            ),
        ),
        (
            "an HTTPS set",
            live_set(
                &refused_name,
                RecordType::HTTPS,
                ttl,
                &["1 . alpn=h2".to_owned()],
            ),
        ),
        (
            "a TLSA set",
            live_set(
                &refused_name,
                RecordType::TLSA,
                ttl,
                &["3 1 1 0a1b".to_owned()],
            ),
        ),
        (
            "a DS set",
            live_set(
                &refused_name,
                RecordType::DS,
                ttl,
                &[
                    "\\# 36 3039 0d 02 2bb183af5f22588179a53b0a98631fad1a292118bd0b6e4c3e3ac58e0f2c42b0"
                        .to_owned(),
                ],
            ),
        ),
    ];
    for (what, set) in &refusals {
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(&zone, set, Expect::Any).await;
        eprintln!(
            "live: {TEST}: {what} through set_rrset: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        f.note(
            refused_kind(&outcome, &input_kinds) && !requests.wrote(mark),
            format!("{what} was not refused before a write: {outcome:?}"),
        );
    }

    // 8. TXT value operations. A plain value joins the set the record level wrote and leaves;
    // the other values stay.
    let txt_now = written
        .iter()
        .find(|w| w.name() == &txt_name && w.rtype() == RecordType::TXT)
        .cloned();
    if let Some(txt_now) = txt_now {
        let joined = tv("zw-live-joined");
        let mark = requests.mark();
        let added = common::live::settle_value(
            TEST,
            "add",
            &client,
            &zone,
            &txt_name,
            &joined,
            true,
            AddOutcome::Appended,
            || client.add_txt_value(&zone, &txt_name, &joined, None),
        )
        .await;
        eprintln!(
            "live: {TEST}: a value added to {txt_name} TXT: {added:?}, sent {}",
            requests.sent(mark)
        );
        f.note(
            matches!(added, Ok(AddOutcome::Appended)),
            format!("a value added to the TXT set: {added:?}"),
        );
        let mut with: Vec<RecordData> = txt_now.records().to_vec();
        with.push(joined.to_data().unwrap());
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: with the value {txt_name} TXT reads {read:?}");
        let holds = matches!(&read, Ok(Some(read)) if read.records().len() == with.len()
                    && with.iter().all(|r| read.contains(r))
                    && read.ttl() == txt_now.ttl());
        f.note(
            holds,
            "the TXT set does not hold its values and the added one".to_owned(),
        );
        if holds {
            f.ask(
                "with the added value",
                vec![(txt_name.clone(), RecordType::TXT, with)],
            )
            .await;
        } else {
            common::live::not_asked(TEST, &txt_name, RecordType::TXT, "the add failed");
        }
        let mark = requests.mark();
        let removed = common::live::settle_value(
            TEST,
            "removal",
            &client,
            &zone,
            &txt_name,
            &joined,
            false,
            RemoveOutcome::Removed,
            || client.remove_txt_value(&zone, &txt_name, &joined),
        )
        .await;
        eprintln!(
            "live: {TEST}: the value removed from {txt_name} TXT: {removed:?}, sent {}",
            requests.sent(mark)
        );
        f.note(
            matches!(removed, Ok(RemoveOutcome::Removed)),
            format!("the value removed from the TXT set: {removed:?}"),
        );
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        let back = matches!(&read, Ok(Some(read)) if read == &txt_now);
        f.note(
            back,
            format!("after the removal the TXT set reads {read:?}"),
        );
        if back {
            f.ask(
                "after the removal of the added value",
                vec![asked(&txt_now)],
            )
            .await;
        } else {
            common::live::not_asked(TEST, &txt_name, RecordType::TXT, "the removal failed");
        }
    }
    // Plain values through the value operations, at a name of their own.
    {
        let mut added_all = true;
        for (index, value) in plain_values.iter().enumerate() {
            let expected = if index == 0 {
                AddOutcome::Created
            } else {
                AddOutcome::Appended
            };
            let added = common::live::settle_value(
                TEST,
                "add",
                &client,
                &zone,
                &value_name,
                value,
                true,
                expected,
                || client.add_txt_value(&zone, &value_name, value, secs(LIVE_TTL)),
            )
            .await;
            eprintln!("live: {TEST}: add value {index} at {value_name}: {added:?}");
            added_all &= f.note(
                matches!(&added, Ok(outcome) if *outcome == expected),
                format!("add value {index} at {value_name}: {added:?}"),
            );
        }
        let data: Vec<RecordData> = plain_values.iter().map(|v| v.to_data().unwrap()).collect();
        let read = client.get_rrset(&zone, &value_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: the values at {value_name} read {read:?}");
        f.note(
            matches!(&read, Ok(Some(read)) if read.records().len() == data.len()
                        && data.iter().all(|d| read.contains(d))
                        && read.ttl() == secs(LIVE_TTL)),
            format!("the values at {value_name} do not read back as added"),
        );
        if added_all {
            f.ask(
                "with the added values",
                vec![(value_name.clone(), RecordType::TXT, data)],
            )
            .await;
        } else {
            common::live::not_asked(TEST, &value_name, RecordType::TXT, "an add failed");
        }
        let mut removed_all = true;
        for (index, value) in plain_values.iter().enumerate() {
            let expected = if index + 1 == plain_values.len() {
                RemoveOutcome::RrsetDeleted
            } else {
                RemoveOutcome::Removed
            };
            let removed = common::live::settle_value(
                TEST,
                "removal",
                &client,
                &zone,
                &value_name,
                value,
                false,
                expected,
                || client.remove_txt_value(&zone, &value_name, value),
            )
            .await;
            removed_all &= f.note(
                !added_all || matches!(&removed, Ok(outcome) if *outcome == expected),
                format!("remove value {index} at {value_name}: {removed:?}"),
            );
        }
        let read = client.get_rrset(&zone, &value_name, RecordType::TXT).await;
        let gone = matches!(read, Ok(None));
        f.note(
            gone,
            format!("after the removals {value_name} TXT reads {read:?}"),
        );
        if added_all && removed_all && gone {
            f.ask(
                "after the removals",
                vec![(value_name.clone(), RecordType::TXT, Vec::new())],
            )
            .await;
        } else {
            common::live::not_asked(TEST, &value_name, RecordType::TXT, "a write failed");
        }
    }
    // Two clients of different contexts add one value at once.
    {
        let value = tv("zw-live-raced");
        let mark = requests.mark();
        let (a, b) = tokio::join!(
            common::live::settle_value(
                TEST,
                "racing add",
                &client,
                &zone,
                &race_value_name,
                &value,
                true,
                AddOutcome::Created,
                || client.add_txt_value(&zone, &race_value_name, &value, secs(LIVE_TTL))
            ),
            common::live::settle_value(
                TEST,
                "racing add",
                &other,
                &zone,
                &race_value_name,
                &value,
                true,
                AddOutcome::Created,
                || other.add_txt_value(&zone, &race_value_name, &value, secs(LIVE_TTL))
            ),
        );
        eprintln!(
            "live: {TEST}: two adds of one value at {race_value_name} at once gave {a:?} and \
             {b:?}, sent {}",
            requests.sent(mark)
        );
        for outcome in [&a, &b] {
            f.note(
                matches!(
                    outcome,
                    Ok(AddOutcome::Created | AddOutcome::AlreadyPresent)
                ) || matches!(outcome, Err(e) if e.kind() == ErrorKind::Conflict),
                format!("a racing add at {race_value_name}: {outcome:?}"),
            );
        }
        let data = value.to_data().unwrap();
        let read = client
            .get_rrset(&zone, &race_value_name, RecordType::TXT)
            .await;
        eprintln!("live: {TEST}: after the race {race_value_name} TXT reads {read:?}");
        let once = matches!(&read, Ok(Some(read)) if read.records() == [data.clone()]);
        f.note(
            once,
            format!("after the race {race_value_name} does not hold the value once"),
        );
        if once {
            f.ask(
                "after the racing adds",
                vec![(race_value_name.clone(), RecordType::TXT, vec![data])],
            )
            .await;
        } else {
            common::live::not_asked(TEST, &race_value_name, RecordType::TXT, "the race failed");
        }
        let removed = common::live::settle_value(
            TEST,
            "removal",
            &client,
            &zone,
            &race_value_name,
            &value,
            false,
            RemoveOutcome::RrsetDeleted,
            || client.remove_txt_value(&zone, &race_value_name, &value),
        )
        .await;
        let gone = f.note(
            matches!(removed, Ok(RemoveOutcome::RrsetDeleted)),
            format!("the raced value removed: {removed:?}"),
        );
        if gone {
            f.ask(
                "after the removal of the raced value",
                vec![(race_value_name.clone(), RecordType::TXT, Vec::new())],
            )
            .await;
        } else {
            common::live::not_asked(
                TEST,
                &race_value_name,
                RecordType::TXT,
                "its removal failed",
            );
        }
    }

    // 11, first part. The experiment, under its own label: `asked-first` is asked for before it
    // exists, then it and a wildcard next to it are created; they are observed during the wait
    // of item 9, so that they add no wait of their own.
    let [asked_first, wildcard] = &experiment;
    eprintln!(
        "live: {TEST}: experiment: {} A asked for before it exists",
        asked_first.name()
    );
    observe(
        dns,
        &zone,
        asked_first.name(),
        RecordType::A,
        Vec::new(),
        Duration::from_secs(10),
    )
    .await;
    for set in &experiment {
        let outcome = common::live::settle_set(
            TEST,
            "create",
            &client,
            &zone,
            set,
            SetOutcome::Created,
            || client.set_rrset(&zone, set, Expect::Absent),
        )
        .await;
        eprintln!(
            "live: {TEST}: experiment: create {} A: {outcome:?}",
            set.name()
        );
        f.note(
            matches!(outcome, Ok(SetOutcome::Created)),
            format!("experiment: create {} A: {outcome:?}", set.name()),
        );
    }

    // 9. Deletes, and a read at once after each.
    let mut deleted = Vec::new();
    for set in &written {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        let done = if name == &txt_name {
            // Two clients that do not share a lock: both read the rrset, both delete it, and
            // the slower one may be answered that it is not there, which its read confirms.
            let (a, b) = tokio::join!(
                common::live::settle_delete(
                    TEST,
                    "racing delete",
                    &client,
                    &zone,
                    name,
                    rtype,
                    DeleteOutcome::Deleted,
                    || client.delete_rrset(&zone, name, rtype, Expect::Any)
                ),
                common::live::settle_delete(
                    TEST,
                    "racing delete",
                    &other,
                    &zone,
                    name,
                    rtype,
                    DeleteOutcome::Deleted,
                    || other.delete_rrset(&zone, name, rtype, Expect::Any)
                ),
            );
            eprintln!(
                "live: {TEST}: two deletes of {name} {rtype} at once: {a:?} and {b:?}, sent {}",
                requests.sent(mark)
            );
            let done = |o: &Result<DeleteOutcome, Error>| {
                matches!(o, Ok(DeleteOutcome::Deleted | DeleteOutcome::NotPresent))
            };
            f.note(
                done(&a) && done(&b) && (a.is_ok() || b.is_ok()),
                format!("two deletes of {name} {rtype} at once: {a:?} and {b:?}"),
            )
        } else {
            let outcome = common::live::settle_delete(
                TEST,
                "delete",
                &client,
                &zone,
                name,
                rtype,
                DeleteOutcome::Deleted,
                || client.delete_rrset(&zone, name, rtype, Expect::Matches(set)),
            )
            .await;
            eprintln!(
                "live: {TEST}: delete {name} {rtype}: {outcome:?}, sent {}",
                requests.sent(mark)
            );
            f.note(
                matches!(outcome, Ok(DeleteOutcome::Deleted)),
                format!("delete {name} {rtype}: {outcome:?}"),
            )
        };
        let read = client.get_rrset(&zone, name, rtype).await;
        f.note(
            matches!(read, Ok(None)),
            format!("a read at once after the delete of {name} {rtype}: {read:?}"),
        );
        if done {
            deleted.push((name.clone(), rtype, Vec::new()));
        } else {
            common::live::not_asked(TEST, name, rtype, "its delete failed");
        }
    }
    eprintln!("live: {TEST}: a read at once after each delete found nothing, unless noted above");
    // One wait for the absence of every deleted set; the experiment is observed meanwhile, for up
    // to the propagation timeout.
    let wait = ID
        .meta()
        .default_propagation_timeout
        .unwrap_or(Duration::from_secs(300));
    tokio::join!(
        f.ask("after the deletes", deleted),
        async {
            eprintln!(
                "live: {TEST}: experiment: {} A, asked for before it existed",
                asked_first.name()
            );
            observe(
                dns,
                &zone,
                asked_first.name(),
                RecordType::A,
                asked_first.records().to_vec(),
                wait,
            )
            .await;
        },
        async {
            eprintln!(
                "live: {TEST}: experiment: {} A, never asked for, next to the name that was",
                wildcard.name()
            );
            observe(
                dns,
                &zone,
                wildcard.name(),
                RecordType::A,
                wildcard.records().to_vec(),
                wait,
            )
            .await;
        },
    );

    // 11, last part: the experiment's sets are deleted; their removal is not waited for.
    for set in &experiment {
        let outcome = common::live::settle_delete(
            TEST,
            "delete",
            &client,
            &zone,
            set.name(),
            set.rtype(),
            DeleteOutcome::Deleted,
            || client.delete_rrset(&zone, set.name(), set.rtype(), Expect::Any),
        )
        .await;
        f.note(
            matches!(outcome, Ok(DeleteOutcome::Deleted)),
            format!("experiment: delete {} A: {outcome:?}", set.name()),
        );
    }
    f.failed
}

/// Exercises everything the client assumes (TESTING_PROVIDERS.md, section 6) in the zone
/// `ZONEWRIGHT_LIVE_EDGECENTER_ZONE` under one generated label
/// `<ZONEWRIGHT_LIVE_EDGECENTER_PREFIX>-<16 hex digits>` (the experiment under a second one); it
/// writes nothing at the zone itself. Every item prints what it met (`live: assumptions: ...`);
/// one that does not meet what the client documents is recorded as `FAILED` and the run goes on,
/// and the test fails at its end with the list. Its items are `assumptions_steps`, which
/// `edgecenter_assumptions_steps_hold_against_the_mock` runs against the mock in the default test
/// run. Every write goes through `common::live::settle` (`settle_set`, `settle_delete`,
/// `settle_value`). Every set that changes is written with TTL 120 (see `LIVE_TTL`); one set is
/// written without a TTL (the configured `ttl`, 300 unless the settings say otherwise).
///
/// 1. The zone itself, read only: `check`; the SOA, a read-only type of the client, read through
///    `get_rrset` (the API must hold one; whether the client reads it as canonical is printed);
///    the NS rrset, read canonical, and asked at the name servers in one round as an
///    observation.
/// 2. One rrset or more of every type the capabilities call writable (A, AAAA, CAA, CNAME, MX,
///    NS, SRV, TXT), each created with `Expect::Absent`, read back equal and canonical (with the
///    TTL as written), and `Unchanged` without a write when set again:
///    - names: the label itself, a name below it, a wildcard, `_svc._tcp`;
///    - two members in the sets of A, AAAA, CAA, MX, NS and SRV, five in TXT;
///    - CNAME, MX, NS and SRV targets outside the zone and inside it (a name given an address
///      first); the zone itself as a target is an observation: the client sends it, and only the
///      API can show whether it takes it, so a refusal (`Rejected`) is printed as `OBSERVED`;
///    - CAA with the tags `issue`, `issuewild` and `iodef`, with the flags 0 and 128;
///    - TXT in the classes the client writes (`TxtForm::Plain`): plain; a space inside; spaces
///      and `;` inside; two spaces in a row; exactly 255 octets;
///    - two creates of one A set at once by two clients of different contexts: the client
///      follows any refused create with a new read, so each gives `Created`, `Replaced` or
///      `Conflict`, and the set holds one of the two writes; what the API answered is printed.
/// 3. `list_rrsets` holds every one of those sets under the same name with the same records and
///    TTL, and nothing else under the label; it holds the zone's SOA exactly when the read of
///    item 1 found one; its requests and what it skipped are printed.
/// 4. Every authoritative name server serves exactly each set, the wildcard asked by its own
///    name, in one wait.
/// 5. Replacements without a TTL, which keep the set's: an A set that keeps one member and loses
///    one, a CNAME target, an MX priority alone, an SRV port alone, a TXT set in which one value
///    changes. Each is read back with its TTL; then the name servers, in one wait.
/// 6. A change of the TTL alone, to 180, on a set of every writable type: read back with the
///    records as they were; then the name servers, in one wait.
/// 7. What the client refuses before any write (`InvalidInput` or `UnsupportedRecordType`, and no
///    write in the request log): through `set_rrset` and `add_txt_value`, a TXT value with a
///    double quote inside, wrapped in double quotes, with a backslash, outside ASCII, with a space
///    at the start or at the end, with a tab, the empty value, 256 octets, and one that is not
///    UTF-8; through `add_txt_value` alone, a value with a space inside (the value operations
///    take plain values only) and TTL 0; through `set_rrset`, TTL 0, the provider's default TTL,
///    a CAA value with a double quote, a backslash or text outside ASCII, a null MX, an SRV with
///    the root as target, a CNAME target with an escaped octet, an SOA set (read-only), PTR,
///    HTTPS, TLSA and DS sets (not types of the client); a name outside the zone through both,
///    refused as `NameOutsideZone` before any request.
/// 8. TXT value operations: a plain value joins the TXT set the record level wrote and leaves it,
///    the other values staying (the name servers after each); three plain values (one of 255
///    octets) added one by one at a name of their own, read back, served, removed one by one, and
///    no longer served; two clients of different contexts adding one value at once (`Created`,
///    `AlreadyPresent` or `Conflict`), after which the name holds the value once and is served.
/// 9. Deletes: the TXT set by two clients of different contexts at once (one may be answered
///    "not found", which the client confirms by a read), every other set by one with
///    `Expect::Matches`; a read at once afterwards finds nothing; then one wait for the absence of
///    every set whose delete succeeded.
/// 10. The client's unobserved assumptions (the hits of the standard's grep in
///     `src/providers/edgecenter/` and `src/providers/gcore_shared/`), each a check: that `*` in a
///     path is taken as `%2A`, as the provider's SDK and lego send it (`api.rs`; the wildcard of
///     items 2 to 9); that a space inside a TXT string is carried as is (`content.rs`; the TXT set
///     of items 2 to 9); that a plain rrset carries no filters, no non-zero `filter_set_id` and no
///     metadata (`api.rs`; every read of items 2 to 9: one taken for dynamic would be refused);
///     that a refused create of an existing rrset is settled by a new read, whatever the API
///     answers (`api.rs`; the races of items 2 and 8, with the statuses printed). The hits that
///     say Gcore's TXT escapes are not assumed at EdgeCenter (`mod.rs`, `meta.rs`, `client.rs`,
///     the shared `mod.rs`, `txt.rs`, `content.rs`) state what the client does not send: item 7
///     checks that it sends none of those forms. The rest of the hits are observations of Gcore.
/// 11. The experiment, an observation: `asked-first` A under the second label is asked for before
///     it exists; then it and a wildcard next to it are created and observed, for up to the
///     propagation timeout, during the wait of item 9, with each server's time printed; both are
///     deleted and their removal is not waited for.
///
/// Not applicable: a set with the provider's default TTL and a change from it and back (the
/// client offers none: an rrset reads with a number); a TTL above 2147483647 (the crate's TTL type
/// cannot hold one); a write of the zone's NS rrset (never at the apex; the mock test
/// `edgecenter_protected_sets_send_nothing` covers its refusal); the name servers for NS sets
/// below the zone (a delegation is answered with a referral: read through the API only); PTR,
/// HTTPS, SVCB, DS and DNAME sets (not types of the client: refused in item 7).
///
/// Not covered: what the API does with the TXT and CAA forms the client never sends, and the
/// form in which it lists values (bodies are never printed: probes P1 and P2); the plan's minimum
/// TTL and whether it is below 120 (probe P3; `live_edgecenter_probes` prints what 1 gave); the
/// status the API answers a create of an existing rrset with (printed, not asserted: the client
/// does not depend on it); rrsets with filters, a filter set or metadata, disabled records, and
/// disabled zones (the client never makes them); a rate-limit answer (probe P6).
///
/// Requests: about 230, spaced by 250 ms (about a minute of pacing). Name-server waits: about 10
/// batched waits plus the observations, each up to 360 s. Expected duration (estimate): 3 to 6
/// minutes when the servers follow within seconds, up to an hour if every wait ran to its
/// timeout (two failed waits end the questions). Everything it created is deleted afterwards by
/// name and type, also when a step failed; it touches nothing else and leaves nothing behind by
/// design.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_edgecenter_assumptions() {
    const TEST: &str = "assumptions";
    let (client, zone) = common::live::client(ID);
    // A second client with a context, and so with name locks, of its own.
    let (other, _) = common::live::client(ID);
    let plan = Plan::new(&zone, &common::live::env(PREFIX));
    let created = plan.created();
    common::live::announce(
        TEST,
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
    );
    let body = tokio::spawn(assumptions_steps(
        plan,
        client.clone(),
        other,
        Requests::Live,
        true,
    ));
    let outcome = common::live::body_ended(
        TEST,
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
        body.await,
    );

    // Cleanup: every name and type the test may have written, all below its own random labels.
    let mut left = Vec::new();
    for (name, rtype) in &created {
        if !common::live::cleanup_may_send(&mut left, &format!("{name} {rtype}")) {
            continue;
        }
        if let Err(e) = client.delete_rrset(&zone, name, *rtype, Expect::Any).await {
            common::live::note(&e);
            left.push(format!("{name} {rtype}: {e}"));
        }
    }
    common::live::report_cleanup(TEST, &left);
    let failed = match outcome {
        Ok(failed) => failed,
        Err(e) => std::panic::resume_unwind(e),
    };
    assert!(left.is_empty(), "cleanup failed: {left:?}");
    assert!(
        failed.is_empty(),
        "{} assumptions did not hold:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

/// The twin of `live_edgecenter_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2): the
/// same items against the mock, without the name servers and without request spacing. Every item
/// holds, and after the cleanup no rrset is left under the labels.
#[tokio::test]
async fn edgecenter_assumptions_steps_hold_against_the_mock() {
    let mock = EdgeCenterMock::start(Seed::standard()).await;
    let failed = edgecenter_twin(&mock).await;
    assert!(failed.is_empty(), "{failed:#?}");
}

/// Under the mock, an API refusal of a set the live run takes as an observation (here the MX
/// whose target is the zone itself) is FAILED: the observation path is the live run's alone.
#[tokio::test]
async fn edgecenter_assumptions_twin_fails_on_a_refusal_the_live_run_observes() {
    let mock = EdgeCenterMock::start(Seed::standard()).await;
    mock.faults().push(
        zonewright_mock::Fault::on("POST", "**")
            .when(|r| r.path.contains("mx-apex"))
            .always()
            .respond(400, r#"{"error":"rrset is not valid"}"#),
    );
    let failed = edgecenter_twin(&mock).await;
    assert!(
        failed.iter().any(|f| f.contains("mx-apex")),
        "the refusal is not FAILED: {failed:#?}"
    );
}

/// Runs the items of the assumptions test against `mock` with two clients of different
/// contexts, deletes what they created, checks that nothing is left under the labels, and
/// returns the items that failed.
async fn edgecenter_twin(mock: &EdgeCenterMock) -> Vec<String> {
    // The provider's own SOA and NS rrsets at the apex, which the first item reads.
    mock.control().insert_rrset(
        "example.org",
        "example.org",
        "SOA",
        3600,
        &[serde_json::json!([
            "ns1.example.net",
            "hostmaster.example.org",
            1,
            7200,
            3600,
            1_209_600,
            300
        ])],
    );
    mock.control().insert_rrset(
        "example.org",
        "example.org",
        "NS",
        3600,
        &[
            serde_json::json!(["ns1.example.net"]),
            serde_json::json!(["ns2.example.net"]),
        ],
    );
    let build = || {
        Arc::new(
            AnyProvider::from_json(
                ID,
                &serde_json::json!({ "base_url": mock.base_url(), "min_request_interval_ms": 0 })
                    .to_string(),
                &SecretString::from(
                    serde_json::json!({ "api_token": "test-only-token" }).to_string(),
                ),
                // A context each, as two processes would have: the clients share no name
                // locks, so the items of two clients at once race as in the live run.
                &common::context(),
            )
            .unwrap(),
        )
    };
    let client = build();
    let zone = dn("example.org");
    let plan = Plan::new(&zone, "zwlive");
    let failed = assumptions_steps(
        plan.clone(),
        client.clone(),
        build(),
        Requests::Mock(mock.log().clone()),
        false,
    )
    .await;
    mock.faults().clear();
    for (name, rtype) in plan.created() {
        client
            .delete_rrset(&zone, &name, rtype, Expect::Any)
            .await
            .unwrap();
    }
    let labels = [
        plan.base.clone(),
        plan.experiment[0].name().parent().unwrap(),
    ];
    let left: Vec<String> = mock
        .control()
        .rrsets()
        .into_iter()
        .map(|r| r.name)
        .filter(|name| labels.iter().any(|label| dn(name).is_within(label)))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    failed
}

/// The apex test in the throwaway zone the maintainer names in
/// `ZONEWRIGHT_LIVE_EDGECENTER_APEX_ZONE` (`common::live::apex`): refused when it equals, contains
/// or lies within the zone of the series, or when the public DNS delegates it; the steps of
/// `common::apex::apex_steps`; everything they changed put back afterwards, also when the body
/// failed. The SOA fields MNAME (which the account's plan decides: a refusal is recorded, not a
/// failure), the serial, REFRESH, RETRY, EXPIRE and MINIMUM; RNAME, the TTL and the apex NS rrset
/// are refused before any request (NOT APPLICABLE). No throwaway zone at EdgeCenter is known yet
/// (creation documented, ownership and payment not stated), and no run exists: about 25 requests,
/// spaced by 250 ms, under a minute (an estimate). NOT COVERED: the SOA as the name servers serve
/// it.
///
/// After a rate refusal nothing more is sent, the cleanup included (`TESTING_PROVIDERS.md`, section
/// 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_edgecenter_apex() {
    common::live::apex(ProviderId::EdgeCenter).await;
}
