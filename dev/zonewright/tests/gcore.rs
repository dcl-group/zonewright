//! Tests of the Gcore client (`gcore`) against its mock. The cases it shares with the other
//! client of the same API are in `common/gcore_shared.rs`; this file runs them for Gcore under
//! the test names `tests/conformance.rs` looks for, and holds the cases of its own.
#![cfg(feature = "gcore")]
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
use zonewright::providers::gcore::{Gcore, GcoreConfig, GcoreCredentials};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome,
    SoaField, SoaFields, TargetName, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::gcore::{Control, GcoreMock, Seed};

use common::dn;
use common::gcore_shared;
use common::live::Dns;

/// Gcore for the shared cases.
struct Family;

impl gcore_shared::Family for Family {
    type Mock = GcoreMock;
    type Client = Gcore;
    const ID: ProviderId = ProviderId::Gcore;
    const LIVE: &'static str = "ZONEWRIGHT_LIVE_GCORE";
    const DEFAULT_URL: &'static str = "https://api.gcore.com/dns";
    const SELECTION: &'static str = "pickers";
    const ZONE_WRAPPED: bool = false;
    const GCORE_OBSERVED: bool = true;
    const TXT_ESCAPED: bool = true;

    async fn start(seed: Seed) -> GcoreMock {
        GcoreMock::start(seed).await
    }

    fn control(mock: &GcoreMock) -> &Control {
        mock.control()
    }

    fn base_url(mock: &GcoreMock) -> String {
        mock.base_url()
    }

    fn client(base_url: String, token: &str, ctx: &Context) -> Gcore {
        let mut config = GcoreConfig::default();
        config.base_url = base_url;
        Gcore::new(
            config,
            GcoreCredentials::new(SecretString::from(token.to_owned())),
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

assert_not_impl!(Gcore: std::fmt::Display, serde::Serialize);
assert_not_impl!(GcoreCredentials: std::fmt::Display, serde::Serialize);

// ---- The shared cases --------------------------------------------------------------------------

#[tokio::test]
async fn gcore_secret_echo() {
    gcore_shared::secret_echo::<Family>().await;
}

#[tokio::test(flavor = "current_thread")]
async fn gcore_no_secret_in_logs() {
    gcore_shared::no_secret_in_logs::<Family>().await;
}

#[tokio::test]
async fn gcore_token_is_sent_as_apikey() {
    gcore_shared::token_is_sent_as_apikey::<Family>().await;
}

#[tokio::test]
async fn gcore_name_outside_zone_sends_nothing() {
    gcore_shared::name_outside_zone_sends_nothing::<Family>().await;
}

#[tokio::test]
async fn gcore_invalid_input_sends_nothing() {
    gcore_shared::invalid_input_sends_nothing::<Family>().await;
}

#[tokio::test]
async fn gcore_add_is_idempotent() {
    gcore_shared::add_is_idempotent::<Family>().await;
}

#[tokio::test]
async fn gcore_never_removes_foreign_value() {
    gcore_shared::never_removes_foreign_value::<Family>().await;
}

#[tokio::test]
async fn gcore_remove_last_value_deletes_rrset() {
    gcore_shared::remove_last_value_deletes_rrset::<Family>().await;
}

#[tokio::test]
async fn gcore_remove_is_idempotent() {
    gcore_shared::remove_is_idempotent::<Family>().await;
}

#[tokio::test]
async fn gcore_concurrent_adds_are_serialized() {
    gcore_shared::concurrent_adds_are_serialized::<Family>().await;
}

#[tokio::test]
async fn gcore_writes_are_sent_once() {
    gcore_shared::writes_are_sent_once::<Family>().await;
}

#[tokio::test]
async fn gcore_delete_not_found_reads_again() {
    gcore_shared::delete_not_found_reads_again::<Family>().await;
}

#[tokio::test]
async fn gcore_failed_expectation_is_precondition_failed() {
    gcore_shared::failed_expectation_is_precondition_failed::<Family>().await;
}

#[tokio::test(flavor = "current_thread")]
async fn gcore_listing_reports_skipped_sets() {
    gcore_shared::listing_reports_skipped_sets::<Family>().await;
}

#[tokio::test]
async fn gcore_request_shapes() {
    gcore_shared::request_shapes::<Family>().await;
}

#[tokio::test]
async fn gcore_add_enables_disabled_same_value() {
    gcore_shared::add_enables_disabled_same_value::<Family>().await;
}

#[tokio::test]
async fn gcore_dynamic_rrsets_are_not_written() {
    gcore_shared::dynamic_rrsets_are_not_written::<Family>().await;
}

#[tokio::test]
async fn gcore_txt_dialect() {
    gcore_shared::txt_dialect::<Family>().await;
}

#[tokio::test]
async fn gcore_unknown_write_outcome_is_settled_by_a_read() {
    gcore_shared::unknown_write_outcome_is_settled_by_a_read::<Family>().await;
}

#[tokio::test]
async fn gcore_create_race_is_conflict() {
    gcore_shared::create_race_is_conflict::<Family>().await;
}

#[tokio::test]
async fn gcore_replacement_of_a_vanished_rrset_is_conflict() {
    gcore_shared::replacement_of_a_vanished_rrset_is_conflict::<Family>().await;
}

#[tokio::test]
async fn gcore_check_reports_zones() {
    gcore_shared::check_reports_zones::<Family>().await;
}

#[tokio::test]
async fn gcore_list_zones_reads_every_page() {
    gcore_shared::list_zones_reads_every_page::<Family>().await;
}

#[tokio::test]
async fn gcore_listing_reads_every_page() {
    gcore_shared::listing_reads_every_page::<Family>().await;
}

#[tokio::test]
async fn gcore_listing_ends_under_every_paging_reading() {
    gcore_shared::listing_ends_under_every_paging_reading::<Family>().await;
}

#[tokio::test]
async fn gcore_single_rrset_answer_may_omit_name_and_type() {
    gcore_shared::single_rrset_answer_may_omit_name_and_type::<Family>().await;
}

#[tokio::test]
async fn gcore_zone_not_found() {
    gcore_shared::zone_not_found::<Family>().await;
}

#[tokio::test]
async fn gcore_rate_limit() {
    gcore_shared::rate_limit::<Family>().await;
}

#[tokio::test]
async fn gcore_server_errors_are_retried_then_transient() {
    gcore_shared::server_errors_are_retried_then_transient::<Family>().await;
}

#[tokio::test]
async fn gcore_refusals_are_classified() {
    gcore_shared::refusals_are_classified::<Family>().await;
}

#[tokio::test]
async fn gcore_from_json_builds_the_client() {
    gcore_shared::from_json_builds_the_client::<Family>().await;
}

#[test]
fn gcore_config_errors_name_no_value() {
    gcore_shared::config_errors_name_no_value::<Family>();
}

#[tokio::test]
async fn gcore_record_round_trips() {
    gcore_shared::record_round_trips::<Family>().await;
}

#[tokio::test]
async fn gcore_reads_provider_spellings() {
    gcore_shared::reads_provider_spellings::<Family>().await;
}

#[tokio::test]
async fn gcore_escapes_and_non_canonical_data() {
    gcore_shared::escapes_and_non_canonical_data::<Family>().await;
}

#[tokio::test]
async fn gcore_protected_sets_send_nothing() {
    gcore_shared::protected_sets_send_nothing::<Family>().await;
}

#[tokio::test]
async fn gcore_record_ttl_bounds() {
    gcore_shared::record_ttl_bounds::<Family>().await;
}

#[tokio::test]
async fn gcore_concurrent_sets_are_serialized() {
    gcore_shared::concurrent_sets_are_serialized::<Family>().await;
}

// ---- Gcore's own cases -------------------------------------------------------------------------

// ---- The SOA and the apex NS rrset (observed against the live API on 2026-12-09) ---------------

/// The zone's settings path, for the request log and faults.
const ZONE_PATH: &str = "/dns/v2/zones/example.org";

/// The client, the mock with the zone `example.org` as a new Gcore zone is (its SOA settings,
/// and the NS rrset at its apex).
async fn soa_setup() -> (GcoreMock, Gcore) {
    use common::gcore_shared::Family as _;
    let mock = GcoreMock::start(Seed::standard()).await;
    gcore_shared::insert_gcore_apex_ns::<Family>(&mock);
    let client = Family::client(mock.base_url(), "test-only-token", &common::context());
    mock.log().clear();
    (mock, client)
}

/// Requests of the zone's settings the mock received: (reads, writes).
fn zone_requests(mock: &GcoreMock) -> (usize, usize) {
    let log = mock.log();
    (
        log.count(Some("GET"), ZONE_PATH),
        log.count(Some("PUT"), ZONE_PATH),
    )
}

fn secs(n: u32) -> Option<RrsetTtl> {
    Some(RrsetTtl::from_secs(n).unwrap())
}

/// The fields of a new zone, as observed on 2026-12-09, but the serial (the Unix time).
fn new_zone_fields(serial: Option<u32>) -> SoaFields {
    SoaFields {
        mname: Some(TargetName::parse("ns1.gcorelabs.net.").unwrap()),
        rname: Some(TargetName::parse("hostmaster.example.net.").unwrap()),
        serial,
        refresh: Some(5400),
        retry: Some(3600),
        expire: Some(1_209_600),
        minimum: Some(300),
        ttl: secs(300),
    }
}

/// `get_soa` reads the zone's settings once: MNAME, RNAME from the e-mail `contact`, the serial,
/// the timers, and the TTL, which is `nx_ttl` (observed on 2026-12-09); the mock serves the
/// same SOA, at the TTL `nx_ttl`. A missing zone is `ZoneNotFound`; a `contact` of a form whose
/// serving was not observed is no RNAME.
#[tokio::test]
async fn gcore_get_soa() {
    let (mock, client) = soa_setup().await;
    let read = client.get_soa(&dn("example.org")).await.unwrap();
    assert!(read.serial.is_some());
    assert_eq!(read, new_zone_fields(read.serial));
    assert_eq!(zone_requests(&mock), (1, 0));
    assert_eq!(mock.log().len(), 1);
    use zonewright_mock::changes::ChangeSource as _;
    let published = mock.published();
    let soa = published
        .rrsets
        .iter()
        .find(|change| change.rtype == "SOA")
        .and_then(|change| change.rrset.clone())
        .unwrap();
    assert_eq!(soa.ttl, Some(300));
    assert_eq!(
        soa.values,
        [format!(
            "ns1.gcorelabs.net. hostmaster.example.net. {} 5400 3600 1209600 300",
            read.serial.unwrap()
        )]
    );

    let e = client.get_soa(&dn("missing.example")).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");

    // A `contact` in the name form (which the API's validation takes, observed on 2026-12-09,
    // but whose serving was not observed) and one with a dot in the local part.
    for contact in ["hostmaster.example.net", "first.last@example.net"] {
        let zone = serde_json::json!({
            "name": "example.org", "enabled": true, "primary_server": "ns1.gcorelabs.net",
            "contact": contact, "serial": 7, "refresh": 5400, "retry": 3600,
            "expiry": 1_209_600, "nx_ttl": 300
        });
        mock.faults()
            .push(Fault::on("GET", ZONE_PATH).respond(200, zone.to_string()));
        let read = client.get_soa(&dn("example.org")).await.unwrap();
        assert_eq!(read.rname, None, "{contact}");
        assert_eq!(read.minimum, Some(300), "{contact}");
    }
}

/// REFRESH, RETRY and EXPIRE are changed one at a time, MINIMUM and the TTL together; each is
/// read back, nothing else moves but the provider's serial, and a repeat is `Unchanged` with
/// one read and no write. The `PUT` carries every member as read (Gcore resets one left out),
/// never the serial; a disabled zone stays disabled.
#[tokio::test]
async fn gcore_update_soa_fields() {
    let (mock, client) = soa_setup().await;
    let zone = dn("example.org");
    mock.control().set_zone_enabled("example.org", false);
    let updates = [
        SoaFields {
            refresh: Some(9000),
            ..SoaFields::default()
        },
        SoaFields {
            retry: Some(4200),
            ..SoaFields::default()
        },
        SoaFields {
            expire: Some(1_296_000),
            ..SoaFields::default()
        },
        SoaFields {
            minimum: Some(600),
            ttl: secs(600),
            ..SoaFields::default()
        },
        SoaFields {
            minimum: Some(3600),
            ttl: secs(3600),
            refresh: Some(7200),
            ..SoaFields::default()
        },
    ];
    for update in updates {
        let read = client.get_soa(&zone).await.unwrap();
        mock.log().clear();
        assert_eq!(
            client.update_soa(&zone, &update).await.unwrap(),
            SetOutcome::Replaced,
            "{update:?}"
        );
        assert_eq!(zone_requests(&mock), (2, 1), "{update:?}");
        let put = mock.log().matching(Some("PUT"), ZONE_PATH).remove(0);
        let body = put.body_json().unwrap();
        let mut expected = SoaFields {
            refresh: update.refresh.or(read.refresh),
            retry: update.retry.or(read.retry),
            expire: update.expire.or(read.expire),
            minimum: update.minimum.or(read.minimum),
            ttl: update.ttl.or(read.ttl),
            ..read.clone()
        };
        assert_eq!(
            body,
            serde_json::json!({
                "name": "example.org", "enabled": false, "meta": {},
                "contact": "hostmaster@example.net", "primary_server": "ns1.gcorelabs.net",
                "refresh": expected.refresh, "retry": expected.retry,
                "expiry": expected.expire, "nx_ttl": expected.minimum
            }),
            "{update:?}"
        );
        let after = client.get_soa(&zone).await.unwrap();
        // The serial is the provider's (the Unix time of the write).
        expected.serial = after.serial;
        assert_eq!(after, expected, "{update:?}");
        mock.log().clear();
        assert_eq!(
            client.update_soa(&zone, &update).await.unwrap(),
            SetOutcome::Unchanged,
            "{update:?}"
        );
        assert_eq!(zone_requests(&mock), (1, 0), "{update:?}");
    }
    let soa = mock.control().soa("example.org").unwrap();
    assert_eq!(
        (soa.refresh, soa.retry, soa.expire, soa.minimum),
        (7200, 4200, 1_296_000, 3600)
    );
    assert!(!mock.control().zones()[0].enabled);
}

/// Refused before any request: MNAME, RNAME and the serial (not offered); MINIMUM or the TTL
/// alone, the two with different values, or outside 1 to 3600; a REFRESH of 0 (which the
/// provider replaces by its default, observed on 2026-12-09); an empty update. A refusal of the
/// write is `Rejected` with the provider's message, a `404` is `ZoneNotFound`, and a failed
/// write is sent once.
#[tokio::test]
async fn gcore_update_soa_refusals() {
    let (mock, client) = soa_setup().await;
    let zone = dn("example.org");
    for (update, field) in [
        (
            SoaFields {
                mname: Some(TargetName::parse("ns-zw.example.org.").unwrap()),
                ..SoaFields::default()
            },
            SoaField::Mname,
        ),
        (
            SoaFields {
                rname: Some(TargetName::parse("hostmaster.example.org.").unwrap()),
                ..SoaFields::default()
            },
            SoaField::Rname,
        ),
        (
            SoaFields {
                serial: Some(u32::MAX),
                ..SoaFields::default()
            },
            SoaField::Serial,
        ),
    ] {
        let e = client.update_soa(&zone, &update).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
        assert_eq!(
            e.unsupported_part(),
            Some(zonewright::OperationPart::SoaField(field))
        );
    }
    for update in [
        SoaFields::default(),
        SoaFields {
            minimum: Some(600),
            ..SoaFields::default()
        },
        SoaFields {
            ttl: secs(600),
            ..SoaFields::default()
        },
        SoaFields {
            minimum: Some(600),
            ttl: secs(900),
            ..SoaFields::default()
        },
        SoaFields {
            minimum: Some(3601),
            ttl: secs(3601),
            ..SoaFields::default()
        },
        SoaFields {
            minimum: Some(0),
            ttl: Some(RrsetTtl::ProviderDefault),
            ..SoaFields::default()
        },
        SoaFields {
            refresh: Some(0),
            ..SoaFields::default()
        },
    ] {
        let e = client.update_soa(&zone, &update).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{update:?}: {e:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());

    let update = SoaFields {
        refresh: Some(7200),
        ..SoaFields::default()
    };
    // The observed form of a validation refusal.
    mock.faults().push(Fault::on("PUT", ZONE_PATH).respond(
        400,
        r#"{"exception":"validation_error","message":"validation error","error":"refresh is out of range","validation":[{"field":"refresh","message":"refresh is out of range"}]}"#,
    ));
    let e = client.update_soa(&zone, &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.to_string().contains("refresh is out of range"), "{e}");
    mock.faults()
        .push(Fault::on("PUT", ZONE_PATH).respond(404, r#"{"error":"zone is not found"}"#));
    let e = client.update_soa(&zone, &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");
    mock.log().clear();
    mock.faults()
        .push(Fault::on("PUT", ZONE_PATH).respond(500, r#"{"error":"internal"}"#));
    let e = client.update_soa(&zone, &update).await.unwrap_err();
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(zone_requests(&mock).1, 1, "a write is sent once");
    assert_eq!(mock.control().soa("example.org").unwrap().refresh, 5400);
}

/// A write answered `200` that the provider did not apply (as Gcore answered a REFRESH of 0 and
/// kept its default, observed on 2026-12-09) is found by the read after the write: `Rejected`,
/// `maybe_applied`. A read after the write that fails says `maybe_applied` too.
#[tokio::test]
async fn gcore_update_soa_read_back() {
    let (mock, client) = soa_setup().await;
    let zone = dn("example.org");
    let update = SoaFields {
        retry: Some(4200),
        ..SoaFields::default()
    };
    mock.faults()
        .push(Fault::on("PUT", ZONE_PATH).respond(200, "{}"));
    let e = client.update_soa(&zone, &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(zone_requests(&mock), (2, 1));
    assert_eq!(mock.control().soa("example.org").unwrap().retry, 3600);
    mock.faults().push(
        Fault::on("GET", ZONE_PATH)
            .skip(1)
            .respond(400, r#"{"error":"try later"}"#),
    );
    let e = client.update_soa(&zone, &update).await.unwrap_err();
    assert!(e.maybe_applied(), "{e:?}");
}

/// The apex NS rrset is replaced by one `PUT` under `Expect::Matches`, with another name server
/// added and with a set without the provider's own (both taken as observed on 2026-12-09), and
/// put back; `Any`, `Absent` and a delete are `InvalidInput` before any request.
#[tokio::test]
async fn gcore_apex_ns_replace() {
    let (mock, client) = soa_setup().await;
    let zone = dn("example.org");
    let original = client
        .get_rrset(&zone, &zone, RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    let ns = |targets: &[&str]| {
        RrSet::new(
            zone.clone(),
            RecordType::NS,
            secs(3600),
            targets
                .iter()
                .map(|t| RecordData::parse(RecordType::NS, t).unwrap()),
        )
        .unwrap()
    };
    let wider = ns(&[
        "ns1.gcorelabs.net.",
        "ns2.gcdn.services.",
        "ns-zw.example.net.",
    ]);
    let alone = ns(&["ns-zw.example.net."]);
    mock.log().clear();
    for refused in [
        client.set_rrset(&zone, &wider, Expect::Any).await,
        client.set_rrset(&zone, &wider, Expect::Absent).await,
    ] {
        assert_eq!(refused.unwrap_err().kind(), ErrorKind::InvalidInput);
    }
    let e = client
        .delete_rrset(&zone, &zone, RecordType::NS, Expect::Matches(&original))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());

    let mut read = original.clone();
    for set in [&wider, &alone, &original] {
        mock.log().clear();
        let outcome = client
            .set_rrset(&zone, set, Expect::Matches(&read))
            .await
            .unwrap();
        assert_eq!(outcome, SetOutcome::Replaced, "{set:?}");
        let put = mock
            .log()
            .matching(Some("PUT"), "/dns/v2/zones/example.org/example.org/NS");
        assert_eq!(put.len(), 1, "{:?}", mock.log().entries());
        read = client
            .get_rrset(&zone, &zone, RecordType::NS)
            .await
            .unwrap()
            .unwrap();
        assert!(read.same_records(set), "{read:?}");
        assert_eq!(
            client
                .set_rrset(&zone, set, Expect::Matches(&read))
                .await
                .unwrap(),
            SetOutcome::Unchanged
        );
    }
    let contents: Vec<_> = mock
        .control()
        .contents("example.org", "NS")
        .into_iter()
        .map(|(content, _)| content)
        .collect();
    assert_eq!(
        contents,
        [
            serde_json::json!(["ns1.gcorelabs.net"]),
            serde_json::json!(["ns2.gcdn.services"])
        ]
    );
}

/// The steps of `live_gcore_apex` against the mock (`common::apex::twin`), and the restore of
/// the live test after a body that stopped half-way.
#[tokio::test]
async fn gcore_apex_steps_hold_against_the_mock() {
    gcore_shared::apex_steps_hold_against_the_mock::<Family>().await;
}

/// SOA is not a type of the Gcore client: observed against the live API of Gcore on 2026-12-07
/// (`live_gcore_assumptions`), a read of the apex SOA was answered `404` and the listing held
/// none. A read of it is `UnsupportedRecordType` before any request.
#[tokio::test]
async fn gcore_soa_is_not_offered() {
    use common::gcore_shared::Family as _;
    let mock = GcoreMock::start(Seed::standard()).await;
    let client = Family::client(mock.base_url(), "test-only-token", &common::context());
    let zone = dn("example.org");
    let e = client
        .get_rrset(&zone, &zone, RecordType::SOA)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{e:?}");
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

#[tokio::test]
async fn gcore_txt_forms() {
    gcore_shared::gcore_txt_forms::<Family>().await;
}

#[tokio::test]
async fn gcore_listed_strings_read_as_served() {
    gcore_shared::gcore_listed_strings_read_as_served::<Family>().await;
}

// ---- Live (design section 12.5, TESTING_PROVIDERS.md; run only by the maintainer) --------------
//
// The five tests of the standard, by their fixed names, and two of Gcore's own: the listing of
// more than one page (`live_gcore_paging`, probe P5) and the rate of reads (`live_gcore_rate_probe`,
// probe P6), which the code shared with EdgeCenter holds. Every TTL a test writes with is at least
// 120, the minimum of the Free plan, except the one probe of the client's own minimum (1), which a
// Free plan refuses before anything is written.

/// The provider of the live tests.
const ID: ProviderId = ProviderId::Gcore;

/// The TTL the live tests write sets with: the smallest the Free plan takes (observed against the
/// live API of Gcore on 2026-12-05 and 2026-12-07: below 120 the API answers `400`, "You can not
/// use ttl values less than 120s on the Free plan."). A changed or deleted set can be served
/// from caches for the TTL it had, so the smallest is used.
const LIVE_TTL: u32 = 120;

/// The TTL the changes of the TTL alone ask for.
const LIVE_RAISED_TTL: u32 = 180;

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

/// A generated label below the zone: `<prefix>-<16 hex digits>`.
fn live_base(zone: &DomainName) -> DomainName {
    let prefix = common::live::env("ZONEWRIGHT_LIVE_GCORE_PREFIX");
    zone.prepend(&format!("{prefix}-{:016x}", common::live::random_u64()))
        .unwrap()
}

/// Method and status of every request attempt since `mark`, for the record of a live run.
fn live_sent(mark: usize) -> String {
    let sent: Vec<String> = common::live::log()
        .since(mark)
        .iter()
        .map(|s| match s.status {
            Some(status) => format!("{} {status}", s.method),
            None => format!("{} no answer", s.method),
        })
        .collect();
    format!("[{}]", sent.join(", "))
}

/// `common::live::dns` with `Dns::Exact`, as a result instead of a panic, so that a test which
/// collects its findings goes on after a name the servers do not serve as expected. The helper
/// prints each server's last answer itself.
async fn live_served(
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    expected: Vec<RecordData>,
) -> bool {
    let (zone, name) = (zone.clone(), name.clone());
    tokio::spawn(async move {
        common::live::dns(ID, &zone, &name, rtype, Dns::Exact(expected)).await;
    })
    .await
    .is_ok()
}

/// Prints that the name servers are not asked for a delegation, which they answer with a
/// referral and not with the set (TESTING_PROVIDERS.md, section 3).
fn live_delegation_skipped(name: &DomainName) {
    eprintln!("live: dns: SKIPPED for {name} NS (a delegation is answered with a referral)");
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
            eprintln!("live: observe: {name} {rtype}: the name servers were not asked: {e:?}")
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

/// The connection check and the listings; writes nothing (`common::live::read_only`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_gcore_read_only() {
    common::live::read_only(ID).await;
}

/// The steps of `live_gcore_read_only` against the mock, `get_soa` among them (the zone's
/// settings): no write.
#[tokio::test]
async fn gcore_read_only_holds_against_the_mock() {
    use common::gcore_shared::Family as _;
    let mock = GcoreMock::start(Seed::standard()).await;
    let client = Family::client(mock.base_url(), "test-only-token", &common::context());
    let log = mock.log().clone();
    common::live::read_only_at(&client, &dn("example.org"), move || log.len()).await;
    let entries = mock.log().entries();
    assert!(
        entries.iter().all(|entry| entry.method.as_str() == "GET"),
        "{entries:?}"
    );
}

/// Two TXT values under `_zw-live-<random>` with the value operations, every outcome, and the
/// name servers after the adds and after the last removal (the code shared with EdgeCenter).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_gcore_add_and_remove() {
    gcore_shared::live_add_and_remove::<Family>().await;
}

/// A record-level round trip on an A rrset at `<prefix>-<random>`: create with TTL 120 and two
/// records, read, list, the name servers; a replacement that keeps one record and loses one
/// (the TTL kept), an unchanged repeat, the name servers; a change of the TTL alone to 180, read
/// back with the records as they were, the name servers; delete, a read at once, the name
/// servers. About 20 requests and 4 waits at the name servers (seconds each, at most 360 s).
/// The cleanup deletes that rrset, the only one the test wrote, also when the body failed.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_gcore_record_round_trip() {
    const TEST: &str = "record_round_trip";
    let (client, zone) = common::live::client(ID);
    let name = live_base(&zone);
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
    let third = second
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(LIVE_RAISED_TTL).unwrap()));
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
                    || { client.set_rrset(&zone, &first, Expect::Absent) }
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
                    || { client.set_rrset(&zone, &second, Expect::Matches(&first)) }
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
            common::live::stop_if_rate_refused(TEST);
            assert_eq!(
                client.set_rrset(&zone, &second, Expect::Any).await.unwrap(),
                SetOutcome::Unchanged
            );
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
                    || { client.set_rrset(&zone, &third, Expect::Matches(&second)) }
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
                    || {
                        client.delete_rrset(&zone, &name, RecordType::A, Expect::Matches(&third))
                    }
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

/// The probes of the standard (`common::live::probes`), with the name servers asked after every
/// write and every delete. Under `<prefix>-<random>`:
///
/// - `check` of a zone the account does not hold (`zw-live-<random>.invalid`) reports it as not
///   found, and a read in it finds nothing; the statuses are printed;
/// - an AAAA set is created, read back equal and served; an NS set (a delegation to a name
///   outside the zone) is created and read back, and its name-server check is skipped with a
///   printed line;
/// - A sets with the smallest TTL the client accepts (1), with the plan's minimum (120) and with
///   the largest (2147483647): each is printed as written or refused; a refusal must be
///   `Rejected` or `InvalidInput` (the Free plan refuses 1, observed on 2026-12-05 and
///   2026-12-07), the set with 120 must be created and read back with 120, and every set created
///   is served;
/// - every set created is deleted, a read at once finds nothing, and the name servers no longer
///   serve it.
///
/// About 30 requests and up to 8 waits at the name servers. Everything it created is deleted
/// afterwards by name and type, also when a step failed.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_gcore_probes() {
    const TEST: &str = "probes";
    let (client, zone) = common::live::client(ID);
    let base = live_base(&zone);
    let owner = |label: &str| base.prepend(label).unwrap();
    let typed = vec![
        live_set(
            &owner("v6"),
            RecordType::AAAA,
            Some(LIVE_TTL),
            &["2001:db8::10".to_owned()],
        ),
        live_set(
            &owner("sub"),
            RecordType::NS,
            Some(LIVE_TTL),
            &["ns.zw-live.example.net.".to_owned()],
        ),
    ];
    let ttls = [
        (owner("ttl-min"), 1_u32),
        (owner("ttl-plan"), LIVE_TTL),
        (owner("ttl-max"), 2_147_483_647),
    ];
    let mut created: Vec<(DomainName, RecordType)> = typed
        .iter()
        .map(|s| (s.name().clone(), s.rtype()))
        .collect();
    created.extend(ttls.iter().map(|(name, _)| (name.clone(), RecordType::A)));
    common::live::announce(
        TEST,
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
    );
    let body = {
        let (client, zone) = (client.clone(), zone.clone());
        tokio::spawn(async move {
            let log = common::live::log();
            let missing = dn(&format!(
                "zw-live-{:016x}.invalid",
                common::live::random_u64()
            ));
            let mark = log.mark();
            let report = client.check([&missing]).await.unwrap();
            eprintln!(
                "live: {TEST}: check of a zone the account does not hold: found={} detail={:?}, \
                 sent {}",
                report.zones[0].found,
                report.zones[0].detail,
                live_sent(mark)
            );
            assert!(!report.zones[0].found, "{report:?}");
            let mark = log.mark();
            let read = client.get_rrset(&missing, &missing, RecordType::A).await;
            eprintln!(
                "live: {TEST}: read in a zone the account does not hold: {read:?}, sent {}",
                live_sent(mark)
            );
            assert!(
                matches!(&read, Err(e) if e.kind() == ErrorKind::ZoneNotFound),
                "{read:?}"
            );
            let mut written: Vec<RrSet> = Vec::new();
            for set in &typed {
                let (name, rtype) = (set.name(), set.rtype());
                let mark = log.mark();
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
                    "live: {TEST}: create {name} {rtype}: {outcome:?}, sent {}",
                    live_sent(mark)
                );
                assert_eq!(outcome.unwrap(), SetOutcome::Created);
                written.push(set.clone());
                let read = client.get_rrset(&zone, name, rtype).await.unwrap();
                eprintln!("live: {TEST}: {rtype} reads back as {read:?}");
                assert_eq!(read.as_ref(), Some(set));
                if rtype == RecordType::NS {
                    live_delegation_skipped(name);
                } else {
                    common::live::dns(ID, &zone, name, rtype, Dns::Exact(set.records().to_vec()))
                        .await;
                }
            }
            for (name, secs) in &ttls {
                let set = live_set(name, RecordType::A, Some(*secs), &["192.0.2.30".to_owned()]);
                let mark = log.mark();
                let outcome = common::live::settle_set(
                    TEST,
                    "create",
                    &client,
                    &zone,
                    &set,
                    SetOutcome::Created,
                    || client.set_rrset(&zone, &set, Expect::Absent),
                )
                .await;
                eprintln!(
                    "live: {TEST}: a create with TTL {secs} gave {outcome:?}, sent {}",
                    live_sent(mark)
                );
                match outcome {
                    Ok(SetOutcome::Created) => {
                        written.push(set.clone());
                        let read = client.get_rrset(&zone, name, RecordType::A).await.unwrap();
                        eprintln!(
                            "live: {TEST}: written with TTL {secs}, read back with TTL {:?}",
                            read.as_ref().map(RrSet::ttl)
                        );
                        assert!(
                            matches!(&read, Some(read) if read.same_records(&set)),
                            "{read:?}"
                        );
                        if *secs == LIVE_TTL {
                            assert_eq!(read.and_then(|r| r.ttl()), set.ttl());
                        }
                        common::live::dns(
                            ID,
                            &zone,
                            name,
                            RecordType::A,
                            Dns::Exact(set.records().to_vec()),
                        )
                        .await;
                    }
                    Ok(other) => panic!("unexpected outcome {other:?}"),
                    Err(e) => {
                        assert_ne!(*secs, LIVE_TTL, "the plan's minimum was refused: {e:?}");
                        assert!(
                            matches!(e.kind(), ErrorKind::InvalidInput | ErrorKind::Rejected),
                            "{e:?}"
                        );
                    }
                }
            }
            for set in &written {
                let (name, rtype) = (set.name(), set.rtype());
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
                eprintln!("live: {TEST}: delete {name} {rtype}: {outcome:?}");
                assert_eq!(outcome.unwrap(), DeleteOutcome::Deleted);
                assert_eq!(client.get_rrset(&zone, name, rtype).await.unwrap(), None);
                if rtype == RecordType::NS {
                    live_delegation_skipped(name);
                } else {
                    common::live::dns(ID, &zone, name, rtype, Dns::Exact(Vec::new())).await;
                }
            }
        })
        .await
    };
    let body = common::live::body_ended(
        TEST,
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
        body,
    );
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
    if let Err(e) = body {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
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

/// [`live_served`] when `dns` is on; otherwise the question is printed as not asked and holds.
async fn served(
    dns: bool,
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    expected: Vec<RecordData>,
) -> bool {
    if !dns {
        eprintln!("live: dns: NOT ASKED for {name} {rtype} (a run against the mock)");
        return true;
    }
    live_served(zone, name, rtype, expected).await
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

/// What a run of the assumptions writes, built once for the run and for its cleanup.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    base: DomainName,
    host: DomainName,
    sets: Vec<RrSet>,
    txt_values: Vec<Txt>,
    txt_name: DomainName,
    value_name: DomainName,
    race_value_name: DomainName,
    refused_name: DomainName,
    raced: DomainName,
    experiment: [RrSet; 2],
}

/// A generated label below `zone`: `<prefix>-<16 hex digits>`.
fn label(zone: &DomainName, prefix: &str) -> DomainName {
    zone.prepend(&format!("{prefix}-{:016x}", common::live::random_u64()))
        .unwrap()
}

impl Plan {
    /// The plan of a run in `zone` under labels that begin with `prefix`. Checks that every type
    /// the capabilities call writable has a set and that nothing is written at the zone itself.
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
        let txt_values = [
            tv("zw-live-plain"),
            tv("v=DKIM1;k=rsa;p=zw-live"),
            tv("zw-live two words"),
            tv("zw-live say \"hi\""),
            tv("zw-live back\\slash"),
            tv("zw-live-café-юникод"),
            tv("\"zw-live in quotes\""),
            tv(" zw-live edge spaces "),
            tv("zw-live  two  spaces"),
            tv("zw-live\ttab"),
            tv(&"y".repeat(300)),
            // The forms of the probe `txt2` of 2026-12-07: the empty value and control octets.
            tv(""),
            tv("zw-live\u{0}nul\u{1}soh\u{7f}del"),
        ];
        let txt_name = owner("txt");
        let value_name = owner("txt-values");
        let race_value_name = owner("txt-race");
        let refused_name = owner("refused");
        let raced = owner("race");
        let mut sets: Vec<RrSet> = vec![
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
                Some(RrsetTtl::from_secs(LIVE_TTL).unwrap()),
                txt_values.iter().map(|v| v.to_data().unwrap()),
            )
            .unwrap(),
        ];
        sets.push(
            RrSet::new(
                owner("txt-long"),
                RecordType::TXT,
                Some(RrsetTtl::from_secs(LIVE_TTL).unwrap()),
                [tv(&"z".repeat(1000)).to_data().unwrap()],
            )
            .unwrap(),
        );
        // The forms of the probes `caa` and `types` of 2026-12-07.
        sets.push(live_set(
            &owner("caa-forms"),
            RecordType::CAA,
            ttl,
            &[
                "0 issue \"ca.example.net; account=\\\"zw-live\\\"\"".to_owned(),
                "0 issue \"ca.example.net; account=a b\"".to_owned(),
                "0 issuewild \"caf\\195\\169.example\"".to_owned(),
            ],
        ));
        sets.push(live_set(
            &owner("ptr"),
            RecordType::PTR,
            ttl,
            &[host.to_string(), "host.example.net.".to_owned()],
        ));
        sets.push(live_set(
            &owner("https"),
            RecordType::HTTPS,
            ttl,
            &[
                "1 . alpn=h2".to_owned(),
                "2 svc.example.net. alpn=h2,h3".to_owned(),
            ],
        ));
        sets.push(live_set(
            &owner("svcb"),
            RecordType::SVCB,
            ttl,
            &[format!("1 {host} alpn=h2")],
        ));
        sets.push(live_set(
            &owner("svcb-alias"),
            RecordType::SVCB,
            ttl,
            &["0 svc.example.net.".to_owned()],
        ));
        sets.push(live_set(
            &owner("ds"),
            RecordType::DS,
            ttl,
            &[
                "12345 13 2 2bb183af5f22588179a53b0a98631fad1a292118bd0b6e4c3e3ac58e0f2c42b0"
                    .to_owned(),
            ],
        ));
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
        Plan {
            zone: zone.clone(),
            base,
            host,
            sets,
            txt_values: txt_values.to_vec(),
            txt_name,
            value_name,
            race_value_name,
            refused_name,
            raced,
            experiment,
        }
    }

    /// Every name and type a run may write at, for the announcement and the cleanup.
    fn created(&self) -> Vec<(DomainName, RecordType)> {
        let mut created: Vec<(DomainName, RecordType)> = self
            .sets
            .iter()
            .map(|s| (s.name().clone(), s.rtype()))
            .collect();
        created.push((self.raced.clone(), RecordType::A));
        created.push((self.refused_name.clone(), RecordType::TXT));
        created.push((self.refused_name.clone(), RecordType::CAA));
        created.push((self.refused_name.clone(), RecordType::A));
        created.push((self.refused_name.clone(), RecordType::HTTPS));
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
/// `live_gcore_assumptions` against the live API and by
/// `gcore_assumptions_steps_hold_against_the_mock` against the mock. Returns what did not hold.
/// `dns` asks the zone's name servers; without it every question is printed as not asked. The
/// documentation of the live test says what each item does.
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
    /// Name-server questions that may fail before the rest are skipped: each failed one waits
    /// for the whole propagation timeout.
    const DNS_FAILURES: usize = 2;

    let capabilities = ID.meta().capabilities;
    let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
        panic!("the client's record types are not a list");
    };
    let Plan {
        zone,
        base,
        host,
        sets,
        txt_values,
        txt_name,
        value_name,
        race_value_name,
        refused_name,
        raced,
        experiment,
    } = plan;
    let tag = base.to_string();
    let ttl = Some(LIVE_TTL);
    let owner = |labels: &str| {
        labels
            .rsplit('.')
            .fold(base.clone(), |name, label| name.prepend(label).unwrap())
    };
    // What did not meet the client's assumption; the run goes on.
    let mut failed: Vec<String> = Vec::new();
    let mut note = |ok: bool, what: String| {
        if !ok {
            eprintln!("live: {TEST}: FAILED: {what}");
            failed.push(what);
        }
        ok
    };
    let mut dns_failures = 0_usize;
    let secs = |n: u32| Some(RrsetTtl::from_secs(n).unwrap());
    let below = |name: &DomainName| {
        name == &base || name.as_str().ends_with(&format!(".{}", base.as_str()))
    };
    eprintln!("live: {TEST}: works below {tag}");

    // 1. The zone itself, read only.
    let report = client.check([&zone]).await.unwrap();
    eprintln!("live: {TEST}: check of the zone: {report:?}");
    assert!(
        report.credentials_verified && report.zones[0].found,
        "{report:?}"
    );
    // The API holds no SOA (observed on 2026-12-07: a read of it was answered `404`), so
    // SOA is not a type of the client: refused before any request.
    let mark = requests.mark();
    let soa = client.get_rrset(&zone, &zone, RecordType::SOA).await;
    eprintln!(
        "live: {TEST}: the zone's SOA is not read: the API lists none (the client \
                 answers {:?}, sent {})",
        soa.as_ref().map_err(Error::kind),
        requests.sent(mark)
    );
    note(
        matches!(&soa, Err(e) if e.kind() == ErrorKind::UnsupportedRecordType)
            && requests.since(mark).is_empty(),
        format!("a read of the zone's SOA is not refused before any request: {soa:?}"),
    );
    let apex_ns = client.get_rrset(&zone, &zone, RecordType::NS).await;
    eprintln!("live: {TEST}: the zone's NS rrset reads as {apex_ns:?}");
    if let Ok(Some(apex_ns)) = &apex_ns {
        note(
            apex_ns.records().iter().all(RecordData::is_canonical),
            "the zone's NS rrset holds non-canonical data".to_owned(),
        );
        if !served(
            dns,
            &zone,
            &zone,
            RecordType::NS,
            apex_ns.records().to_vec(),
        )
        .await
        {
            dns_failures += 1;
            note(
                false,
                "the name servers do not serve the zone's NS rrset as the API lists it".to_owned(),
            );
        }
    } else {
        note(false, "the zone's NS rrset cannot be read".to_owned());
    }

    // 2. Every set: created, read back equal and canonical, unchanged on a repeat.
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
        if !note(
            matches!(outcome, Ok(SetOutcome::Created)),
            format!("create {name} {rtype}: {outcome:?}"),
        ) {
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
        written.push(stands.clone());
        let equal = matches!(&read, Ok(Some(read)) if read.same_records(set)
                    && read.records().iter().all(RecordData::is_canonical));
        note(
            equal,
            format!("{name} {rtype} does not read back as written: {read:?}"),
        );
        if let (Some(asked), Ok(Some(read))) = (set.ttl(), &read) {
            note(
                read.ttl() == Some(asked),
                format!(
                    "{name} {rtype} written with TTL {asked:?} reads {:?}",
                    read.ttl()
                ),
            );
        }
        if !equal {
            continue;
        }
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let repeat = client.set_rrset(&zone, set, Expect::Any).await;
        eprintln!(
            "live: {TEST}: repeat {name} {rtype}: {repeat:?}, sent {}",
            requests.sent(mark)
        );
        note(
            matches!(repeat, Ok(SetOutcome::Unchanged)) && !requests.wrote(mark),
            format!("a repeat of {name} {rtype} is not unchanged: {repeat:?}"),
        );
    }
    // Two creates of one name and type by clients that do not share a lock.
    let first = live_set(&raced, RecordType::A, ttl, &["192.0.2.21".to_owned()]);
    let second = live_set(&raced, RecordType::A, ttl, &["192.0.2.22".to_owned()]);
    let mark = requests.mark();
    let (a, b) = tokio::join!(
        client.set_rrset(&zone, &first, Expect::Any),
        other.set_rrset(&zone, &second, Expect::Any),
    );
    eprintln!(
        "live: {TEST}: two creates of {raced} A at once gave {a:?} and {b:?}, sent {}",
        requests.sent(mark)
    );
    for outcome in [&a, &b] {
        note(
            matches!(outcome, Ok(SetOutcome::Created | SetOutcome::Replaced))
                || matches!(outcome, Err(e) if e.kind() == ErrorKind::Conflict),
            format!("a racing create of {raced} A: {outcome:?}"),
        );
    }
    if let Ok(Some(raced_set)) = client.get_rrset(&zone, &raced, RecordType::A).await {
        eprintln!("live: {TEST}: after the race {raced} A reads {raced_set:?}");
        written.push(raced_set);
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
            let soa_listed = listing.rrsets.iter().any(|l| l.rtype() == RecordType::SOA);
            eprintln!("live: {TEST}: the listing holds an SOA rrset: {soa_listed}");
            note(
                !soa_listed,
                "the listing holds an SOA rrset, which the client does not offer".to_owned(),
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
                note(
                    listed.contains(&set),
                    format!(
                        "{} {} is not in the listing as written, with its TTL",
                        set.name(),
                        set.rtype()
                    ),
                );
            }
            note(
                listed.len() == written.len(),
                format!(
                    "the listing holds {} rrsets under the label, {} were written",
                    listed.len(),
                    written.len()
                ),
            );
        }
        Err(e) => {
            note(false, format!("the listing failed: {e:?}"));
        }
    }

    // 4. The name servers.
    for set in &written {
        let (name, rtype) = (set.name(), set.rtype());
        if rtype == RecordType::NS {
            live_delegation_skipped(name);
            continue;
        }
        if dns_failures >= DNS_FAILURES {
            note(
                false,
                format!("{name} {rtype} was not asked at the name servers"),
            );
            continue;
        }
        if !served(dns, &zone, name, rtype, set.records().to_vec()).await {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve {name} {rtype} as written"),
            );
        }
    }

    // 5. Replacements without a TTL, each read back and asked at the name servers. A
    // replacement that held takes the place of its set in `written`.
    let txt_changed: Vec<String> = txt_values
        .iter()
        .skip(1)
        .map(|v| v.to_data().unwrap().as_str().to_owned())
        .chain(["\"zw-live-changed\"".to_owned()])
        .collect();
    let replacements = [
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
        live_set(
            &owner("mx"),
            RecordType::MX,
            None,
            &[format!("30 {host}"), "20 mx.example.net.".to_owned()],
        ),
        live_set(
            &owner("_svc._tcp"),
            RecordType::SRV,
            None,
            &[
                format!("10 20 5070 {host}"),
                "30 0 5061 sip.example.net.".to_owned(),
            ],
        ),
        live_set(&txt_name, RecordType::TXT, None, &txt_changed),
    ];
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
        note(
            ok,
            format!("the replacement of {name} {rtype} did not hold"),
        );
        if let Ok(Some(read)) = &read {
            note(
                read.ttl() == secs(LIVE_TTL),
                format!(
                    "{name} {rtype} replaced without a TTL reads {:?}, the set had \
                             {LIVE_TTL}",
                    read.ttl()
                ),
            );
        }
        if !ok {
            continue;
        }
        let now = after.clone().with_ttl(secs(LIVE_TTL));
        if let Some(slot) = written.get_mut(position) {
            *slot = now.clone();
        }
        if dns_failures < DNS_FAILURES
            && !served(dns, &zone, name, rtype, now.records().to_vec()).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve {name} {rtype} as replaced"),
            );
        }
    }

    // 6. A change of the TTL alone, on one set of every writable type.
    let mut retuned_types = Vec::new();
    for (name, rtype) in [
        (host.clone(), RecordType::A),
        (owner("v6"), RecordType::AAAA),
        (base.clone(), RecordType::CAA),
        (owner("alias-in"), RecordType::CNAME),
        (owner("mx-apex"), RecordType::MX),
        (owner("sub"), RecordType::NS),
        (owner("_apex._tcp"), RecordType::SRV),
        (txt_name.clone(), RecordType::TXT),
        (owner("ptr"), RecordType::PTR),
        (owner("https"), RecordType::HTTPS),
        (owner("svcb"), RecordType::SVCB),
        (owner("ds"), RecordType::DS),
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
        note(
            ok,
            format!("a TTL change of {name} {rtype} did not leave the set with the new TTL"),
        );
        if !ok {
            continue;
        }
        retuned_types.push(rtype);
        if let Some(slot) = written.get_mut(position) {
            *slot = retuned.clone();
        }
        if rtype == RecordType::NS {
            live_delegation_skipped(&name);
        } else if dns_failures < DNS_FAILURES
            && !served(dns, &zone, &name, rtype, retuned.records().to_vec()).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve {name} {rtype} after the TTL change"),
            );
        }
    }
    for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
        note(
            retuned_types.contains(rtype),
            format!("no TTL change of a set of type {rtype} held"),
        );
    }

    // 7. What the client refuses before any write.
    let refused_txt = |bytes: Vec<u8>| Txt::new(bytes).unwrap();
    for (what, value) in [
        (
            "a TXT value that is not UTF-8",
            refused_txt(vec![b'z', 0xff]),
        ),
        (
            "a TXT value of more than 4000 characters",
            refused_txt("z".repeat(4001).into_bytes()),
        ),
    ] {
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
        note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
                && !requests.wrote(mark),
            format!("{what} was not refused by set_rrset before a write"),
        );
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client
            .add_txt_value(&zone, &refused_name, &value, secs(LIVE_TTL))
            .await;
        eprintln!(
            "live: {TEST}: {what} through add_txt_value: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
                && !requests.wrote(mark),
            format!("{what} was not refused by add_txt_value before any request"),
        );
    }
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
            "a CAA value with a backslash",
            live_set(
                &refused_name,
                RecordType::CAA,
                ttl,
                &["0 issue \"ca\\\\example.net\"".to_owned()],
            ),
        ),
        (
            "an HTTPS parameter other than alpn",
            live_set(
                &refused_name,
                RecordType::HTTPS,
                ttl,
                &["1 . port=8443".to_owned()],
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
        note(
            matches!(&outcome, Err(e) if matches!(
                e.kind(),
                ErrorKind::InvalidInput | ErrorKind::UnsupportedRecordType
            )) && !requests.wrote(mark),
            format!("{what} was not refused before a write: {outcome:?}"),
        );
    }

    // 8. TXT value operations. A value joins the set the record level wrote and leaves.
    let txt_now = written
        .iter()
        .find(|w| w.name() == &txt_name && w.rtype() == RecordType::TXT)
        .cloned();
    if let Some(txt_now) = txt_now {
        let joined = tv("zw-live joined \"value\" \\ ü");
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
        note(
            matches!(added, Ok(AddOutcome::Appended)),
            format!("a value added to the TXT set: {added:?}"),
        );
        let mut with: Vec<RecordData> = txt_now.records().to_vec();
        with.push(joined.to_data().unwrap());
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: with the value {txt_name} TXT reads {read:?}");
        note(
            matches!(&read, Ok(Some(read)) if read.records().len() == with.len()
                        && with.iter().all(|r| read.contains(r))
                        && read.ttl() == txt_now.ttl()),
            "the TXT set does not hold its values and the added one".to_owned(),
        );
        if dns_failures < DNS_FAILURES
            && !served(dns, &zone, &txt_name, RecordType::TXT, with).await
        {
            dns_failures += 1;
            note(
                false,
                "the name servers do not serve the TXT set with the added value".to_owned(),
            );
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
        note(
            matches!(removed, Ok(RemoveOutcome::Removed)),
            format!("the value removed from the TXT set: {removed:?}"),
        );
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        note(
            matches!(&read, Ok(Some(read)) if read == &txt_now),
            format!("after the removal the TXT set reads {read:?}"),
        );
        if dns_failures < DNS_FAILURES
            && !served(
                dns,
                &zone,
                &txt_name,
                RecordType::TXT,
                txt_now.records().to_vec(),
            )
            .await
        {
            dns_failures += 1;
            note(
                false,
                "the name servers do not serve the TXT set after the removal".to_owned(),
            );
        }
    }
    // The values of step 2 through the value operations, at a name of their own.
    {
        let mut added_all = true;
        for (index, value) in txt_values.iter().enumerate() {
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
            added_all &= note(
                matches!(&added, Ok(outcome) if *outcome == expected),
                format!("add value {index} at {value_name}: {added:?}"),
            );
        }
        let data: Vec<RecordData> = txt_values.iter().map(|v| v.to_data().unwrap()).collect();
        let read = client.get_rrset(&zone, &value_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: the values at {value_name} read {read:?}");
        note(
            matches!(&read, Ok(Some(read)) if read.records().len() == data.len()
                        && data.iter().all(|d| read.contains(d))),
            format!("the values at {value_name} do not read back as added"),
        );
        if added_all
            && dns_failures < DNS_FAILURES
            && !served(dns, &zone, &value_name, RecordType::TXT, data).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve the values at {value_name}"),
            );
        }
        for (index, value) in txt_values.iter().enumerate() {
            let expected = if index + 1 == txt_values.len() {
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
            note(
                !added_all || matches!(&removed, Ok(outcome) if *outcome == expected),
                format!("remove value {index} at {value_name}: {removed:?}"),
            );
        }
        let read = client.get_rrset(&zone, &value_name, RecordType::TXT).await;
        note(
            matches!(read, Ok(None)),
            format!("after the removals {value_name} TXT reads {read:?}"),
        );
        if added_all
            && dns_failures < DNS_FAILURES
            && !served(dns, &zone, &value_name, RecordType::TXT, Vec::new()).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers still serve values at {value_name}"),
            );
        }
    }
    // Two clients of different contexts add one value at once.
    {
        let value = tv("zw-live raced \"value\"");
        let mark = requests.mark();
        let (a, b) = tokio::join!(
            client.add_txt_value(&zone, &race_value_name, &value, secs(LIVE_TTL)),
            other.add_txt_value(&zone, &race_value_name, &value, secs(LIVE_TTL)),
        );
        eprintln!(
            "live: {TEST}: two adds of one value at {race_value_name} at once gave {a:?} \
                     and {b:?}, sent {}",
            requests.sent(mark)
        );
        for outcome in [&a, &b] {
            note(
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
        note(
            matches!(&read, Ok(Some(read)) if read.records() == [data.clone()]),
            format!("after the race {race_value_name} does not hold the value once"),
        );
        if dns_failures < DNS_FAILURES
            && !served(dns, &zone, &race_value_name, RecordType::TXT, vec![data]).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve the value at {race_value_name}"),
            );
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
        note(
            matches!(removed, Ok(RemoveOutcome::RrsetDeleted)),
            format!("the raced value removed: {removed:?}"),
        );
        if dns_failures < DNS_FAILURES
            && !served(dns, &zone, &race_value_name, RecordType::TXT, Vec::new()).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers still serve the value at {race_value_name}"),
            );
        }
    }

    // 9. Deletes, and a read at once after each.
    for set in &written {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        if name == &txt_name {
            // Two clients that do not share a lock: both read the rrset, both delete
            // it, and the slower one may be answered that it is not there.
            let (a, b) = tokio::join!(
                client.delete_rrset(&zone, name, rtype, Expect::Any),
                other.delete_rrset(&zone, name, rtype, Expect::Any),
            );
            eprintln!(
                "live: {TEST}: two deletes of {name} {rtype} at once: {a:?} and {b:?}, \
                         sent {}",
                requests.sent(mark)
            );
            let done = |o: &Result<DeleteOutcome, Error>| {
                matches!(o, Ok(DeleteOutcome::Deleted | DeleteOutcome::NotPresent))
            };
            note(
                done(&a) && done(&b) && (a.is_ok() || b.is_ok()),
                format!("two deletes of {name} {rtype} at once: {a:?} and {b:?}"),
            );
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
            note(
                matches!(outcome, Ok(DeleteOutcome::Deleted)),
                format!("delete {name} {rtype}: {outcome:?}"),
            );
        }
        let read = client.get_rrset(&zone, name, rtype).await;
        note(
            matches!(read, Ok(None)),
            format!("a read at once after the delete of {name} {rtype}: {read:?}"),
        );
    }
    eprintln!("live: {TEST}: a read at once after each delete found nothing, unless noted above");
    for set in &written {
        let (name, rtype) = (set.name(), set.rtype());
        if rtype == RecordType::NS {
            live_delegation_skipped(name);
            continue;
        }
        if dns_failures >= DNS_FAILURES {
            note(
                false,
                format!("the absence of {name} {rtype} was not asked at the name servers"),
            );
            continue;
        }
        if !served(dns, &zone, name, rtype, Vec::new()).await {
            dns_failures += 1;
            note(
                false,
                format!("the name servers still serve {name} {rtype} after its delete"),
            );
        }
    }

    // 11. The experiment, under its own label: only what the API answers can fail the
    // test here.
    {
        let [asked_first, wildcard] = &experiment;
        let name = asked_first.name();
        eprintln!("live: {TEST}: experiment: {name} A asked for before it exists");
        observe(
            dns,
            &zone,
            name,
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
            note(
                matches!(outcome, Ok(SetOutcome::Created)),
                format!("experiment: create {} A: {outcome:?}", set.name()),
            );
        }
        let wait = Duration::from_secs(300);
        eprintln!("live: {TEST}: experiment: {name} A, asked for before it existed");
        observe(
            dns,
            &zone,
            name,
            RecordType::A,
            asked_first.records().to_vec(),
            wait,
        )
        .await;
        let name = wildcard.name();
        eprintln!("live: {TEST}: experiment: {name} A, never asked for, next to the name that was");
        observe(
            dns,
            &zone,
            name,
            RecordType::A,
            wildcard.records().to_vec(),
            wait,
        )
        .await;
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
            note(
                matches!(outcome, Ok(DeleteOutcome::Deleted)),
                format!("experiment: delete {} A: {outcome:?}", set.name()),
            );
        }
    }
    failed
}

/// Exercises everything the client assumes (TESTING_PROVIDERS.md, section 4; design section 13.4,
/// item 31) in the zone `ZONEWRIGHT_LIVE_GCORE_ZONE` under one generated label
/// `<ZONEWRIGHT_LIVE_GCORE_PREFIX>-<16 hex digits>`; it writes nothing at the zone itself. Every
/// step prints what it met (`live: assumptions: ...`); a step that does not meet what the client
/// assumes is noted and the run goes on, and the test fails at its end with the list.
/// Its items are `assumptions_steps`, which `gcore_assumptions_steps_hold_against_the_mock` runs
/// against the mock in the default test run; a write that ends in an error of unknown outcome is
/// settled by a read (`common::live::settle`).
///
/// Every set that changes is written with TTL 120, the smallest the Free plan takes; one set is
/// written without a TTL (the configured `ttl`, 300 unless the settings say otherwise, which must
/// not be below 120 on a Free plan).
///
/// 1. The zone itself, read only: `check`; the SOA, which the API does not hold (a read of it
///    was answered `404` on 2026-12-07), refused by the client before any request and absent
///    from the listing; the NS rrset as the client reads it, and at the name servers.
/// 2. One rrset or more of every type the capabilities call writable (A, AAAA, CAA, CNAME, DS,
///    HTTPS, MX, NS, PTR, SRV, SVCB, TXT), each created with `Expect::Absent`, read back equal and canonical with
///    `get_rrset` (the TTL as written), and `Unchanged` without a write when set again:
///    - names: the label itself, a name below it, a wildcard (`*` sent as `%2A`), `_svc._tcp`;
///    - sets of two members for A, AAAA, CAA, MX, NS and SRV, and of many for TXT;
///    - CNAME, MX, NS and SRV targets outside the zone, inside it and the zone itself (names in
///      `content` are written without the trailing dot and read as absolute);
///    - CAA with the tags `issue`, `issuewild` and `iodef`, with the flags 0 and 128, and values
///      with double quotes, a space and text outside ASCII (the probe `caa` of 2026-12-07);
///    - PTR (targets inside and outside the zone), HTTPS (`.` and another target, `alpn` with
///      one and two identifiers), SVCB in service and alias mode, DS (the probe `types`);
///    - TXT values in the forms the probes of 2026-12-07 showed the API to take, through the
///      client's escapes: a space, `;` and `=`, a double quote, a backslash, text outside
///      ASCII, a value wrapped in double quotes, spaces at both ends, two spaces in a row, a tab
///      (written as `\009`), 300 octets (served as two strings), the empty value, NUL, SOH and
///      DEL (the probe `txt2`); and, in a set of its own, a value of 1000 octets (the API takes
///      up to 4000 characters);
///    - two creates of one A set at once by two clients of different contexts: the client
///      handles a refused create (`409`, observed on 2026-12-06) by a new read, so each must
///      give `Created`, `Replaced` or `Conflict`, never `Rejected`.
/// 3. `list_rrsets` holds every one of those sets under the same name and with the same TTL,
///    and nothing else under the label; the number of listing requests and what it skipped are
///    printed.
/// 4. Every authoritative name server serves exactly each set (`common::live::dns`), the
///    wildcard asked by its own name. NS sets are delegations, answered with a referral: they
///    are read through the API only, with a printed line.
/// 5. Replacements without a TTL, which keep the set's: an A set that keeps one member and loses
///    one, a CNAME target, an MX priority alone, an SRV port and priority alone, a TXT set in
///    which one value changes. Each is read back, its TTL checked, and asked at the name servers.
/// 6. A change of the TTL alone, to 180, on a set of every writable type: read back with the
///    records as they were, and served as they were.
/// 7. What the client refuses before any write (`InvalidInput` or `UnsupportedRecordType`,
///    and no write in the request log): a TXT value that is not UTF-8 or of more than 4000
///    characters, through `set_rrset` and `add_txt_value`; a CAA value with a backslash; an
///    HTTPS parameter other than `alpn`; a TLSA set (not a type of the client); TTL 0 and the
///    provider's default TTL, which Gcore does not offer. The SOA and the apex NS set are refused before any request too, but a test never
///    writes at the apex: the mock tests (`gcore_protected_sets_send_nothing`) cover them.
/// 8. TXT value operations: a value joins the TXT set the record level wrote and leaves it, the
///    other values staying (asked at the name servers each time); values in the forms of step 2
///    added one by one at a name of their own, read back, served, removed one by one, and no
///    longer served; two clients of different contexts adding one value at once (the slower
///    meets a `409` and reads again: `Created`, `AlreadyPresent` or `Conflict`), after which the
///    name holds the value once.
/// 9. Deletes: the TXT set by two clients of different contexts at once (one may be answered
///    `404`, which the client confirms by a read), every other set by one with
///    `Expect::Matches`; a read at once afterwards finds nothing, and then no name server serves
///    any of them.
/// 10. The client's assumptions (comments saying "assumed", "not observed" or "inferred" in
///     `src/providers/gcore/` and `src/providers/gcore_shared/`): that `*` in a path is taken as
///     `%2A` (step 2), the `409` of a create of an existing rrset (steps 2 and 8), the escapes of
///     TXT strings and a value longer than 300 octets (step 2), that a plain rrset carries no
///     non-zero `filter_set_id` and no metadata (every read of steps 2 to 9). The rest are
///     EdgeCenter's.
/// 11. Last, an experiment that only prints and cannot fail the test (only the API's answers can),
///     under a second generated label: the name servers are asked for an A set at `asked-first`
///     before it exists; then it and a wildcard next to it are created, and each is waited for
///     at the name servers for up to 300 s, with the time every server took printed
///     (`live: assumptions: experiment: ...`). It shows how long the servers keep a negative
///     answer.
///
/// Not covered, because an ordinary account cannot show it or the client never sends it: rrsets
/// with pickers, filters, a filter set or metadata (the client never writes them, and a plan
/// that offers them was not at hand); disabled records and disabled or secondary zones (the
/// client cannot make them); the raw text of names and values in the API's answers (bodies are
/// never printed: the probe script shows them); a rate-limit answer (`live_gcore_rate_probe`).
///
/// About 300 requests and about 60 questions to the name servers, each usually answered within
/// seconds and waited for at most 360 s (the provider's propagation timeout); the experiment can
/// add up to 600 s. Expected duration 3 to 6 minutes without the experiment's waits.
/// Everything it created is deleted afterwards by name and type, also when a step failed; it
/// touches nothing else.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_gcore_assumptions() {
    const TEST: &str = "assumptions";
    let (client, zone) = common::live::client(ID);
    // A second client with a context, and so with name locks, of its own.
    let (other, _) = common::live::client(ID);
    let plan = Plan::new(&zone, &common::live::env("ZONEWRIGHT_LIVE_GCORE_PREFIX"));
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

    // Cleanup: every name and type the test wrote at, all below its own random labels.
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

/// The twin of `live_gcore_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2): the same
/// items against the mock, without the name servers. Every item holds, and after the cleanup no
/// rrset is left under the labels.
#[tokio::test]
async fn gcore_assumptions_steps_hold_against_the_mock() {
    let mock = GcoreMock::start(Seed::standard()).await;
    // The provider's own NS rrset at the apex, which the first item reads.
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
                &serde_json::json!({ "base_url": mock.base_url() }).to_string(),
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
    assert!(failed.is_empty(), "{failed:#?}");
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
}

/// Rrsets the client does not write, made by plain requests (rows G1, G2 and G16 of the tails):
/// run by the `foreign` mode of the local probe script, which creates them under the label in
/// `ZONEWRIGHT_LIVE_GCORE_FOREIGN_LABEL`, runs this test, and compares the raw fields the client
/// does not model (pickers, filters, `filter_set_id`, rrset and record `meta`, `enabled`) before
/// and after. Without the variable the test fails at once; it never runs on its own.
///
/// - `picked` (pickers, record `meta`), `rrmeta` (rrset `meta`) and `fsid` (`filter_set_id`):
///   where the API kept what selects answers, the client must refuse every operation on the set
///   (`Rejected`) without a write, and the listing must skip it; where the API dropped it, the
///   set is plain and the line says so.
/// - `disabled` (one enabled record and one disabled): the client reads the enabled one, the name
///   servers serve it alone; a value added, a record-level replacement and the removal of the
///   added value leave the disabled record in place (the script shows it).
/// - `enable` (the same): adding the disabled record's value enables it, not a copy.
/// - `noted` (a record with `meta` and no pickers): a value added keeps the note (the script
///   shows it).
///
/// About 40 requests and up to 8 waits at the name servers.
#[tokio::test]
#[ignore = "live API: run only by the maintainer, through the probe script's `foreign` mode"]
async fn live_gcore_foreign_sets() {
    const TEST: &str = "foreign_sets";
    let (client, zone) = common::live::client(ID);
    let base = dn(&common::live::env("ZONEWRIGHT_LIVE_GCORE_FOREIGN_LABEL"));
    assert!(base.is_within(&zone) && base != zone, "{base}");
    let owner = |label: &str| base.prepend(label).unwrap();
    let requests = Requests::Live;
    let mut failed: Vec<String> = Vec::new();
    let mut note = |ok: bool, what: String| {
        if !ok {
            eprintln!("live: {TEST}: FAILED: {what}");
            failed.push(what);
        }
        ok
    };
    let txt = |texts: &[&str]| -> Vec<RecordData> {
        texts.iter().map(|t| tv(t).to_data().unwrap()).collect()
    };
    let reads_as = |read: &Result<Option<RrSet>, Error>, texts: &[&str]| {
        let wanted = txt(texts);
        matches!(read, Ok(Some(set)) if set.records().len() == wanted.len()
            && wanted.iter().all(|w| set.contains(w)))
    };

    // Sets that select answers per query.
    let listing = client.list_rrsets(&zone).await.unwrap();
    for label in ["picked", "rrmeta", "fsid"] {
        let name = owner(label);
        let read = client.get_rrset(&zone, &name, RecordType::TXT).await;
        let skipped = listing
            .skipped
            .iter()
            .any(|s| s.name == name && s.type_name == "TXT");
        let listed = listing
            .rrsets
            .iter()
            .any(|s| s.name() == &name && s.rtype() == RecordType::TXT);
        eprintln!(
            "live: {TEST}: {name} TXT reads {read:?}; the listing skips it: {skipped}, lists it: \
             {listed}"
        );
        match &read {
            Err(e) => {
                note(
                    e.kind() == ErrorKind::Rejected,
                    format!("a read of {name} fails other than as a dynamic rrset: {e:?}"),
                );
                note(
                    skipped && !listed,
                    format!("the listing does not skip {name} as a dynamic rrset"),
                );
                let mark = requests.mark();
                common::live::stop_if_rate_refused(TEST);
                let added = client
                    .add_txt_value(&zone, &name, &tv("zwprobe-new"), None)
                    .await;
                let set = live_set(
                    &name,
                    RecordType::TXT,
                    Some(LIVE_TTL),
                    &["\"zwprobe-new\"".to_owned()],
                );
                common::live::stop_if_rate_refused(TEST);
                let replaced = client.set_rrset(&zone, &set, Expect::Any).await;
                common::live::stop_if_rate_refused(TEST);
                let deleted = client
                    .delete_rrset(&zone, &name, RecordType::TXT, Expect::Any)
                    .await;
                eprintln!(
                    "live: {TEST}: on {name}: add {added:?}, set {replaced:?}, delete {deleted:?}, \
                     sent {}",
                    requests.sent(mark)
                );
                note(
                    matches!(&added, Err(e) if e.kind() == ErrorKind::Rejected)
                        && matches!(&replaced, Err(e) if e.kind() == ErrorKind::Rejected)
                        && matches!(&deleted, Err(e) if e.kind() == ErrorKind::Rejected)
                        && !requests.wrote(mark),
                    format!(
                        "an operation on the dynamic rrset {name} was not refused before a write"
                    ),
                );
            }
            Ok(None) => eprintln!(
                "live: {TEST}: {name} TXT is not there: the API refused its create (see the probe's \
                 log)"
            ),
            Ok(Some(_)) => eprintln!(
                "live: {TEST}: NOTE: the client reads {name} as a plain rrset; the probe's raw \
                 answer says whether the API kept what would select answers"
            ),
        }
    }

    // A disabled record next to an enabled one.
    let name = owner("disabled");
    let read = client.get_rrset(&zone, &name, RecordType::TXT).await;
    eprintln!("live: {TEST}: {name} TXT reads {read:?}");
    if matches!(read, Ok(Some(_))) {
        note(
            reads_as(&read, &["zwprobe-on"]),
            format!("{name} does not read as its enabled record alone"),
        );
        note(
            live_served(&zone, &name, RecordType::TXT, txt(&["zwprobe-on"])).await,
            format!("the name servers do not serve {name} as its enabled record alone"),
        );
        let new = tv("zwprobe-new");
        let added = common::live::settle_value(
            TEST,
            "add",
            &client,
            &zone,
            &name,
            &new,
            true,
            AddOutcome::Appended,
            || client.add_txt_value(&zone, &name, &new, None),
        )
        .await;
        let read = client.get_rrset(&zone, &name, RecordType::TXT).await;
        eprintln!("live: {TEST}: after an add {name} TXT: {added:?}, reads {read:?}");
        note(
            matches!(added, Ok(AddOutcome::Appended))
                && reads_as(&read, &["zwprobe-on", "zwprobe-new"]),
            format!("a value added to {name} does not read back next to the enabled record"),
        );
        let set = live_set(
            &name,
            RecordType::TXT,
            None,
            &[
                "\"zwprobe-on\"".to_owned(),
                "\"zwprobe-new\"".to_owned(),
                "\"zwprobe-rl\"".to_owned(),
            ],
        );
        let replaced = common::live::settle_set(
            TEST,
            "replacement",
            &client,
            &zone,
            &set,
            SetOutcome::Replaced,
            || client.set_rrset(&zone, &set, Expect::Any),
        )
        .await;
        let removed = common::live::settle_value(
            TEST,
            "removal",
            &client,
            &zone,
            &name,
            &new,
            false,
            RemoveOutcome::Removed,
            || client.remove_txt_value(&zone, &name, &new),
        )
        .await;
        let read = client.get_rrset(&zone, &name, RecordType::TXT).await;
        eprintln!(
            "live: {TEST}: {name}: replacement {replaced:?}, removal {removed:?}, reads {read:?}"
        );
        note(
            matches!(replaced, Ok(SetOutcome::Replaced))
                && matches!(removed, Ok(RemoveOutcome::Removed))
                && reads_as(&read, &["zwprobe-on", "zwprobe-rl"]),
            format!("the replacement and the removal at {name} did not hold"),
        );
        note(
            live_served(
                &zone,
                &name,
                RecordType::TXT,
                txt(&["zwprobe-on", "zwprobe-rl"]),
            )
            .await,
            format!("the name servers do not serve {name} as its enabled records"),
        );
    } else {
        eprintln!("live: {TEST}: {name} TXT is not there: the API refused its create");
    }

    // Adding the value of a disabled record enables it.
    let name = owner("enable");
    if matches!(
        client.get_rrset(&zone, &name, RecordType::TXT).await,
        Ok(Some(_))
    ) {
        let off = tv("zwprobe-off");
        let added = common::live::settle_value(
            TEST,
            "add",
            &client,
            &zone,
            &name,
            &off,
            true,
            AddOutcome::Appended,
            || client.add_txt_value(&zone, &name, &off, None),
        )
        .await;
        let read = client.get_rrset(&zone, &name, RecordType::TXT).await;
        eprintln!("live: {TEST}: the disabled value added at {name}: {added:?}, reads {read:?}");
        note(
            matches!(added, Ok(AddOutcome::Appended))
                && reads_as(&read, &["zwprobe-on", "zwprobe-off"]),
            format!("adding the disabled value at {name} did not enable it"),
        );
        note(
            live_served(
                &zone,
                &name,
                RecordType::TXT,
                txt(&["zwprobe-on", "zwprobe-off"]),
            )
            .await,
            format!("the name servers do not serve {name} with the enabled value"),
        );
    } else {
        eprintln!("live: {TEST}: {name} TXT is not there: the API refused its create");
    }

    // A record with a note and no pickers.
    let name = owner("noted");
    let read = client.get_rrset(&zone, &name, RecordType::TXT).await;
    eprintln!("live: {TEST}: {name} TXT reads {read:?}");
    if matches!(read, Ok(Some(_))) {
        let new = tv("zwprobe-new");
        let added = common::live::settle_value(
            TEST,
            "add",
            &client,
            &zone,
            &name,
            &new,
            true,
            AddOutcome::Appended,
            || client.add_txt_value(&zone, &name, &new, None),
        )
        .await;
        let read = client.get_rrset(&zone, &name, RecordType::TXT).await;
        eprintln!("live: {TEST}: after an add {name} TXT: {added:?}, reads {read:?}");
        note(
            matches!(added, Ok(AddOutcome::Appended))
                && reads_as(&read, &["zwprobe-noted", "zwprobe-new"]),
            format!("a value added to {name} does not read back next to the noted record"),
        );
    } else {
        eprintln!("live: {TEST}: {name} TXT is not there: the API refused its create");
    }
    assert!(
        failed.is_empty(),
        "{} steps did not hold:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

/// Zones in states an ordinary test zone is never put in (row G3 of the tails): run by the
/// `zones` mode of the local probe script, which creates a throwaway zone (and a secondary zone)
/// under a name of its own, puts it in a state, runs this test with
/// `ZONEWRIGHT_LIVE_GCORE_ZONE_STATE` set to that state and `ZONEWRIGHT_LIVE_GCORE_THROWAWAY_ZONE`
/// to the zone, and deletes the zone afterwards. Without the variables it fails at once; it never
/// runs on its own. It writes nothing but, in the states `enabled` and `secondary`, one A rrset at
/// `zw.<zone>`, which the script deletes with the zone.
///
/// - `disabled`: `check` reports the zone as found, with the remark that it is disabled; the zone
///   listing holds it; `get_rrset` of the A rrset the script wrote reads it; a write is printed
///   (what the API does with a write to a disabled zone).
/// - `deleted`: `check` reports the zone as not found, `get_rrset` is `ZoneNotFound`, the zone
///   listing does not hold it.
/// - `secondary`: `check`, the record listing and a write are printed (what the API answers for
///   a zone it receives by transfer).
#[tokio::test]
#[ignore = "live API: run only by the maintainer, through the probe script's `zones` mode"]
async fn live_gcore_zone_states() {
    const TEST: &str = "zone_states";
    let (client, _) = common::live::client(ID);
    let state = common::live::env("ZONEWRIGHT_LIVE_GCORE_ZONE_STATE");
    let zone = dn(&common::live::env("ZONEWRIGHT_LIVE_GCORE_THROWAWAY_ZONE"));
    let name = zone.prepend("zw").unwrap();
    let requests = Requests::Live;
    let report = client.check([&zone]).await;
    eprintln!("live: {TEST}: {state}: check: {report:?}");
    let zones = client.list_zones().await;
    let listed = zones
        .as_ref()
        .map(|zones| zones.iter().any(|z| z.name == zone));
    eprintln!("live: {TEST}: {state}: the zone listing holds the zone: {listed:?}");
    let read = client.get_rrset(&zone, &name, RecordType::A).await;
    eprintln!("live: {TEST}: {state}: {name} A reads {read:?}");
    let set = live_set(
        &name,
        RecordType::A,
        Some(LIVE_TTL),
        &["192.0.2.60".to_owned()],
    );
    match state.as_str() {
        "disabled" => {
            let check = report.unwrap();
            assert!(check.zones[0].found, "{check:?}");
            assert!(check.zones[0].detail.is_some(), "{check:?}");
            assert_eq!(listed.ok(), Some(true));
            assert!(matches!(read, Ok(Some(_))), "{read:?}");
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            let written = client.set_rrset(&zone, &set, Expect::Any).await;
            eprintln!(
                "live: {TEST}: disabled: a write: {written:?}, sent {}",
                requests.sent(mark)
            );
        }
        "deleted" => {
            let check = report.unwrap();
            assert!(!check.zones[0].found, "{check:?}");
            assert_eq!(listed.ok(), Some(false));
            assert!(
                matches!(&read, Err(e) if e.kind() == ErrorKind::ZoneNotFound),
                "{read:?}"
            );
        }
        "secondary" => {
            let listing = client.list_rrsets(&zone).await;
            eprintln!("live: {TEST}: secondary: the record listing: {listing:?}");
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            let written = client.set_rrset(&zone, &set, Expect::Any).await;
            eprintln!(
                "live: {TEST}: secondary: a write: {written:?}, sent {}",
                requests.sent(mark)
            );
        }
        other => panic!("unknown state {other}"),
    }
}

/// Probe P6 of the standard: up to 100 reads in a row, stopped at the first `429` (the code
/// shared with EdgeCenter). Run it last of everything.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_gcore_rate_probe() {
    gcore_shared::live_rate_probe::<Family>().await;
}

/// Probe P5 of the standard: 120 A sets and a listing through the client (the code shared with
/// EdgeCenter).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_gcore_paging() {
    gcore_shared::live_paging::<Family>().await;
}

/// The apex test (`TESTING_PROVIDERS.md`, section 14) in the throwaway zone
/// `ZONEWRIGHT_LIVE_GCORE_APEX_ZONE`, a zone of the account that no parent delegates: refused
/// when it equals, contains or lies within the zone of the series, or when the public DNS
/// delegates it; the steps of `common::apex::apex_steps`; everything they changed put back
/// afterwards, also when the body failed. `get_soa`; REFRESH, RETRY and EXPIRE each changed,
/// read back and repeated; MINIMUM and the TTL changed together (the client refuses one alone);
/// MNAME, RNAME and the serial refused before any request (not offered); the apex NS rrset
/// widened by one name server under `Expect::Matches` and put back. The probe of 2026-12-09
/// (`PUT` of the zone per field, the apex NS replaced three times) took every step this test
/// makes, on the Free plan: about 30 requests.
///
/// After a rate refusal nothing more is sent, the cleanup included (`TESTING_PROVIDERS.md`, section
/// 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_gcore_apex() {
    common::live::apex(ProviderId::Gcore).await;
}

#[cfg(feature = "inspector")]
mod dns_link {
    use super::Family;
    use crate::common::gcore_shared::dns_link;

    #[tokio::test]
    async fn gcore_txt_value_is_served_over_dns() {
        dns_link::txt_value_is_served_over_dns::<Family>().await;
    }

    #[tokio::test]
    async fn gcore_names_in_values_are_served_fully_qualified() {
        dns_link::names_in_values_are_served_fully_qualified::<Family>().await;
    }

    #[tokio::test]
    async fn gcore_escaped_values_are_served_as_values() {
        dns_link::gcore_escaped_values_are_served_as_values::<Family>().await;
    }

    #[tokio::test]
    async fn gcore_reset_returns_the_mock_to_its_seed() {
        dns_link::reset_returns_the_mock_to_its_seed::<Family>().await;
    }
}
