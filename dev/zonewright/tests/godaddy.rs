//! Local GoDaddy Domains v3 tests. The client only talks to loopback servers.
#![cfg(feature = "godaddy")]
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;
use serde_json::json;
use zonewright::providers::godaddy::{GoDaddy, GoDaddyConfig, GoDaddyCredentials};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome,
    SkipReason, SkippedRrset, SoaFields, TargetName, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::echo::{EchoServer, Echoed};
use zonewright_mock::godaddy::{API_PATH, GoDaddyMock, Seed};

use common::echo::{CANARY_TOKEN, LogCapture, REDACTED, assert_clean, dialects};
use common::{context, dn};

const PAT: &str = "test-only-token";
const ZONE: &str = "example.org";
const RELATIVE: &str = "_acme-challenge";
const OWNER: &str = "_acme-challenge.example.org";
const RECORDS: &str = "/v3/domains/zones/example.org/dns-records";
const RECORD: &str = "/v3/domains/zones/example.org/dns-records/*";

fn p1_literal_txt<'a>(at_255: &'a str, at_256: &'a str) -> [&'a str; 13] {
    [
        "plain",
        "has space",
        "two  spaces",
        " leading",
        "trailing ",
        "a;b",
        "a\"b",
        "a\"",
        "a\\b",
        "a\\065",
        "a\tb",
        at_255,
        at_256,
    ]
}

fn zone() -> DomainName {
    dn(ZONE)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

fn ttl(seconds: u32) -> RrsetTtl {
    RrsetTtl::from_secs(seconds).unwrap()
}

fn rr(owner: &str, rtype: RecordType, seconds: u32, values: &[&str]) -> RrSet {
    RrSet::new(
        dn(owner),
        rtype,
        Some(ttl(seconds)),
        values
            .iter()
            .map(|value| RecordData::parse(rtype, value).unwrap()),
    )
    .unwrap()
}

fn client(base_url: String, pat: &str, ctx: &Context) -> GoDaddy {
    let mut config = GoDaddyConfig::default();
    config.base_url = base_url;
    GoDaddy::new(
        config,
        GoDaddyCredentials::new(SecretString::from(pat.to_owned())),
        ctx,
    )
    .unwrap()
}

async fn setup() -> (GoDaddyMock, GoDaddy) {
    let mock = GoDaddyMock::start(Seed::standard()).await;
    let client = client(mock.base_url(), PAT, &context());
    (mock, client)
}

async fn add(client: &impl Provider, value: &str) -> Result<AddOutcome, Error> {
    client
        .add_txt_value(&zone(), &dn(OWNER), &txt(value), None)
        .await
}

async fn remove(client: &impl Provider, value: &str) -> Result<RemoveOutcome, Error> {
    client
        .remove_txt_value(&zone(), &dn(OWNER), &txt(value))
        .await
}

fn writes(mock: &GoDaddyMock) -> usize {
    mock.log().count(Some("POST"), RECORDS)
        + mock.log().count(Some("PUT"), RECORD)
        + mock.log().count(Some("DELETE"), RECORD)
}

macro_rules! assert_not_impl {
    ($ty:ty: $($tr:path),+ $(,)?) => {
        $(
            const _: () = {
                trait AmbiguousIfImpl<A> {
                    fn some_item() {}
                }
                impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
                #[allow(dead_code)] // Marker used only in the impl check.
                struct Invalid;
                impl<T: ?Sized + $tr> AmbiguousIfImpl<Invalid> for T {}
                let _ = <$ty as AmbiguousIfImpl<_>>::some_item;
            };
        )+
    };
}

assert_not_impl!(GoDaddy: std::fmt::Display, serde::Serialize);
assert_not_impl!(GoDaddyCredentials: std::fmt::Display, serde::Serialize);

#[tokio::test]
async fn godaddy_check_and_bearer_pat_from_json() {
    let mock = GoDaddyMock::start(Seed::standard()).await;
    let ctx = context();
    let settings = json!({"base_url": mock.base_url()}).to_string();
    let credentials = SecretString::from(json!({"api_token": PAT}).to_string());
    let client =
        AnyProvider::from_json(ProviderId::GoDaddy, &settings, &credentials, &ctx).unwrap();

    let report = client.check(&[]).await.unwrap();
    assert!(!report.credentials_verified);
    assert!(mock.log().is_empty());
    let report = client
        .check(&[zone(), dn("missing.example")])
        .await
        .unwrap();
    assert!(report.credentials_verified);
    assert!(report.zones[0].found);
    assert!(!report.zones[1].found);
    let requests = mock.log().entries();
    assert_eq!(requests.len(), 2);
    assert!(
        requests.iter().all(|r| r.method == Method::GET
            && r.header("authorization") == Some("Bearer test-only-token"))
    );
    assert_eq!(requests[0].path, RECORDS);
    assert_eq!(
        requests[1].path,
        "/v3/domains/zones/missing.example/dns-records"
    );
    assert_eq!(requests[0].status, Some(200));
    assert_eq!(requests[1].status, Some(404));
    let missing = dn("missing.example");
    let error = client
        .get_rrset(&missing, &missing, RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ZoneNotFound);

    let wrong = self::client(mock.base_url(), "wrong-test-pat", &ctx);
    assert_eq!(
        wrong.check(&[zone()]).await.unwrap_err().kind(),
        ErrorKind::Auth
    );
}

#[tokio::test]
async fn godaddy_unsupported_operations_send_nothing() {
    let (mock, client) = setup().await;
    for error in [
        client.list_zones().await.unwrap_err(),
        client
            .update_soa(
                &zone(),
                &SoaFields {
                    minimum: Some(600),
                    ..SoaFields::default()
                },
            )
            .await
            .unwrap_err(),
    ] {
        assert_eq!(error.kind(), ErrorKind::Unsupported);
    }
    assert_eq!(
        client
            .get_rrset(&zone(), &zone(), RecordType::SOA)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::UnsupportedRecordType
    );
    for name in [ZONE, "delegated.example.org"] {
        let nameservers = rr(name, RecordType::NS, 600, &["ns1.example.net."]);
        for error in [
            client
                .set_rrset(&zone(), &nameservers, Expect::Matches(&nameservers))
                .await
                .unwrap_err(),
            client
                .delete_rrset(&zone(), nameservers.name(), RecordType::NS, Expect::Any)
                .await
                .unwrap_err(),
        ] {
            assert_eq!(error.kind(), ErrorKind::UnsupportedRecordType);
        }
    }
    assert!(mock.log().is_empty());
}

#[tokio::test]
async fn godaddy_name_outside_zone_sends_nothing() {
    let (mock, client) = setup().await;
    let outside = dn("notexample.org");
    let set = rr("notexample.org", RecordType::TXT, 600, &["\"a\""]);
    for error in [
        client
            .add_txt_value(&zone(), &outside, &txt("a"), None)
            .await
            .unwrap_err(),
        client
            .remove_txt_value(&zone(), &outside, &txt("a"))
            .await
            .unwrap_err(),
        client
            .get_rrset(&zone(), &outside, RecordType::TXT)
            .await
            .unwrap_err(),
        client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err(),
        client
            .delete_rrset(&zone(), &outside, RecordType::TXT, Expect::Any)
            .await
            .unwrap_err(),
    ] {
        assert_eq!(error.kind(), ErrorKind::NameOutsideZone);
    }
    assert!(mock.log().is_empty());
}

#[tokio::test]
async fn godaddy_ttl_boundaries_are_checked_before_io() {
    let (mock, client) = setup().await;
    for seconds in [599, 86_401] {
        let error = client
            .add_txt_value(&zone(), &dn(OWNER), &txt("ours"), Some(ttl(seconds)))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        let set = rr("www.example.org", RecordType::A, seconds, &["192.0.2.1"]);
        let error = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }
    assert!(mock.log().is_empty());

    for (name, seconds) in [("min.example.org", 600), ("max.example.org", 86_400)] {
        let set = rr(name, RecordType::A, seconds, &["192.0.2.1"]);
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created
        );
        assert_eq!(
            client
                .get_rrset(&zone(), &dn(name), RecordType::A)
                .await
                .unwrap(),
            Some(set)
        );
    }
}

#[tokio::test]
async fn godaddy_secret_echo() {
    let ctx = context();
    let echo = EchoServer::start(400).await;
    let client = client(echo.url(API_PATH), CANARY_TOKEN, &ctx);
    assert_clean("GoDaddy client", &format!("{client:?}"), &[CANARY_TOKEN]);
    for dialect in dialects() {
        let label = format!("{} {:?}", dialect.name, dialect.spelling);
        echo.reset(dialect.echo(400));
        let e = client.list_rrsets(&zone()).await.unwrap_err();
        let text = format!("{e} | {e:?}");
        assert!(text.contains(REDACTED), "{label}: {text}");
        assert_clean(&label, &text, &[CANARY_TOKEN]);
        assert_eq!(echo.log().count(Some("GET"), RECORDS), 1);

        let renderer = dialect.render.clone();
        echo.reset(dialect.echo(422).render_under(
            RECORDS,
            Arc::new(move |e: &Echoed| {
                if e.method == Method::GET {
                    (
                        StatusCode::OK,
                        zonewright_mock::axum::Json(json!({"items": [], "links": []})),
                    )
                        .into_response()
                } else {
                    renderer(e)
                }
            }),
        ));
        let e = add(&client, "ours").await.unwrap_err();
        let text = format!("{e} | {e:?}");
        assert!(text.contains(REDACTED), "{label}: {text}");
        assert_clean(&label, &text, &[CANARY_TOKEN]);
        assert_eq!(echo.log().count(Some("POST"), RECORDS), 1);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn godaddy_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.api_token = CANARY_TOKEN.into();
    let mock = GoDaddyMock::start(seed).await;
    let client = client(mock.base_url(), CANARY_TOKEN, &context());
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    let body = json!({"name": "denied", "message": format!("invalid Bearer {CANARY_TOKEN}")});
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(401, body.to_string()));
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth);
    let text = format!("{e} | {e:?} | {client:?} | {}", capture.text());
    assert!(
        capture
            .entries()
            .iter()
            .any(|e| e.target == "zonewright::http")
    );
    assert_clean("GoDaddy logs and errors", &text, &[CANARY_TOKEN]);
}

#[tokio::test]
async fn godaddy_refusal_carries_the_provider_code() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", RECORDS).respond(
        422,
        r#"{"name":"invalid_dns_record","correlationId":"mock-request","message":"The data was refused","details":[]}"#,
    ));
    let e = add(&client, "ours").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected);
    assert_eq!(
        e.provider_code().map(|c| c.as_str()),
        Some("invalid_dns_record")
    );
    assert!(!e.maybe_applied());
}

#[tokio::test]
async fn godaddy_provider_code_never_carries_a_credential() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", RECORDS).respond(
        422,
        json!({"name": PAT, "message": "The data was refused"}).to_string(),
    ));
    let e = add(&client, "ours").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected);
    assert_eq!(e.provider_code(), None);
    assert_clean("GoDaddy provider code", &format!("{e} | {e:?}"), &[PAT]);
}

#[tokio::test]
async fn godaddy_writes_are_sent_once() {
    let (mock, client) = setup().await;
    for (fault, maybe_applied) in [
        (Fault::on("POST", RECORDS).status(502), true),
        (Fault::on("POST", RECORDS).drop_connection(), true),
        (Fault::on("POST", RECORDS).respond(201, "{}"), true),
        (Fault::on("POST", RECORDS).rate_limited("1"), false),
    ] {
        mock.log().clear();
        mock.faults().push(fault);
        let error = add(&client, "ours").await.unwrap_err();
        assert_eq!(error.maybe_applied(), maybe_applied, "{error:?}");
        assert_eq!(mock.log().count(Some("POST"), RECORDS), 1);
        assert!(mock.control().records().is_empty());
    }
}

#[tokio::test]
async fn godaddy_uncertain_post_does_not_replay_or_remove_existing_records() {
    let (mock, client) = setup().await;
    let control = mock.control().clone();
    control.insert_record(ZONE, RELATIVE, "TXT", "foreign", 1800);
    let original = control.records();
    mock.faults().push(
        Fault::on("POST", RECORDS)
            .run(move || {
                // Model the upstream committing the create before its gateway returns an error.
                control.insert_record(ZONE, RELATIVE, "TXT", "ours", 1800);
            })
            .status(502),
    );
    let error = add(&client, "ours").await.unwrap_err();
    assert!(error.maybe_applied(), "{error:?}");
    assert_eq!(writes(&mock), 1);
    assert_eq!(
        add(&client, "ours").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(writes(&mock), 1);
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(mock.control().records(), original);
}

#[tokio::test]
async fn godaddy_add_is_idempotent() {
    let (mock, client) = setup().await;
    assert_eq!(add(&client, "first").await.unwrap(), AddOutcome::Created);
    assert_eq!(add(&client, "second").await.unwrap(), AddOutcome::Appended);
    assert_eq!(
        add(&client, "first").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        add(&client, "second").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    let created = mock.log().matching(Some("POST"), RECORDS);
    assert_eq!(created.len(), 2);
    for (request, data) in created.iter().zip(["first", "second"]) {
        assert_eq!(
            request.body_json().unwrap(),
            json!({"type":"TXT", "name":RELATIVE, "data":data, "ttl":600})
        );
        assert_eq!(request.status, Some(201));
    }
}

#[tokio::test]
async fn godaddy_txt_literal_values_are_written_and_served_by_octet() {
    use zonewright::CharacterStrings;
    use zonewright_mock::changes::ChangeSource as _;

    let (mock, client) = setup().await;
    assert!(!ProviderId::GoDaddy.meta().capabilities.txt_plain_only);
    let at_255 = "0".repeat(255);
    let at_256 = format!("{at_255}z");
    let texts = p1_literal_txt(&at_255, &at_256);
    for (i, text) in texts.into_iter().enumerate() {
        let outcome = if i == 0 {
            AddOutcome::Created
        } else {
            AddOutcome::Appended
        };
        assert_eq!(add(&client, text).await.unwrap(), outcome);
        assert_eq!(
            add(&client, text).await.unwrap(),
            AddOutcome::AlreadyPresent
        );
    }

    let set = client
        .get_rrset(&zone(), &dn(OWNER), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    let expected = RrSet::new(
        dn(OWNER),
        RecordType::TXT,
        Some(ttl(600)),
        texts.map(|text| txt(text).to_data().unwrap()),
    )
    .unwrap();
    assert_eq!(set, expected);

    let created = mock.log().matching(Some("POST"), RECORDS);
    assert_eq!(created.len(), texts.len());
    for (request, text) in created.iter().zip(texts) {
        assert_eq!(request.status, Some(201));
        assert_eq!(request.body_json().unwrap()["data"], text);
    }
    let published = mock.published().rrsets.pop().unwrap().rrset.unwrap();
    let strings: Vec<_> = published
        .values
        .iter()
        .map(|value| CharacterStrings::parse(value).unwrap())
        .collect();
    let expected = texts.map(|text| CharacterStrings::from_txt(&txt(text)));
    assert_eq!(strings, expected);
}

#[tokio::test]
async fn godaddy_txt_normalizes_external_outer_quotes_without_rewriting_them() {
    use zonewright_mock::changes::ChangeSource as _;

    let (mock, client) = setup().await;
    mock.control()
        .insert_record(ZONE, RELATIVE, "TXT", "\"a\"", 600);
    mock.control()
        .insert_record(ZONE, RELATIVE, "TXT", "\"a\" \"b\"", 600);
    let name = dn(OWNER);
    let expected = rr(OWNER, RecordType::TXT, 600, &["\"a\"", "\"a\\\" \\\"b\""]);
    assert_eq!(
        client
            .get_rrset(&zone(), &name, RecordType::TXT)
            .await
            .unwrap(),
        Some(expected.clone())
    );
    assert_eq!(
        client.list_rrsets(&zone()).await.unwrap().rrsets,
        std::slice::from_ref(&expected)
    );
    assert_eq!(add(&client, "a").await.unwrap(), AddOutcome::AlreadyPresent);
    assert_eq!(
        add(&client, "a\" \"b").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(writes(&mock), 0);

    let raised = expected.clone().with_ttl(Some(ttl(900)));
    assert_eq!(
        client
            .set_rrset(&zone(), &raised, Expect::Matches(&expected))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        mock.control()
            .records()
            .iter()
            .map(|r| (r.data.as_str(), r.ttl))
            .collect::<Vec<_>>(),
        [("\"a\"", 900), ("\"a\" \"b\"", 900)]
    );
    let published = mock.published().rrsets.pop().unwrap().rrset.unwrap();
    assert_eq!(published.values, ["\"a\"", "\"a\\\" \\\"b\""]);
    assert_eq!(
        remove(&client, "a\" \"b").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &name, RecordType::TXT)
            .await
            .unwrap(),
        Some(rr(OWNER, RecordType::TXT, 900, &["\"a\""]))
    );
}

#[tokio::test]
async fn godaddy_concurrent_adds_are_serialized() {
    let mock = GoDaddyMock::start(Seed::standard()).await;
    let ctx = context();
    let first = client(mock.base_url(), PAT, &ctx);
    let second = client(mock.base_url(), PAT, &ctx);
    mock.faults()
        .push(Fault::on("POST", RECORDS).delay(Duration::from_millis(100)));
    let (a, b) = tokio::join!(add(&first, "same"), add(&second, "same"));
    let outcomes = [a.unwrap(), b.unwrap()];
    assert!(outcomes.contains(&AddOutcome::Created));
    assert!(outcomes.contains(&AddOutcome::AlreadyPresent));
    assert_eq!(writes(&mock), 1);
}

#[tokio::test]
async fn godaddy_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_page_cap(1);
    control.insert_record(ZONE, RELATIVE, "TXT", "foreign", 1200);
    control.insert_record(ZONE, "other", "TXT", "ours", 600);
    let original = control.records();
    let first = control.insert_record(ZONE, RELATIVE, "TXT", "ours", 900);
    let second = control.insert_record(ZONE, RELATIVE, "TXT", "ours", 900);
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    let deletes = mock.log().matching(Some("DELETE"), RECORD);
    assert_eq!(deletes.len(), 2);
    for id in [first, second] {
        assert!(
            deletes
                .iter()
                .any(|r| r.path == format!("{RECORDS}/{id}") && r.status == Some(204))
        );
    }
    assert_eq!(control.records(), original);
}

#[tokio::test]
async fn godaddy_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    add(&client, "ours").await.unwrap();
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(OWNER), RecordType::TXT)
            .await
            .unwrap(),
        None
    );
    assert!(mock.control().records().is_empty());
}

#[tokio::test]
async fn godaddy_remove_is_idempotent() {
    let (mock, client) = setup().await;
    mock.control()
        .insert_record(ZONE, RELATIVE, "TXT", "foreign", 900);
    let original = mock.control().records();
    assert_eq!(
        remove(&client, "absent").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 0);
    add(&client, "ours").await.unwrap();
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    let before = writes(&mock);
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), before);
    assert_eq!(mock.control().records(), original);
}

#[tokio::test]
async fn godaddy_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let owner = "www.example.org";
    mock.control()
        .insert_record(ZONE, "www", "A", "192.0.2.1", 600);
    let original = mock.control().records();
    let current = rr(owner, RecordType::A, 600, &["192.0.2.1"]);
    let wrong_ttl = rr(owner, RecordType::A, 900, &["192.0.2.1"]);
    let desired = rr(owner, RecordType::A, 600, &["192.0.2.2"]);
    for expect in [
        Expect::Absent,
        Expect::Matches(&wrong_ttl),
        Expect::Matches(&desired),
    ] {
        let e = client
            .set_rrset(&zone(), &desired, expect)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed);
    }
    let e = client
        .delete_rrset(
            &zone(),
            &dn(owner),
            RecordType::A,
            Expect::Matches(&desired),
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed);
    assert_eq!(writes(&mock), 0);
    assert_eq!(mock.control().records(), original);

    assert_eq!(
        client
            .set_rrset(&zone(), &desired, Expect::Matches(&current))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        client
            .delete_rrset(
                &zone(),
                &dn(owner),
                RecordType::A,
                Expect::Matches(&desired)
            )
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(mock.control().records().is_empty());
}

#[tokio::test]
async fn godaddy_put_keeps_record_id_and_replaces_the_full_record() {
    let (mock, client) = setup().await;
    let id = mock
        .control()
        .insert_record(ZONE, "@", "A", "192.0.2.1", 600);
    let desired = rr(ZONE, RecordType::A, 900, &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &desired, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let requests = mock.log().matching(Some("PUT"), RECORD);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].path, format!("{RECORDS}/{id}"));
    assert_eq!(
        requests[0].body_json().unwrap(),
        json!({"name":"@","type":"A","ttl":900,"data":"192.0.2.1"})
    );
    assert_eq!(requests[0].status, Some(200));
    assert_eq!(writes(&mock), 1);
    assert_eq!(mock.control().records()[0].id, id);
    assert_eq!(
        client
            .get_rrset(&zone(), &zone(), RecordType::A)
            .await
            .unwrap(),
        Some(desired)
    );
}

#[tokio::test]
async fn godaddy_replaces_mx_and_srv_parameters_without_recreating_the_target() {
    let (mock, client) = setup().await;
    for (rtype, owner, initial, changed, added, kept, gone) in [
        (
            RecordType::MX,
            "mail.example.org",
            "10 changing.example.net.",
            "15 changing.example.net.",
            "5 added.example.net.",
            "20 kept.example.net.",
            "30 gone.example.net.",
        ),
        (
            RecordType::SRV,
            "_sip._tcp.host.example.org",
            "10 5 8443 changing.example.net.",
            "10 5 9443 changing.example.net.",
            "5 5 443 added.example.net.",
            "20 5 443 kept.example.net.",
            "30 5 443 gone.example.net.",
        ),
    ] {
        let current = rr(owner, rtype, 900, &[initial, kept, gone]);
        let desired = rr(owner, rtype, 1200, &[changed, added, kept]);
        assert_eq!(
            client
                .set_rrset(&zone(), &current, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created
        );
        let id_for = |target: &str| {
            mock.control()
                .records()
                .into_iter()
                .find(|record| record.rtype == rtype.to_string() && record.data == target)
                .unwrap()
                .id
        };
        let changed_id = id_for("changing.example.net.");
        let kept_id = id_for("kept.example.net.");

        assert_eq!(
            client
                .set_rrset(&zone(), &desired, Expect::Matches(&current))
                .await
                .unwrap(),
            SetOutcome::Replaced
        );
        assert_eq!(id_for("changing.example.net."), changed_id);
        assert_eq!(id_for("kept.example.net."), kept_id);
        assert_eq!(
            client
                .get_rrset(&zone(), desired.name(), rtype)
                .await
                .unwrap(),
            Some(desired)
        );
    }
}

#[tokio::test]
async fn godaddy_pagination_joins_rrsets_and_preserves_filters() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_page_cap(1);
    control.insert_record(ZONE, "@", "A", "192.0.2.1", 900);
    control.insert_record(ZONE, "elsewhere", "A", "192.0.2.9", 600);
    control.insert_record(ZONE, "@", "AAAA", "2001:db8::1", 600);
    control.insert_record(ZONE, "@", "A", "192.0.2.2", 600);
    let expected = rr(ZONE, RecordType::A, 600, &["192.0.2.1", "192.0.2.2"]);
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets.len(), 3);
    assert!(listing.rrsets.contains(&expected));
    assert!(listing.skipped.is_empty());
    let pages = mock.log().matching(Some("GET"), RECORDS);
    assert!(pages.iter().any(|r| {
        r.query
            .as_deref()
            .is_some_and(|q| q.split('&').any(|p| p == "page=4"))
    }));

    mock.log().clear();
    assert_eq!(
        client
            .get_rrset(&zone(), &zone(), RecordType::A)
            .await
            .unwrap(),
        Some(expected)
    );
    let pages = mock.log().matching(Some("GET"), RECORDS);
    assert_eq!(pages.len(), 2);
    for request in &pages {
        let query = request.query.as_deref().unwrap();
        assert!(query.split('&').any(|p| p == "type=A"));
        assert!(query.split('&').any(|p| p == "name=%40"));
    }
    assert!(
        pages[1]
            .query
            .as_deref()
            .unwrap()
            .split('&')
            .any(|p| p == "page=2")
    );
}

#[tokio::test]
async fn godaddy_listing_reports_skipped_sets() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record(ZONE, "invalid owner", "A", "192.0.2.3", 600);
    control.insert_record(ZONE, "good", "AAAA", "2001:db8::1", 600);
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(
        listing.rrsets,
        [rr(
            "good.example.org",
            RecordType::AAAA,
            600,
            &["2001:db8::1"]
        )]
    );
    assert_eq!(listing.skipped.len(), 1);
    assert_eq!(listing.skipped[0].type_name, "A");
}

#[tokio::test]
async fn godaddy_pagination_never_follows_a_response_url() {
    let (mock, client) = setup().await;
    let other_origin = EchoServer::start(400).await;
    mock.control().set_page_cap(1);
    let first = mock
        .control()
        .insert_record(ZONE, "@", "A", "192.0.2.1", 600);
    mock.control()
        .insert_record(ZONE, "@", "A", "192.0.2.2", 600);
    mock.faults().push(Fault::on("GET", RECORDS).respond(200, json!({
        "items": [{"recordId": first, "name": "@", "type": "A", "data": "192.0.2.1", "ttl": 600}],
        "links": [{"rel": "next", "href": other_origin.url("/elsewhere?page=2")}]
    }).to_string()));
    assert_eq!(
        client
            .get_rrset(&zone(), &zone(), RecordType::A)
            .await
            .unwrap(),
        Some(rr(ZONE, RecordType::A, 600, &["192.0.2.1", "192.0.2.2"]))
    );
    assert_eq!(other_origin.connections(), 0);
}

#[tokio::test]
async fn godaddy_mx_caa_and_srv_use_type_specific_fields() {
    let (mock, client) = setup().await;
    let mx = rr(ZONE, RecordType::MX, 600, &["10 mail.example.net."]);
    let caa = rr(
        ZONE,
        RecordType::CAA,
        600,
        &["128 issue \"ca.example.net\""],
    );
    let srv_name = dn("_sip._tcp.host.example.org");
    let srv = rr(
        "_sip._tcp.host.example.org",
        RecordType::SRV,
        900,
        &["10 20 5060 sip.example.net."],
    );
    for (rtype, set) in [(RecordType::MX, mx), (RecordType::CAA, caa)] {
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created
        );
        assert_eq!(
            client.get_rrset(&zone(), &zone(), rtype).await.unwrap(),
            Some(set)
        );
    }
    // Both records share the wire's name and type but have different DNS owners.
    mock.control().insert_record_with(
        ZONE,
        "host",
        "SRV",
        "foreign.example.net.",
        600,
        zonewright_mock::godaddy::Fields {
            priority: Some(1),
            weight: Some(2),
            port: Some(443),
            service: Some("_https".into()),
            protocol: Some("_tcp".into()),
            ..Default::default()
        },
    );
    mock.control().set_page_cap(1);
    assert_eq!(
        client
            .set_rrset(&zone(), &srv, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &srv_name, RecordType::SRV)
            .await
            .unwrap(),
        Some(srv)
    );
    let srv_reads = mock.log().matching(Some("GET"), RECORDS);
    let srv_queries: Vec<_> = srv_reads
        .iter()
        .filter_map(|entry| entry.query.as_deref())
        .filter(|query| query.split('&').any(|p| p == "type=SRV"))
        .collect();
    assert!(
        srv_queries
            .iter()
            .any(|q| q.split('&').any(|p| p == "page=2"))
    );
    assert!(
        srv_queries
            .iter()
            .all(|q| q.split('&').any(|p| p == "name=host"))
    );
    let writes = mock.log().matching(Some("POST"), RECORDS);
    assert_eq!(
        writes[0].body_json().unwrap(),
        json!({"name":"@","type":"MX","ttl":600,"data":"mail.example.net.","priority":10})
    );
    assert_eq!(
        writes[1].body_json().unwrap(),
        json!({"name":"@","type":"CAA","ttl":600,"data":"ca.example.net","flag":128,"tag":"issue"})
    );
    assert_eq!(
        writes[2].body_json().unwrap(),
        json!({
            "name":"host","type":"SRV","ttl":900,"data":"sip.example.net.",
            "priority":10,"weight":20,"port":5060,"service":"_sip","protocol":"_tcp"
        })
    );
}

#[tokio::test]
async fn godaddy_get_soa_accepts_full_rdata_when_supplied() {
    let (mock, client) = setup().await;
    mock.control().insert_record(
        ZONE,
        "@",
        "SOA",
        "ns1.example.net. hostmaster.example.org. 123 3600 600 604800 900",
        1200,
    );
    assert_eq!(
        client.get_soa(&zone()).await.unwrap(),
        SoaFields {
            mname: Some(TargetName::parse("ns1.example.net.").unwrap()),
            rname: Some(TargetName::parse("hostmaster.example.org.").unwrap()),
            serial: Some(123),
            refresh: Some(3600),
            retry: Some(600),
            expire: Some(604_800),
            minimum: Some(900),
            ttl: Some(ttl(1200)),
        }
    );
    assert_eq!(writes(&mock), 0);
}

#[tokio::test]
async fn godaddy_get_soa() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_soa_placeholder(ZONE, 1200);
    control.insert_record(ZONE, "@", "NS", "ns1.example.net.", 600);

    assert_eq!(
        client.get_soa(&zone()).await.unwrap(),
        SoaFields {
            ttl: Some(ttl(1200)),
            ..SoaFields::default()
        }
    );
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(
        listing.rrsets,
        [rr(ZONE, RecordType::NS, 600, &["ns1.example.net."])]
    );
    assert_eq!(
        listing.skipped,
        [SkippedRrset::new(
            zone(),
            "SOA",
            SkipReason::NotPlainRecords
        )]
    );
    assert_eq!(writes(&mock), 0);
}

#[tokio::test]
async fn godaddy_get_soa_rejects_malformed_nonempty_rdata() {
    let (mock, client) = setup().await;
    mock.control()
        .insert_record(ZONE, "@", "SOA", "not SOA RDATA", 1200);
    assert_eq!(
        client.get_soa(&zone()).await.unwrap_err().kind(),
        ErrorKind::Protocol
    );
}

// Live registrations stay at the root of the `godaddy` integration target so the runner can
// select a single exact test name. The mock twins use the same steps without public DNS.

#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_godaddy_read_only() {
    common::live::read_only(zonewright::ProviderId::GoDaddy).await;
}

#[tokio::test]
async fn godaddy_read_only_holds_against_the_mock() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_soa_placeholder(ZONE, 1200);
    control.insert_record(ZONE, "@", "NS", "ns1.example.net.", 600);
    let log = mock.log().clone();
    common::live::read_only_at(&client, &zone(), move || log.len()).await;
    assert_eq!(writes(&mock), 0);
}

/// Adds and removes two TXT values at one generated owner and checks authoritative DNS.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_godaddy_add_and_remove() {
    godaddy_live::add_and_remove().await;
}

/// Exercises A set creation, listing, replacement, TTL-only update, and conditional removal.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_godaddy_record_round_trip() {
    godaddy_live::record_round_trip().await;
}

/// Checks a missing zone, an AAAA write, and both observed TTL endpoints. API only.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_godaddy_probes() {
    godaddy_live::probes().await;
}

/// Checks every writable type on generated subdomains, and the zone's SOA and NS read-only.
/// TXT covers the literal forms from P1 through 256 octets and the locally refused forms.
/// NOT APPLICABLE: kept TXT strings; the API does not expose caller-controlled boundaries.
/// NOT COVERED by P1: lengths above 256 octets, binary TXT, and ASCII control octets other than TAB.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_godaddy_assumptions() {
    godaddy_live::assumptions().await;
}

#[tokio::test]
async fn godaddy_assumptions_steps_hold_against_the_mock() {
    let mock =
        zonewright_mock::godaddy::GoDaddyMock::start(zonewright_mock::godaddy::Seed::standard())
            .await;
    let control = mock.control();
    control.insert_record("example.org", "@", "NS", "ns1.example.net.", 600);
    control.insert_soa_placeholder("example.org", 600);
    let config = serde_json::json!({"base_url": mock.base_url()}).to_string();
    let credentials = secrecy::SecretString::from(r#"{"api_token":"test-only-token"}"#.to_owned());
    let client = || {
        std::sync::Arc::new(
            zonewright::AnyProvider::from_json(
                zonewright::ProviderId::GoDaddy,
                &config,
                &credentials,
                &common::context(),
            )
            .unwrap(),
        )
    };
    let zone = common::dn("example.org");
    let base = zone.prepend("zw-live-0000000000000001").unwrap();
    let log = mock.log().clone();
    godaddy_live::assumptions_steps([client(), client()], zone, base, false, move || {
        log.entries()
            .iter()
            .filter(|sent| sent.method.as_str() != "GET")
            .count()
    })
    .await;
    assert!(!mock.control().records().iter().any(|record| {
        record
            .name
            .split('.')
            .any(|label| label == "zw-live-0000000000000001")
    }));
}

#[allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::unwrap_used
)]
mod godaddy_live {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};

    use crate::common::live::{self, Dns};
    use zonewright::{
        AddOutcome, AnyProvider, DeleteOutcome, DomainName, Error, ErrorKind, Expect, Provider,
        ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome, Txt,
    };

    const ID: ProviderId = ProviderId::GoDaddy;
    const MIN: u32 = 600;
    const MAX: u32 = 86400;
    const RAISED: u32 = 900;

    fn owner(zone: &DomainName, prefix: &str) -> DomainName {
        zone.prepend(&format!("{prefix}-{:016x}", live::random_u64()))
            .unwrap()
    }

    fn prefixed(zone: &DomainName) -> DomainName {
        let prefix = live::env("ZONEWRIGHT_LIVE_GODADDY_PREFIX");
        assert!(prefix.starts_with("zw"), "use a prefix beginning with zw");
        owner(zone, &prefix)
    }

    fn ttl(secs: u32) -> RrsetTtl {
        RrsetTtl::from_secs(secs).unwrap()
    }

    fn rr(name: &DomainName, rtype: RecordType, secs: Option<u32>, texts: &[&str]) -> RrSet {
        RrSet::new(
            name.clone(),
            rtype,
            secs.map(ttl),
            texts
                .iter()
                .map(|text| RecordData::parse(rtype, text).unwrap()),
        )
        .unwrap()
    }

    #[derive(Clone)]
    struct Run {
        test: &'static str,
        client: Arc<AnyProvider>,
        zone: DomainName,
        dns: bool,
        // Only values this run attempted to write. A timeout does not erase the entry.
        writes: Arc<Mutex<Vec<RrSet>>>,
    }

    impl Run {
        fn guard(&self) {
            live::stop_if_rate_refused(self.test);
        }

        fn remember(&self, set: &RrSet) {
            assert_ne!(set.name(), &self.zone, "never write at the apex");
            self.writes.lock().unwrap().push(set.clone());
        }

        async fn read(&self, name: &DomainName, rtype: RecordType) -> Option<RrSet> {
            self.guard();
            self.client
                .get_rrset(&self.zone, name, rtype)
                .await
                .inspect_err(live::note)
                .unwrap()
        }

        // The API warns that replaying a POST after a 5xx can create a duplicate. Compare the
        // resulting state once, but never replay the write on the strength of a negative read.
        async fn settle<T>(
            &self,
            answer: Result<T, Error>,
            name: &DomainName,
            rtype: RecordType,
            applied: T,
            holds: impl FnOnce(Option<&RrSet>) -> bool,
        ) -> Result<T, Error> {
            match answer {
                Err(error) if error.maybe_applied() => {
                    live::note(&error);
                    self.guard();
                    let read = self
                        .client
                        .get_rrset(&self.zone, name, rtype)
                        .await
                        .inspect_err(live::note)?;
                    if holds(read.as_ref()) {
                        eprintln!(
                            "live: {}: NOTE: ambiguous write of {name} {rtype} was applied",
                            self.test
                        );
                        return Ok(applied);
                    }
                    eprintln!(
                        "live: {}: NOTE: ambiguous write of {name} {rtype} was not confirmed; not replayed",
                        self.test
                    );
                    Err(error)
                }
                other => other.inspect_err(live::note),
            }
        }

        async fn set(
            &self,
            desired: &RrSet,
            expect: Expect<'_>,
            applied: SetOutcome,
        ) -> Result<SetOutcome, Error> {
            self.guard();
            assert_ne!(desired.name(), &self.zone, "never write at the apex");
            let answer = self.client.set_rrset(&self.zone, desired, expect).await;
            if matches!(answer, Ok(SetOutcome::Created | SetOutcome::Replaced))
                || answer.as_ref().is_err_and(Error::maybe_applied)
            {
                self.remember(desired);
            }
            self.settle(answer, desired.name(), desired.rtype(), applied, |read| {
                read.is_some_and(|read| {
                    read.records() == desired.records()
                        && desired.ttl().is_none_or(|ttl| Some(ttl) == read.ttl())
                })
            })
            .await
        }

        async fn create(&self, desired: &RrSet) -> Result<SetOutcome, Error> {
            assert!(self.read(desired.name(), desired.rtype()).await.is_none());
            self.set(desired, Expect::Absent, SetOutcome::Created).await
        }

        async fn delete(&self, current: &RrSet) {
            self.guard();
            let (name, rtype) = (current.name(), current.rtype());
            let answer = self
                .client
                .delete_rrset(&self.zone, name, rtype, Expect::Matches(current))
                .await;
            assert_eq!(
                self.settle(answer, name, rtype, DeleteOutcome::Deleted, |read| read
                    .is_none())
                    .await
                    .unwrap(),
                DeleteOutcome::Deleted
            );
            assert_eq!(self.read(name, rtype).await, None);
            self.writes
                .lock()
                .unwrap()
                .retain(|set| set.name() != name || set.rtype() != rtype);
        }

        async fn add_txt(
            &self,
            name: &DomainName,
            value: &Txt,
            outcome: AddOutcome,
        ) -> Result<AddOutcome, Error> {
            self.guard();
            let data = value.to_data().unwrap();
            assert_ne!(name, &self.zone, "never write at the apex");
            let answer = self
                .client
                .add_txt_value(&self.zone, name, value, Some(ttl(MIN)))
                .await;
            if matches!(answer, Ok(AddOutcome::Created | AddOutcome::Appended))
                || answer.as_ref().is_err_and(Error::maybe_applied)
            {
                self.remember(
                    &RrSet::new(
                        name.clone(),
                        RecordType::TXT,
                        Some(ttl(MIN)),
                        [data.clone()],
                    )
                    .unwrap(),
                );
            }
            self.settle(answer, name, RecordType::TXT, outcome, |read| {
                read.is_some_and(|set| set.records().contains(&data))
            })
            .await
        }

        async fn txt(&self, name: &DomainName, value: &Txt, outcome: AddOutcome) {
            assert_eq!(self.add_txt(name, value, outcome).await.unwrap(), outcome);
        }

        async fn remove_txt(&self, name: &DomainName, value: &Txt, outcome: RemoveOutcome) {
            self.guard();
            let data = value.to_data().unwrap();
            let answer = self.client.remove_txt_value(&self.zone, name, value).await;
            assert_eq!(
                self.settle(answer, name, RecordType::TXT, outcome, |read| {
                    read.is_none_or(|set| !set.records().contains(&data))
                })
                .await
                .unwrap(),
                outcome
            );
        }

        async fn served(&self, name: &DomainName, rtype: RecordType, records: &[RecordData]) {
            if self.dns {
                self.guard();
                // Query a concrete owner to prove wildcard synthesis, not merely the wildcard
                // owner's own data. This sibling is reserved inside the run's generated domain.
                let wildcard_answer;
                let name = if let Some(suffix) = name.as_str().strip_prefix("*.") {
                    wildcard_answer =
                        DomainName::parse(&format!("wildcard-answer.{suffix}")).unwrap();
                    &wildcard_answer
                } else {
                    name
                };
                // Erase the inspector future so Rust 1.99 can lay out the scenario.
                let wait: Pin<Box<dyn Future<Output = ()> + Send + '_>> = Box::pin(live::dns(
                    ID,
                    &self.zone,
                    name,
                    rtype,
                    Dns::Exact(records.to_vec()),
                ));
                wait.await;
            }
        }

        async fn cleanup(&self) -> Vec<String> {
            let writes = std::mem::take(&mut *self.writes.lock().unwrap());
            let mut left = Vec::new();
            for (index, set) in writes.iter().enumerate() {
                let (name, rtype) = (set.name(), set.rtype());
                let same_set = |other: &RrSet| other.name() == name && other.rtype() == rtype;
                if writes[..index].iter().any(same_set) {
                    continue;
                }
                let what = format!("{name} {rtype}");
                if !live::cleanup_may_send(&mut left, &what) {
                    continue;
                }
                let read = self.client.get_rrset(&self.zone, name, rtype).await;
                let read = match read {
                    Ok(Some(read)) => read,
                    Ok(None) => continue,
                    Err(error) => {
                        live::note(&error);
                        left.push(format!("{what}: {error}"));
                        continue;
                    }
                };
                // A failed precondition or another actor's data must not turn a cleanup into an
                // unconditional delete. Refuse even a partially foreign set.
                if !read.records().iter().all(|data| {
                    writes
                        .iter()
                        .filter(|set| same_set(set))
                        .any(|set| set.records().contains(data))
                }) {
                    left.push(format!(
                        "{what}: found records not written by this test; left untouched"
                    ));
                    continue;
                }
                if !live::cleanup_may_send(&mut left, &what) {
                    continue;
                }
                let answer = self
                    .client
                    .delete_rrset(&self.zone, name, rtype, Expect::Matches(&read))
                    .await;
                if let Err(error) = answer {
                    live::note(&error);
                    if error.maybe_applied() && live::cleanup_may_send(&mut left, &what) {
                        match self.client.get_rrset(&self.zone, name, rtype).await {
                            Ok(None) => continue,
                            Ok(Some(_)) => {}
                            Err(read_error) => live::note(&read_error),
                        }
                    }
                    left.push(format!("{what}: {error}"));
                }
            }
            left
        }
    }

    async fn scenario<F, Fut>(
        test: &'static str,
        client: Arc<AnyProvider>,
        zone: DomainName,
        dns: bool,
        names: Vec<DomainName>,
        body: F,
    ) where
        F: FnOnce(Run) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let names = names.iter().collect::<Vec<_>>();
        live::announce(test, &names);
        let run = Run {
            test,
            client,
            zone,
            dns,
            writes: Arc::default(),
        };
        let task = tokio::spawn(body(run.clone()));
        let answer = live::body_ended(test, &names, task.await);
        let left = run.cleanup().await;
        live::report_cleanup(test, &left);
        if let Err(panic) = answer {
            std::panic::resume_unwind(panic);
        }
        assert!(left.is_empty(), "cleanup failed: {left:?}");
    }

    pub(super) async fn add_and_remove() {
        let (client, zone) = live::client(ID);
        let name = owner(&zone, "_zw-live");
        let [a, b] = ["a", "b"].map(|suffix| {
            Txt::new(format!("zw-live-{:016x}-{suffix}", live::random_u64()).into_bytes()).unwrap()
        });
        scenario(
            "add_and_remove",
            client,
            zone,
            true,
            vec![name.clone()],
            move |run| async move {
                assert_eq!(run.read(&name, RecordType::TXT).await, None);
                run.txt(&name, &a, AddOutcome::Created).await;
                run.txt(&name, &b, AddOutcome::Appended).await;
                run.txt(&name, &b, AddOutcome::AlreadyPresent).await;
                run.served(
                    &name,
                    RecordType::TXT,
                    &[a.to_data().unwrap(), b.to_data().unwrap()],
                )
                .await;
                run.remove_txt(&name, &a, RemoveOutcome::Removed).await;
                run.remove_txt(&name, &a, RemoveOutcome::NotPresent).await;
                run.served(&name, RecordType::TXT, &[b.to_data().unwrap()])
                    .await;
                run.remove_txt(&name, &b, RemoveOutcome::RrsetDeleted).await;
                run.served(&name, RecordType::TXT, &[]).await;
            },
        )
        .await;
    }

    pub(super) async fn record_round_trip() {
        let (client, zone) = live::client(ID);
        let name = owner(&zone, "zw-live");
        let rtype = RecordType::A;
        scenario(
            "record_round_trip",
            client,
            zone,
            true,
            vec![name.clone()],
            move |run| async move {
                let first = rr(&name, rtype, Some(MIN), &["192.0.2.1", "192.0.2.2"]);
                let replacement = rr(&name, rtype, None, &["192.0.2.2", "192.0.2.3"]);
                let second = replacement.clone().with_ttl(first.ttl());
                let raised = second.clone().with_ttl(Some(ttl(RAISED)));
                assert_eq!(run.create(&first).await.unwrap(), SetOutcome::Created);
                assert_eq!(run.read(&name, rtype).await.as_ref(), Some(&first));
                run.guard();
                let listing = run
                    .client
                    .list_rrsets(&run.zone)
                    .await
                    .inspect_err(live::note)
                    .unwrap();
                assert!(listing.rrsets.contains(&first));
                run.served(&name, rtype, first.records()).await;
                assert_eq!(
                    run.set(&replacement, Expect::Matches(&first), SetOutcome::Replaced)
                        .await
                        .unwrap(),
                    SetOutcome::Replaced
                );
                assert_eq!(run.read(&name, rtype).await.as_ref(), Some(&second));
                let mark = live::log().mark();
                assert_eq!(
                    run.set(
                        &replacement,
                        Expect::Matches(&second),
                        SetOutcome::Unchanged
                    )
                    .await
                    .unwrap(),
                    SetOutcome::Unchanged
                );
                assert!(
                    live::log()
                        .since(mark)
                        .iter()
                        .all(|sent| sent.method == "GET")
                );
                run.served(&name, rtype, second.records()).await;
                assert_eq!(
                    run.set(&raised, Expect::Matches(&second), SetOutcome::Replaced)
                        .await
                        .unwrap(),
                    SetOutcome::Replaced
                );
                assert_eq!(run.read(&name, rtype).await.as_ref(), Some(&raised));
                run.delete(&raised).await;
                run.served(&name, rtype, &[]).await;
            },
        )
        .await;
    }

    pub(super) async fn probes() {
        let (client, zone) = live::client(ID);
        let base = prefixed(&zone);
        let cases = [
            rr(
                &base.prepend("v6").unwrap(),
                RecordType::AAAA,
                Some(MIN),
                &["2001:db8::1"],
            ),
            rr(
                &base.prepend("ttl-min").unwrap(),
                RecordType::A,
                Some(MIN),
                &["192.0.2.1"],
            ),
            rr(
                &base.prepend("ttl-max").unwrap(),
                RecordType::A,
                Some(MAX),
                &["192.0.2.2"],
            ),
        ];
        let names = cases.iter().map(|set| set.name().clone()).collect();
        scenario(
            "probes",
            client,
            zone,
            false,
            names,
            move |run| async move {
                let missing =
                    DomainName::parse(&format!("zw-live-{:016x}.invalid", live::random_u64()))
                        .unwrap();
                let report = run
                    .client
                    .check([&missing])
                    .await
                    .inspect_err(live::note)
                    .unwrap();
                assert!(!report.zones[0].found, "{report:?}");
                run.guard();
                let read = run
                    .client
                    .get_rrset(&missing, &missing, RecordType::A)
                    .await
                    .inspect_err(live::note)
                    .unwrap_err();
                assert_eq!(read.kind(), ErrorKind::ZoneNotFound);
                for set in &cases {
                    assert_eq!(run.create(set).await.unwrap(), SetOutcome::Created);
                    assert_eq!(run.read(set.name(), set.rtype()).await.as_ref(), Some(set));
                }
            },
        )
        .await;
    }

    pub(super) async fn assumptions() {
        let (client, zone) = live::client(ID);
        let (second, _) = live::client(ID);
        let base = prefixed(&zone);
        assumptions_steps([client, second], zone, base, true, || {
            live::log()
                .since(0)
                .iter()
                .filter(|sent| sent.method != "GET")
                .count()
        })
        .await;
    }

    pub(super) async fn assumptions_steps(
        [client, second]: [Arc<AnyProvider>; 2],
        zone: DomainName,
        base: DomainName,
        dns: bool,
        writes: impl Fn() -> usize + Send + 'static,
    ) {
        let child = |label| base.prepend(label).unwrap();
        let inside = base.as_str();
        let apex = zone.as_str();
        let mx_inside = format!("20 {inside}");
        let mx_apex = format!("30 {apex}");
        let srv_inside = format!("20 10 443 {inside}");
        let srv_apex = format!("30 10 443 {apex}");
        let at_255 = "0".repeat(255);
        let at_256 = format!("{at_255}z");
        let txt_records = super::p1_literal_txt(&at_255, &at_256)
            .map(|text| Txt::new(text).unwrap().to_data().unwrap());
        // The base A set is created first and deleted last. While it exists, the zone's
        // apex wildcard cannot synthesize answers under this generated base.
        let cases = [
            rr(
                &base,
                RecordType::A,
                Some(MIN),
                &["192.0.2.10", "192.0.2.11"],
            ),
            // Keep the wildcard live while deleting v6, without covering that exact owner.
            rr(
                &child("wild").prepend("*").unwrap(),
                RecordType::AAAA,
                None,
                &["2001:db8::12"],
            ),
            rr(
                &child("v6"),
                RecordType::AAAA,
                Some(MIN),
                &["2001:db8::10", "2001:db8::11"],
            ),
            rr(
                &child("deep").prepend("alias").unwrap(),
                RecordType::CNAME,
                Some(MIN),
                &[inside],
            ),
            rr(
                &child("alias-outside"),
                RecordType::CNAME,
                Some(MIN),
                &["alias.example.net."],
            ),
            rr(
                &child("mx"),
                RecordType::MX,
                Some(MIN),
                &["10 mx.example.net.", &mx_inside, &mx_apex],
            ),
            rr(
                &child("_tcp").prepend("_svc").unwrap(),
                RecordType::SRV,
                Some(MIN),
                &["10 5 8443 svc.example.net.", &srv_inside, &srv_apex],
            ),
            rr(
                &child("alias-apex"),
                RecordType::CNAME,
                Some(MIN),
                &[zone.as_str()],
            ),
            rr(
                &child("caa"),
                RecordType::CAA,
                Some(MIN),
                &[
                    "0 issue \"example.net\"",
                    "128 issuewild \"example.net\"",
                    "0 iodef \"mailto:security@example.net\"",
                ],
            ),
            RrSet::new(
                child("txt"),
                RecordType::TXT,
                Some(ttl(MIN)),
                txt_records.clone(),
            )
            .unwrap(),
        ];
        let names = cases.iter().map(|set| set.name().clone()).collect();
        scenario("assumptions", client, zone, dns, names, move |run| async move {
            let ns = run.read(&run.zone, RecordType::NS).await;
            run.guard();
            let soa = run.client.get_soa(&run.zone).await.inspect_err(live::note).unwrap();
            eprintln!("live: assumptions: apex NS {ns:?}; SOA {soa:?}");
            let mut failures = Vec::new();
            let mut sets = Vec::new();
            for set in &cases {
                let case = {
                    let (run, set) = (run.clone(), set.clone());
                    tokio::spawn(async move {
                        let (name, rtype) = (set.name(), set.rtype());
                        eprintln!("live: assumptions: create/read {name} {rtype}");
                        assert_eq!(run.create(&set).await.unwrap(), SetOutcome::Created);
                        let read = run.read(name, rtype).await.unwrap();
                        assert_eq!(read, set.clone().with_ttl(Some(ttl(MIN))));
                        run.served(name, rtype, read.records()).await;
                        read
                    }).await
                };
                run.guard();
                match case {
                    Ok(read) => sets.push(read),
                    Err(error) => {
                        eprintln!("live: assumptions: FAILED: {} {}: {error}", set.name(), set.rtype());
                        failures.push(format!("{} {}", set.name(), set.rtype()));
                    }
                }
            }
            run.guard();
            let list = run.client.list_rrsets(&run.zone).await.inspect_err(live::note).unwrap();
            eprintln!("live: assumptions: listing skipped {:?}", list.skipped);
            for set in &sets {
                assert!(list.rrsets.contains(set), "listing omitted {} {}", set.name(), set.rtype());
            }
            if failures.is_empty() {
                assert_eq!(list.rrsets.iter().filter(|set| set.name().is_within(&base)).count(), sets.len());
            }
            let mut updated = Vec::new();
            for read in sets {
                let (name, rtype) = (read.name(), read.rtype());
                eprintln!("live: assumptions: unchanged, replace, update TTL {name} {rtype}");
                let mark = writes();
                assert_eq!(run.set(&read, Expect::Matches(&read), SetOutcome::Unchanged).await.unwrap(), SetOutcome::Unchanged);
                assert_eq!(writes(), mark, "unchanged set wrote {name} {rtype}");
                let replacement = match rtype {
                    RecordType::A if name == &base => Some(rr(name, rtype, None, &["192.0.2.11", "192.0.2.13"])),
                    RecordType::AAAA if !name.is_wildcard() => {
                        Some(rr(name, rtype, None, &["2001:db8::11", "2001:db8::12"]))
                    }
                    RecordType::CNAME if name.labels().next() == Some("alias") => {
                        Some(rr(name, rtype, None, &["alias.example.net."]))
                    }
                    RecordType::MX => Some(rr(
                        name,
                        rtype,
                        None,
                        &["15 mx.example.net.", &mx_inside, &mx_apex],
                    )),
                    RecordType::SRV => Some(rr(
                        name,
                        rtype,
                        None,
                        &["10 5 9443 svc.example.net.", &srv_inside, &srv_apex],
                    )),
                    RecordType::TXT => {
                        let mut replacement = txt_records.clone();
                        replacement[0] = Txt::new("zw-live-c").unwrap().to_data().unwrap();
                        Some(RrSet::new(name.clone(), rtype, None, replacement).unwrap())
                    }
                    _ => None,
                };
                let current = if let Some(replacement) = replacement {
                    assert_eq!(run.set(&replacement, Expect::Matches(&read), SetOutcome::Replaced).await.unwrap(), SetOutcome::Replaced);
                    let expected = replacement.with_ttl(read.ttl());
                    assert_eq!(run.read(name, rtype).await.as_ref(), Some(&expected));
                    run.served(name, rtype, expected.records()).await;
                    expected
                } else {
                    read.clone()
                };
                if rtype == RecordType::TXT {
                    let extra = Txt::new("zw-live-extra").unwrap();
                    run.txt(name, &extra, AddOutcome::Appended).await;
                    assert!(run.read(name, rtype).await.unwrap().records().contains(&extra.to_data().unwrap()));
                    run.remove_txt(name, &extra, RemoveOutcome::Removed).await;
                    assert_eq!(run.read(name, rtype).await.as_ref(), Some(&current));
                    let other = Run { client: second.clone(), ..run.clone() };
                    let (first, second) = tokio::join!(
                        run.add_txt(name, &extra, AddOutcome::Appended),
                        other.add_txt(name, &extra, AddOutcome::Appended),
                    );
                    eprintln!("live: assumptions: TXT add across two contexts at {name}: {first:?}, {second:?}");
                    assert!(first.is_ok() || second.is_ok());
                    for answer in [first, second] {
                        assert!(answer.is_ok() || answer.is_err_and(|e| matches!(e.kind(), ErrorKind::Conflict | ErrorKind::Rejected)));
                    }
                    // The API does not document duplicate suppression across clients; the
                    // logical set must still converge on removal.
                    assert!(run.read(name, rtype).await.unwrap().records().contains(&extra.to_data().unwrap()));
                    run.remove_txt(name, &extra, RemoveOutcome::Removed).await;
                    assert_eq!(run.read(name, rtype).await.as_ref(), Some(&current));
                }
                let raised = current.clone().with_ttl(Some(ttl(RAISED)));
                assert_eq!(run.set(&raised, Expect::Matches(&current), SetOutcome::Replaced).await.unwrap(), SetOutcome::Replaced);
                assert_eq!(run.read(name, rtype).await.as_ref(), Some(&raised));
                run.served(name, rtype, raised.records()).await;
                updated.push(raised);
            }
            for set in updated.iter().rev() {
                run.delete(set).await;
                run.served(set.name(), set.rtype(), &[]).await;
            }
            // Refused inputs are deliberately not journaled; their paths are printed for manual
            // cleanup if a regression causes a write.
            let invalid_owner = base.prepend("refused").unwrap();
            for secs in [MIN - 1, MAX + 1] {
                let invalid = rr(&invalid_owner, RecordType::A, Some(secs), &["192.0.2.99"]);
                run.guard();
                let mark = writes();
                eprintln!("live: assumptions: refusing {invalid_owner} A at TTL {secs}");
                let answer = run.client.set_rrset(&run.zone, &invalid, Expect::Absent).await;
                assert_eq!(answer.unwrap_err().kind(), ErrorKind::InvalidInput);
                assert_eq!(writes(), mark);
                let value = Txt::new("zw-live-refused").unwrap();
                run.guard();
                let answer = run.client.add_txt_value(&run.zone, &invalid_owner, &value, Some(ttl(secs))).await;
                assert_eq!(answer.unwrap_err().kind(), ErrorKind::InvalidInput);
                assert_eq!(writes(), mark);
            }
            let oversized = "x".repeat(257);
            for bytes in [
                b"".as_slice(),
                b"\"wrapped\"",
                b"\"a\" \"b\"",
                "café".as_bytes(),
                b"a\nb",
                b"a\0b",
                b"a\xffb",
                oversized.as_bytes(),
            ] {
                let value = Txt::new(bytes).unwrap();
                let set = RrSet::new(invalid_owner.clone(), RecordType::TXT, Some(ttl(MIN)), [value.to_data().unwrap()]).unwrap();
                let mark = writes();
                run.guard();
                eprintln!("live: assumptions: refusing {invalid_owner} TXT with {} octets", value.as_bytes().len());
                let answer = run.client.set_rrset(&run.zone, &set, Expect::Absent).await;
                assert_eq!(answer.unwrap_err().kind(), ErrorKind::InvalidInput);
                run.guard();
                let answer = run.client.add_txt_value(&run.zone, &invalid_owner, &value, None).await;
                assert_eq!(answer.unwrap_err().kind(), ErrorKind::InvalidInput);
                assert_eq!(writes(), mark);
            }
            eprintln!("live: assumptions: NOT APPLICABLE: SOA writes, apex NS writes, and kept TXT");
            eprintln!("live: assumptions: NOT COVERED: GoDaddy API responses to TXT over 256 octets, binary TXT, and ASCII controls other than TAB: P1 did not send these");
            assert!(failures.is_empty(), "failed assumptions: {failures:?}");
        }).await;
    }
}
