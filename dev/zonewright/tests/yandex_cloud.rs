//! Tests of the Yandex Cloud client (`yandex_cloud`) against its mock.
#![cfg(feature = "yandex_cloud")]
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use secrecy::SecretString;
use serde_json::{Value, json};
use zonewright::providers::yandex_cloud::{
    AuthorizedKey, YandexCloud, YandexCloudConfig, YandexCloudCredentials,
};
use zonewright::{
    AddOutcome, AnyProvider, CharacterStrings, Context, DeleteOutcome, DomainName, Error,
    ErrorKind, Expect, Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet,
    RrsetTtl, SetOutcome, SkipReason, Soa, SoaField, SoaFields, TargetName, Ttl, Txt,
    TxtBoundaries,
};
use zonewright_mock::Fault;
use zonewright_mock::axum;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::echo::{DEFAULT_ISSUED_TOKEN, Echo, EchoServer, Echoed, Render};
use zonewright_mock::yandex_cloud::{
    APEX_NS, APEX_SOA, ListingNames, Seed, SeedZone, StrictFailure, YandexCloudMock,
    ec_private_key_pem, other_test_key, test_key,
};

use common::echo::{CANARY_KEY, CANARY_USER, LogCapture, REDACTED, assert_clean, dialects};
use common::live::Dns;
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The zone most tests write to (`ZONE`) and the owner name (`NAME`).
const ZONE: &str = "example.org";
const NAME: &str = "_acme-challenge.example.org";

/// Fault patterns of the mock's paths.
const ZONES: &str = "/dns/v1/zones";
const ZONE_GET: &str = "/dns/v1/zones/*";
const GET_SET: &str = "/dns/v1/zones/*:getRecordSet";
const LIST_SETS: &str = "/dns/v1/zones/*:listRecordSets";
const UPDATE: &str = "/dns/v1/zones/*:updateRecordSets";
const TOKENS: &str = "/iam/v1/tokens";
const OPERATIONS: &str = "/operations/*";

fn zone() -> DomainName {
    dn(ZONE)
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// Settings for `mock`, folder lookup, the shortest polling interval.
fn settings(mock: &YandexCloudMock) -> YandexCloudConfig {
    let mut config = YandexCloudConfig::new("b1gtestfolder000001".into());
    config.dns_url = mock.dns_url();
    config.iam_url = mock.iam_url();
    config.operation_url = mock.operation_url();
    config.operation_poll_ms = 250;
    config
}

/// Credentials from the authorized key file `key`.
fn credentials_from(key: Value) -> YandexCloudCredentials {
    serde_json::from_value(json!({ "authorized_key": key })).unwrap()
}

/// The standard seed's credentials with `private_pem`.
fn credentials(private_pem: &str) -> YandexCloudCredentials {
    credentials_from(Seed::standard().authorized_key(private_pem))
}

fn client_with(mock: &YandexCloudMock, ctx: &Context) -> YandexCloud {
    YandexCloud::new(settings(mock), credentials(&test_key().private_pem), ctx).unwrap()
}

async fn setup() -> (YandexCloudMock, YandexCloud) {
    setup_with(Seed::standard()).await
}

async fn setup_with(seed: Seed) -> (YandexCloudMock, YandexCloud) {
    let mock = YandexCloudMock::start(seed).await;
    let client = client_with(&mock, &context());
    (mock, client)
}

async fn add(client: &impl Provider, value: &str) -> Result<AddOutcome, Error> {
    client
        .add_txt_value(&zone(), &name(), &txt(value), None)
        .await
}

async fn remove(client: &impl Provider, value: &str) -> Result<RemoveOutcome, Error> {
    client.remove_txt_value(&zone(), &name(), &txt(value)).await
}

/// Number of write requests the mock received.
fn writes(mock: &YandexCloudMock) -> usize {
    mock.log().count(Some("POST"), UPDATE)
}

/// Number of `DnsZone.get` requests (not the custom methods below the zone).
fn zone_gets(mock: &YandexCloudMock) -> usize {
    mock.log()
        .matching(Some("GET"), ZONE_GET)
        .iter()
        .filter(|r| !r.path.contains(':'))
        .count()
}

/// The body of the last `updateRecordSets`.
fn last_update(mock: &YandexCloudMock) -> Value {
    mock.log()
        .matching(Some("POST"), UPDATE)
        .pop()
        .unwrap()
        .body_json()
        .unwrap()
}

fn data(mock: &YandexCloudMock) -> Vec<String> {
    mock.control().txt(ZONE, NAME)
}

/// [`data`] under a name that a local `data` does not shadow.
fn data_of(mock: &YandexCloudMock) -> Vec<String> {
    data(mock)
}

/// A foreign writer creates the TXT set at [`NAME`] with the one data element `element`,
/// through the mock's `updateRecordSets` and not through the client under test: the plain
/// request the probe of 2026-12-06 sent. Returns the data as the mock stored them.
async fn foreign_txt(mock: &YandexCloudMock, element: &str) -> Vec<String> {
    let body = json!({"additions": [{
        "name": "_acme-challenge.example.org.",
        "type": "TXT",
        "ttl": "60",
        "data": [element],
    }]});
    let (status, answer) = mock.control().update_record_sets(ZONE, &body).await;
    assert_eq!(status, 200, "{element}: {answer}");
    data(mock)
}

/// The owner name of most record-level tests.
const REC: &str = "rec.example.org";

/// Canonical data of type `rtype`.
fn rd(rtype: RecordType, text: &str) -> RecordData {
    RecordData::parse(rtype, text).unwrap()
}

fn rrset(name: &str, rtype: RecordType, ttl: Option<u32>, texts: &[&str]) -> RrSet {
    RrSet::new(
        dn(name),
        rtype,
        ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
        texts.iter().map(|t| rd(rtype, t)),
    )
    .unwrap()
}

/// The data of the record set `name` / `rtype` at the mock, sorted.
fn stored(mock: &YandexCloudMock, name: &str, rtype: &str) -> Vec<String> {
    let mut data = mock
        .control()
        .rrset(ZONE, name, rtype)
        .map(|r| r.data)
        .unwrap_or_default();
    data.sort();
    data
}

// ---- Secrets (design section 12.2) -------------------------------------------------------------

/// Neither client type nor credentials types can be printed with `Display` or serialized.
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

assert_not_impl!(YandexCloud: std::fmt::Display, serde::Serialize);
assert_not_impl!(YandexCloudCredentials: std::fmt::Display, serde::Serialize);
assert_not_impl!(AuthorizedKey: std::fmt::Display, serde::Serialize);

/// The authorized key of the echo tests: canary identifiers and a generated private key.
fn canary_key() -> Value {
    json!({
        "id": CANARY_KEY,
        "service_account_id": CANARY_USER,
        "private_key": test_key().private_pem,
    })
}

fn echo_client(echo: &EchoServer, iam_url: &str, ctx: &Context) -> YandexCloud {
    let mut config = YandexCloudConfig::new("b1gtestfolder000001".into());
    config.dns_url = echo.url("/dns/v1");
    config.iam_url = iam_url.to_owned();
    config.operation_url = echo.url("/operations");
    config.operation_poll_ms = 250;
    YandexCloud::new(config, credentials_from(canary_key()), ctx).unwrap()
}

/// `check` and a write against an echo that quotes every request back, for every dialect: no
/// canary, no issued token and no JWT in any error, `ZoneCheck::detail` or `Debug`, and the
/// write's error shows the redaction. Passes per dialect: the API echoes (the issued token in
/// `Authorization`); the IAM service echoes (the signed JWT); and the reads answer like the API
/// so that the write (a create or a strict replacement) and the poll of its operation reach the
/// echo.
#[tokio::test]
async fn yandex_cloud_secret_echo() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    let secrets = [CANARY_KEY, CANARY_USER, DEFAULT_ISSUED_TOKEN];
    for dialect in dialects() {
        for status in [400, 401] {
            let label = format!("{} {:?} {status} api", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status));
            let client = echo_client(&echo, &echo.token_url(), &ctx);
            echo_round(&label, &client, &secrets, false).await;
            assert!(echo.api_requests() > 0, "{label}: the API was not reached");
            assert!(echo.token_requests() > 0, "{label}: no token was issued");

            let label = format!("{} {:?} {status} iam", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status).token_path("/no-token-endpoint"));
            let client = echo_client(&echo, &echo.url(TOKENS), &ctx);
            echo_round(&label, &client, &secrets, false).await;
            let token_requests = echo.log().matching(Some("POST"), TOKENS);
            assert!(
                !token_requests.is_empty(),
                "{label}: the IAM service was not reached"
            );
            assert!(token_requests[0].body_str().contains("eyJ"), "{label}");
        }
        for status in [400, 403, 404, 409, 500] {
            for existing in [false, true] {
                // A poll answered 5xx is retried with back-off; the 4xx polls cover the path.
                let polls: &[bool] = if status < 500 {
                    &[false, true]
                } else {
                    &[false]
                };
                for &poll in polls {
                    let label = format!(
                        "{} {:?} {status} write existing={existing} poll={poll}",
                        dialect.name, dialect.spelling
                    );
                    echo.reset(dialect.echo(status).render_under(
                        "/dns/v1/zones",
                        reads_then(dialect.render.clone(), existing, poll),
                    ));
                    let client = echo_client(&echo, &echo.token_url(), &ctx);
                    echo_round(&label, &client, &secrets, status < 500).await;
                    assert_eq!(
                        echo.log().count(Some("POST"), UPDATE),
                        2,
                        "{label}: the writes did not reach the echo"
                    );
                    if status < 500 {
                        assert!(
                            echo.log().count(Some("GET"), LIST_SETS) > 0,
                            "{label}: the record set listing did not reach the echo"
                        );
                    }
                    if poll {
                        assert!(
                            echo.log().count(Some("GET"), OPERATIONS) > 0,
                            "{label}: the operation was not polled"
                        );
                    }
                }
            }
        }
    }

    // The key ID and the service account ID travel only inside the signed JWT (the `kid` of its
    // header, the `iss` of its claims), base64url-encoded. An IAM service that quotes the
    // decoded JWT back in its error message puts them in plain text: they are redacted too.
    for status in [400, 401] {
        let label = format!("{status} iam decoded jwt");
        echo.reset(
            Echo::new(status)
                .token_path("/no-token-endpoint")
                .render_under(TOKENS, decoded_jwt(status)),
        );
        let client = echo_client(&echo, &echo.url(TOKENS), &ctx);
        let mut texts = Vec::new();
        match client.check(&[zone()]).await {
            Ok(report) => panic!("{label}: check passed without a token: {report:?}"),
            Err(e) => texts.push(format!("{e} | {e:?}")),
        }
        match client
            .add_txt_value(&zone(), &name(), &txt("v1"), None)
            .await
        {
            Ok(outcome) => panic!("{label}: the echo accepted a write: {outcome:?}"),
            Err(e) => texts.push(format!("{e} | {e:?}")),
        }
        assert!(
            echo.log().count(Some("POST"), TOKENS) >= 2,
            "{label}: the IAM service was not reached"
        );
        for text in &texts {
            assert!(
                text.contains(REDACTED),
                "{label}: the decoded JWT did not reach the error: {text}"
            );
            assert_clean(&label, text, &secrets);
        }
    }
}

/// A renderer for the IAM token path that decodes the JWT of the request and answers `status`
/// with its header and claims, in plain text, as the error message.
fn decoded_jwt(status: u16) -> Render {
    Arc::new(move |e: &Echoed| {
        let body: Value = serde_json::from_str(&e.body).unwrap();
        let jwt = body["jwt"].as_str().unwrap();
        let parts: Vec<Value> = jwt
            .split('.')
            .take(2)
            .map(|part| {
                let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(part)
                    .unwrap();
                serde_json::from_slice(&raw).unwrap()
            })
            .collect();
        let kid = parts[0]["kid"].as_str().unwrap();
        let iss = parts[1]["iss"].as_str().unwrap();
        assert_eq!((kid, iss), (CANARY_KEY, CANARY_USER));
        (
            StatusCode::from_u16(status).unwrap(),
            axum::Json(json!({
                "code": 3,
                "message": format!("cannot accept the JWT of key {kid} for account {iss}"),
            })),
        )
            .into_response()
    })
}

/// A renderer that answers the reads like the API (one public zone; no record set, or a TXT set
/// with a foreign value) and every other request, the record set listing included, with
/// `errors`; with `poll`, the write is
/// accepted with an unfinished operation, whose poll then meets the echo.
fn reads_then(errors: Render, existing: bool, poll: bool) -> Render {
    Arc::new(move |e: &Echoed| {
        let ok = |body: Value| (StatusCode::OK, axum::Json(body)).into_response();
        if e.method == Method::POST {
            return if poll {
                ok(json!({"id": "dnsop000000000001", "done": false}))
            } else {
                errors(e)
            };
        }
        if e.path.ends_with("/zones") {
            return ok(json!({"dnsZones": [{
                "id": "dnszone000000000001",
                "zone": "example.org.",
                "publicVisibility": {}
            }]}));
        }
        if e.path.ends_with(":listRecordSets") {
            return errors(e);
        }
        if e.path.ends_with(":getRecordSet") {
            return if existing {
                ok(json!({
                    "name": "_acme-challenge.example.org.",
                    "type": "TXT",
                    "ttl": "60",
                    "data": ["foreign"]
                }))
            } else {
                (
                    StatusCode::NOT_FOUND,
                    axum::Json(json!({"code": 5, "message": "RecordSet not found"})),
                )
                    .into_response()
            };
        }
        ok(json!({"id": "dnszone000000000001", "zone": "example.org.", "publicVisibility": {}}))
    })
}

async fn echo_round(label: &str, client: &YandexCloud, secrets: &[&str], list: bool) {
    let mut texts = vec![format!("{client:?}")];
    match client.check(&[zone()]).await {
        Ok(report) => texts.extend(
            report
                .zones
                .iter()
                .filter_map(|z| z.detail.as_ref().map(|d| d.as_str().to_owned())),
        ),
        Err(e) => texts.push(format!("{e} | {e:?}")),
    }
    let write = match client
        .add_txt_value(&zone(), &name(), &txt("v1"), None)
        .await
    {
        Ok(outcome) => panic!("{label}: the echo accepted a write: {outcome:?}"),
        Err(e) => format!("{e} | {e:?}"),
    };
    assert!(
        write.contains(REDACTED),
        "{label}: the echo did not reach the error: {write}"
    );
    texts.push(write);
    // The record-level write: the strict call with the set as read, or an addition.
    let set = RrSet::new(
        name(),
        RecordType::TXT,
        None,
        [Txt::new("v1 record").unwrap().to_data().unwrap()],
    )
    .unwrap();
    let write = match client.set_rrset(&zone(), &set, Expect::Any).await {
        Ok(outcome) => panic!("{label}: the echo accepted a record-level write: {outcome:?}"),
        Err(e) => format!("{e} | {e:?}"),
    };
    assert!(
        write.contains(REDACTED),
        "{label}: the echo did not reach the record-level error: {write}"
    );
    texts.push(write);
    // The record set listing, where the reads are answered like the API: an error from the
    // echo. (A 5xx answer is retried with back-off; the 4xx passes cover the path.)
    if list {
        match client.list_rrsets(&zone()).await {
            Ok(listing) => panic!("{label}: the echo answered a listing: {listing:?}"),
            Err(e) => texts.push(format!("{e} | {e:?}")),
        }
    }
    for text in &texts {
        assert_clean(label, text, secrets);
    }
}

/// A `TRACE` capture over a success, a renewed token, repeated 401s, a 500 and a key the IAM
/// service refuses: the transport's events are there, and no canary, issued token or JWT is.
#[tokio::test(flavor = "current_thread")]
async fn yandex_cloud_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.key_id = CANARY_KEY.into();
    seed.service_account_id = CANARY_USER.into();
    let mock = YandexCloudMock::start(seed).await;
    let client =
        YandexCloud::new(settings(&mock), credentials_from(canary_key()), &context()).unwrap();
    let mut texts = Vec::new();

    add(&client, "v1").await.unwrap();
    mock.control().revoke_tokens();
    add(&client, "v2").await.unwrap();
    let a = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap();
    client.list_rrsets(&zone()).await.unwrap();
    client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Matches(&a))
        .await
        .unwrap();

    mock.faults()
        .push(Fault::on("GET", GET_SET).always().status(401));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?}"));
    mock.faults().clear();

    mock.faults().push(Fault::on("POST", UPDATE).status(500));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    let mut key = canary_key();
    key["private_key"] = json!(other_test_key().private_pem);
    let wrong = YandexCloud::new(settings(&mock), credentials_from(key), &context()).unwrap();
    let e = wrong.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?} | {wrong:?} | {client:?}"));

    let entries = capture.entries();
    assert!(
        entries.iter().any(|e| e.target == "zonewright::http"),
        "the capture holds no transport event"
    );
    texts.push(capture.text());
    let tokens = mock.control().issued_tokens();
    assert!(tokens.len() >= 2);
    let mut secrets = vec![CANARY_KEY, CANARY_USER];
    secrets.extend(tokens.iter().map(String::as_str));
    for text in &texts {
        assert_clean("yandex_cloud logs and errors", text, &secrets);
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request, token requests included.
#[tokio::test]
async fn yandex_cloud_name_outside_zone_sends_nothing() {
    let (mock, client) = setup().await;
    let value = txt("v1");
    for (zone, name) in [
        ("example.org", "example.net"),
        ("example.org", "badexample.org"),
        ("example.org", "example.org.evil.net"),
        ("a.example.org", "b.example.org"),
    ] {
        let (zone, name) = (dn(zone), dn(name));
        let e = client
            .add_txt_value(&zone, &name, &value, None)
            .await
            .unwrap_err();
        assert!(matches!(e, Error::NameOutsideZone { .. }), "{e:?}");
        let e = client
            .remove_txt_value(&zone, &name, &value)
            .await
            .unwrap_err();
        assert!(matches!(e, Error::NameOutsideZone { .. }), "{e:?}");
        let set = RrSet::new(
            name.clone(),
            RecordType::A,
            None,
            [rd(RecordType::A, "192.0.2.1")],
        )
        .unwrap();
        let errors = [
            client
                .set_rrset(&zone, &set, Expect::Any)
                .await
                .unwrap_err(),
            client
                .delete_rrset(&zone, &name, RecordType::A, Expect::Any)
                .await
                .unwrap_err(),
            client
                .get_rrset(&zone, &name, RecordType::A)
                .await
                .unwrap_err(),
        ];
        for e in errors {
            assert!(matches!(e, Error::NameOutsideZone { .. }), "{e:?}");
        }
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
    assert_eq!(mock.control().tokens_issued(), 0);
}

/// `Created`, `Appended` for a second value, then `AlreadyPresent` without a write.
#[tokio::test]
async fn yandex_cloud_add_is_idempotent() {
    let (mock, client) = setup().await;
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    let before = writes(&mock);
    assert_eq!(
        add(&client, "BBB").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(writes(&mock), before);
    assert_eq!(data(&mock), ["AAA", "BBB"]);
    // The public zone was used, not the private one of the same name listed before it.
    let rrsets = mock.control().rrsets();
    assert_eq!(rrsets.len(), 1);
    assert_eq!(rrsets[0].zone_id, mock.control().zone_id(ZONE));
    assert_eq!(mock.control().tokens_issued(), 1, "the token is cached");
}

/// Removing an absent value next to a foreign one writes nothing; adding and removing our value
/// leaves the foreign value, the TTL and the description as they were. The strict write repeats
/// the set exactly as it was read. A single foreign value is never a reason to delete the set.
#[tokio::test]
async fn yandex_cloud_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(ZONE, NAME, "TXT", "600", &["foreign"]);
    control.set_description(ZONE, NAME, "TXT", Some("set by hand"));
    let original = control.rrset(ZONE, NAME, "TXT").unwrap();

    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 0);
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    let during = control.rrset(ZONE, NAME, "TXT").unwrap();
    assert_eq!(during.ttl, "600");
    assert_eq!(during.description.as_deref(), Some("set by hand"));
    assert_eq!(during.data, ["foreign", "ours"]);
    let body = last_update(&mock);
    let read = json!({
        "name": "_acme-challenge.example.org.",
        "type": "TXT",
        "ttl": "600",
        "data": ["foreign"],
        "description": "set by hand"
    });
    assert_eq!(body["deletions"], json!([read]));
    assert_eq!(
        body["additions"],
        json!([{
            "name": "_acme-challenge.example.org.",
            "type": "TXT",
            "ttl": "600",
            "data": ["foreign", "ours"],
            "description": "set by hand"
        }])
    );
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.rrset(ZONE, NAME, "TXT").unwrap(), original);

    // A single foreign value: nothing is deleted.
    let other = "_acme-challenge.www.example.org";
    control.insert_rrset(ZONE, other, "TXT", "60", &["foreign"]);
    let before = writes(&mock);
    assert_eq!(
        client
            .remove_txt_value(&zone(), &dn(other), &txt("ours"))
            .await
            .unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), before);
    assert_eq!(control.txt(ZONE, other), ["foreign"]);
}

/// The last value is removed with a deletion of the set and no addition.
#[tokio::test]
async fn yandex_cloud_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().rrsets().is_empty());
    let body = last_update(&mock);
    assert_eq!(body["deletions"].as_array().unwrap().len(), 1);
    assert_eq!(body["additions"], json!([]));
}

#[tokio::test]
async fn yandex_cloud_remove_is_idempotent() {
    let (mock, client) = setup().await;
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    add(&client, "AAA").await.unwrap();
    add(&client, "BBB").await.unwrap();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    let before = writes(&mock);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), before);
    assert_eq!(
        remove(&client, "BBB").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(
        remove(&client, "BBB").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert!(mock.control().rrsets().is_empty());
}

/// Two clients sharing a `Context` add to one name at once, the first write delayed: both values
/// end up in the set, and neither write was refused.
#[tokio::test]
async fn yandex_cloud_concurrent_adds_are_serialized() {
    let mock = YandexCloudMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, &ctx);
    let b = client_with(&mock, &ctx);
    mock.faults()
        .push(Fault::on("POST", UPDATE).delay(Duration::from_millis(300)));
    let (zone, name, aaa, bbb) = (zone(), name(), txt("AAA"), txt("BBB"));
    let (ra, rb) = tokio::join!(
        a.add_txt_value(&zone, &name, &aaa, None),
        b.add_txt_value(&zone, &name, &bbb, None),
    );
    let mut outcomes = [ra.unwrap(), rb.unwrap()];
    outcomes.sort_by_key(|o| format!("{o:?}"));
    assert_eq!(outcomes, [AddOutcome::Appended, AddOutcome::Created]);
    let mut values = data(&mock);
    values.sort();
    assert_eq!(values, ["AAA", "BBB"]);
    assert_eq!(writes(&mock), 2);
}

/// A foreign change between the read and the write is not lost, however the provider reports
/// the failed condition: the strict write is refused, the client reads again and repeats the
/// operation once; a second refusal is a retryable `Conflict` with nothing written.
#[tokio::test]
async fn yandex_cloud_concurrent_change_is_conflict() {
    for mode in [StrictFailure::Http, StrictFailure::Operation] {
        let (mock, client) = setup().await;
        mock.control().set_strict_failure(mode);
        add(&client, "AAA").await.unwrap();

        // One foreign change: the repeat succeeds and keeps it.
        let hook = mock.control().clone();
        mock.faults().push(Fault::on("POST", UPDATE).run(move || {
            hook.append_txt(ZONE, NAME, "foreign1");
        }));
        assert_eq!(
            add(&client, "BBB").await.unwrap(),
            AddOutcome::Appended,
            "{mode:?}"
        );
        assert_eq!(data(&mock), ["AAA", "foreign1", "BBB"], "{mode:?}");

        // A foreign change before each of the two writes: `Conflict`, nothing of ours written.
        let hook = mock.control().clone();
        let n = Arc::new(std::sync::atomic::AtomicU32::new(0));
        mock.faults()
            .push(Fault::on("POST", UPDATE).times(2).run(move || {
                let i = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                hook.append_txt(ZONE, NAME, &format!("foreign-r{i}"));
            }));
        let before = writes(&mock);
        let e = add(&client, "CCC").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Conflict, "{mode:?} {e:?}");
        assert!(e.is_retryable());
        assert_eq!(writes(&mock), before + 2, "{mode:?}");
        assert_eq!(
            data(&mock),
            ["AAA", "foreign1", "BBB", "foreign-r0", "foreign-r1"],
            "{mode:?}"
        );

        // A removal meets a foreign change: the foreign value survives, ours goes.
        let hook = mock.control().clone();
        mock.faults().push(Fault::on("POST", UPDATE).run(move || {
            hook.append_txt(ZONE, NAME, "foreign2");
        }));
        assert_eq!(
            remove(&client, "AAA").await.unwrap(),
            RemoveOutcome::Removed,
            "{mode:?}"
        );
        assert_eq!(
            data(&mock),
            ["foreign1", "BBB", "foreign-r0", "foreign-r1", "foreign2"],
            "{mode:?}"
        );

        // A set created by someone else between the read and our create.
        let other = "_acme-challenge.www.example.org";
        let hook = mock.control().clone();
        mock.faults().push(Fault::on("POST", UPDATE).run(move || {
            hook.append_txt(ZONE, other, "foreign3");
        }));
        assert_eq!(
            client
                .add_txt_value(&zone(), &dn(other), &txt("DDD"), None)
                .await
                .unwrap(),
            AddOutcome::Appended,
            "{mode:?}"
        );
        assert_eq!(mock.control().txt(ZONE, other), ["foreign3", "DDD"]);

        // The last value is about to be deleted when someone adds another: it survives.
        let lone = "_acme-challenge.lone.example.org";
        client
            .add_txt_value(&zone(), &dn(lone), &txt("EEE"), None)
            .await
            .unwrap();
        let hook = mock.control().clone();
        mock.faults().push(Fault::on("POST", UPDATE).run(move || {
            hook.append_txt(ZONE, lone, "foreign4");
        }));
        assert_eq!(
            client
                .remove_txt_value(&zone(), &dn(lone), &txt("EEE"))
                .await
                .unwrap(),
            RemoveOutcome::Removed,
            "{mode:?}"
        );
        assert_eq!(mock.control().txt(ZONE, lone), ["foreign4"]);
    }
}

/// The zone is deleted and created again under a new identifier while the client has the old
/// one cached. A read whose `404` cannot tell a missing zone from a missing set confirms the
/// zone, finds it gone, looks it up again and repeats the read: a removal never reports
/// `NotPresent` for a value that is there. A write that meets the stale identifier is refused,
/// the new read finds the zone under its new identifier, and the operation runs once more.
#[tokio::test]
async fn yandex_cloud_stale_zone_id() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for value in ["v1", "v2"] {
        add(&client, value).await.unwrap();
    }
    let lookups = || mock.log().count(Some("GET"), ZONES);
    assert_eq!(lookups(), 1);

    control.recreate_zone(ZONE);
    assert_eq!(remove(&client, "v1").await.unwrap(), RemoveOutcome::Removed);
    assert_eq!(lookups(), 2);
    control.recreate_zone(ZONE);
    assert_eq!(add(&client, "v3").await.unwrap(), AddOutcome::Appended);
    assert_eq!(data(&mock), ["v2", "v3"]);

    // A missing set under a cached identifier: the zone is confirmed, not looked up again.
    let other = dn("_acme-challenge.www.example.org");
    let before = (lookups(), zone_gets(&mock));
    assert_eq!(
        client
            .add_txt_value(&zone(), &other, &txt("w1"), None)
            .await
            .unwrap(),
        AddOutcome::Created
    );
    assert_eq!((lookups(), zone_gets(&mock)), (before.0, before.1 + 1));

    // The zone is recreated between the read and the write.
    let hook = control.clone();
    mock.faults().push(Fault::on("POST", UPDATE).run(move || {
        hook.recreate_zone(ZONE);
    }));
    assert_eq!(add(&client, "v4").await.unwrap(), AddOutcome::Appended);
    assert_eq!(data(&mock), ["v2", "v3", "v4"]);
    let hook = control.clone();
    mock.faults().push(Fault::on("POST", UPDATE).run(move || {
        hook.recreate_zone(ZONE);
    }));
    assert_eq!(remove(&client, "v4").await.unwrap(), RemoveOutcome::Removed);
    assert_eq!(data(&mock), ["v2", "v3"]);
}

/// Every operation is offered; a record type outside the record-level list (the types the
/// record types page does not describe, other than TLSA, which the live API was observed to
/// accept on 2026-12-06) is `UnsupportedRecordType` for get, set and delete, before any request.
#[tokio::test]
async fn yandex_cloud_unsupported_operations_send_nothing() {
    let (mock, client) = setup().await;
    let caps = client.capabilities();
    for operation in [
        zonewright::Operation::ListRrsets,
        zonewright::Operation::GetRrset,
        zonewright::Operation::SetRrset,
        zonewright::Operation::DeleteRrset,
        zonewright::Operation::AddTxtValue,
        zonewright::Operation::RemoveTxtValue,
        zonewright::Operation::ListZones,
    ] {
        assert!(caps.supports(operation), "{operation}");
    }
    let unknown = RecordData::parse(RecordType::from_code(65_280), "\\# 1 00").unwrap();
    for (rtype, data) in [
        (
            RecordType::DNAME,
            rd(RecordType::DNAME, "target.example.net."),
        ),
        (RecordType::SSHFP, rd(RecordType::SSHFP, "1 1 abcd")),
        (
            RecordType::ALIAS,
            rd(RecordType::ALIAS, "target.example.net."),
        ),
        (RecordType::from_code(65_280), unknown),
    ] {
        let set = RrSet::new(dn(REC), rtype, None, [data]).unwrap();
        let errors = [
            client
                .get_rrset(&zone(), &dn(REC), rtype)
                .await
                .unwrap_err(),
            client
                .set_rrset(&zone(), &set, Expect::Any)
                .await
                .unwrap_err(),
            client
                .delete_rrset(&zone(), &dn(REC), rtype, Expect::Any)
                .await
                .unwrap_err(),
        ];
        for e in errors {
            assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{rtype}: {e:?}");
        }
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

/// Every write is sent exactly once, whatever happens: a 502, a 429 and a 401 on the strict
/// call each end the operation, which a repeat starts again with a read.
#[tokio::test]
async fn yandex_cloud_writes_are_sent_once() {
    let (mock, client) = setup().await;
    // A create, an update and a delete, each answered 502, 429 and 401.
    let cases: [(&str, u16); 3] = [("502", 502), ("429", 429), ("401", 401)];
    for (label, status) in cases {
        for step in ["create", "update", "delete"] {
            if step != "create" {
                add(&client, "AAA").await.unwrap();
            }
            let fault = Fault::on("POST", UPDATE);
            mock.faults().push(if status == 429 {
                fault.rate_limited("1")
            } else {
                fault.status(status)
            });
            let before = writes(&mock);
            let state = data(&mock);
            let e = match step {
                "create" => add(&client, "AAA").await.unwrap_err(),
                "update" => add(&client, "BBB").await.unwrap_err(),
                _ => remove(&client, "AAA").await.unwrap_err(),
            };
            let expected = match status {
                429 => ErrorKind::RateLimited,
                _ => ErrorKind::Transient,
            };
            assert_eq!(e.kind(), expected, "{label} {step}: {e:?}");
            assert_eq!(writes(&mock), before + 1, "{label} {step}");
            assert_eq!(data(&mock), state, "{label} {step}");
            // The repeat converges.
            match step {
                "create" => assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created),
                "update" => {
                    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
                    remove(&client, "BBB").await.unwrap();
                }
                _ => {}
            }
            remove(&client, "AAA").await.unwrap();
            assert!(mock.control().rrsets().is_empty(), "{label} {step}");
        }
    }
}

// ---- Record sets and operations ----------------------------------------------------------------

/// The first value creates the set: the name absolute, lowercase, with the trailing dot (the
/// form the live API was observed to store as sent on 2026-12-06; a name without the dot is
/// taken as relative to the zone), the configured TTL as a string, the value unquoted; no
/// deletion.
#[tokio::test]
async fn yandex_cloud_add_creates_rrset() {
    let (mock, client) = setup().await;
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    let body = last_update(&mock);
    assert_eq!(body["deletions"], json!([]));
    assert_eq!(
        body["additions"],
        json!([{
            "name": "_acme-challenge.example.org.",
            "type": "TXT",
            "ttl": "60",
            "data": ["AAA"],
        }])
    );
    let read = mock.log().matching(Some("GET"), GET_SET).pop().unwrap();
    assert_eq!(
        read.query.as_deref(),
        Some("name=_acme-challenge.example.org.&type=TXT")
    );
    let set = mock.control().rrset(ZONE, NAME, "TXT").unwrap();
    assert_eq!(set.ttl, "60");

    // A TTL given by the caller is used for a new set only.
    let other = dn("_acme-challenge.www.example.org");
    let ttl = RrsetTtl::from_secs(300).unwrap();
    client
        .add_txt_value(&zone(), &other, &txt("BBB"), Some(ttl))
        .await
        .unwrap();
    client
        .add_txt_value(
            &zone(),
            &other,
            &txt("CCC"),
            Some(RrsetTtl::from_secs(900).unwrap()),
        )
        .await
        .unwrap();
    let set = mock
        .control()
        .rrset(ZONE, "_acme-challenge.www.example.org", "TXT")
        .unwrap();
    assert_eq!(set.ttl, "300");

    // A name given with uppercase letters is sent lowercase: the API refuses an uppercase one.
    client
        .add_txt_value(
            &zone(),
            &DomainName::parse("_ACME-Challenge.Upper.Example.ORG").unwrap(),
            &txt("DDD"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        last_update(&mock)["additions"][0]["name"],
        "_acme-challenge.upper.example.org."
    );

    // The zone apex is addressed by the zone's own name, never as `@`.
    client
        .add_txt_value(&zone(), &zone(), &txt("apex"), None)
        .await
        .unwrap();
    assert_eq!(last_update(&mock)["additions"][0]["name"], "example.org.");
    assert_eq!(mock.control().txt(ZONE, ZONE), ["apex"]);
    let read = mock.log().matching(Some("GET"), GET_SET).pop().unwrap();
    assert_eq!(read.query.as_deref(), Some("name=example.org.&type=TXT"));
    // No request names a record set in another form.
    for entry in mock.log().matching(Some("GET"), GET_SET) {
        let query = entry.query.unwrap_or_default();
        assert!(query.contains(".example.org.&") || query.starts_with("name=example.org.&"));
    }
}

/// A refusal carries the gRPC `code` of the error body, in decimal, and a failed operation the
/// `code` of its `error`; the kinds do not change.
#[tokio::test]
async fn yandex_cloud_refusal_carries_the_provider_code() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", UPDATE).respond(
        400,
        r#"{"code":3,"message":"invalid record set","details":[]}"#,
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("3"));
    // The mock's failed operation has code 9.
    mock.control().fail_next_operation("quota exceeded");
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("9"));
    mock.faults()
        .push(Fault::on("POST", UPDATE).respond(400, r#"{"message":"invalid"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code(), None);
}

/// A code that echoes the key ID or the service account ID is not carried, in an error body or
/// in a failed operation, and neither appears in the error. The codes are numbers, so both IDs
/// are numeric here.
#[tokio::test]
async fn yandex_cloud_provider_code_never_carries_a_credential() {
    let mut seed = Seed::standard();
    seed.key_id = "5566778899".into();
    seed.service_account_id = "6677889900".into();
    let mock = YandexCloudMock::start(seed.clone()).await;
    let client = YandexCloud::new(
        settings(&mock),
        credentials_from(seed.authorized_key(&test_key().private_pem)),
        &context(),
    )
    .unwrap();
    for secret in [&seed.key_id, &seed.service_account_id] {
        let body = format!(r#"{{"code":{secret},"message":"refused","details":[]}}"#);
        mock.faults()
            .push(Fault::on("POST", UPDATE).respond(400, body));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
        assert_eq!(e.provider_code(), None, "{secret}");
        let text = format!("{e} | {e:?}");
        assert!(!text.contains(secret.as_str()), "{text}");
    }
}

/// The operation is polled until it is done; an operation that finishes with an error is
/// `Rejected` with the provider's message and nothing changed; a poll that fails with a server
/// error is followed by another; a poll that is refused is `Transient`, and the repeat converges.
#[tokio::test]
async fn yandex_cloud_operations_are_polled() {
    let (mock, client) = setup().await;
    mock.control().set_operation_polls(3);
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), OPERATIONS), 3);
    mock.control().set_operation_polls(0);
    add(&client, "BBB").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), OPERATIONS), 3, "done at once");

    mock.control().set_operation_polls(1);
    mock.control().fail_next_operation("quota exceeded");
    let e = add(&client, "CCC").await.unwrap_err();
    match &e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(*status, None);
            assert_eq!(detail.as_str(), "quota exceeded");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(data(&mock), ["AAA", "BBB"]);

    // One look fails with all its attempts (three answers 500): the polling goes on, and the
    // next look finds the operation done.
    let looks = mock.log().count(Some("GET"), OPERATIONS);
    mock.faults()
        .push(Fault::on("GET", OPERATIONS).times(3).status(500));
    assert_eq!(add(&client, "CCC").await.unwrap(), AddOutcome::Appended);
    assert_eq!(mock.log().count(Some("GET"), OPERATIONS), looks + 4);

    // A look that fails in a way another look cannot cure ends the polling at once.
    let looks = mock.log().count(Some("GET"), OPERATIONS);
    mock.faults().push(Fault::on("GET", OPERATIONS).status(403));
    let e = add(&client, "DDD").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), OPERATIONS), looks + 1);
    // The write was accepted; its outcome is unknown to the client. A repeat converges.
    assert_eq!(
        add(&client, "DDD").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
}

/// An operation that never finishes keeps the add waiting through look after look, and the
/// write is sent once. That the looks are bounded, and that the add then ends with `Transient`,
/// is the unit test `an_operation_that_keeps_running_is_transient_after_the_last_look` in
/// `src/providers/yandex_cloud/api.rs` with a lowered bound: the production bound of 60 looks at the 250 ms floor takes 15
/// seconds.
#[tokio::test]
async fn yandex_cloud_unfinished_operation_keeps_being_polled() {
    let (mock, client) = setup().await;
    mock.control().set_operation_polls(u32::MAX);
    let polled = async {
        let deadline = Instant::now() + Duration::from_secs(10);
        while mock.log().count(Some("GET"), OPERATIONS) < 3 {
            assert!(Instant::now() < deadline, "the client stopped polling");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        outcome = add(&client, "AAA") => {
            panic!("the add ended while its operation was running: {outcome:?}")
        }
        () = polled => {}
    }
    assert_eq!(writes(&mock), 1);
}

/// The TXT dialect: quoted character-strings are joined, and data the rule cannot decode is a
/// foreign value written back unchanged (`yandex_cloud_txt_levels_agree` has every spelling).
#[tokio::test]
async fn yandex_cloud_txt_dialect() {
    let (mock, client) = setup().await;
    let undecodable = "\"a\" b \"";
    mock.control().insert_rrset(
        ZONE,
        NAME,
        "TXT",
        "60",
        &["\"part1\" \"part2\"", undecodable],
    );
    assert_eq!(
        add(&client, "part1part2").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        remove(&client, "part1part2").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(data(&mock), [undecodable]);
    assert_eq!(add(&client, "plain").await.unwrap(), AddOutcome::Appended);
    assert_eq!(data(&mock), [undecodable, "plain"]);
}

/// The TTL a caller requests may be anything the API accepts, 0 to 2147483647, not only the
/// range of the `ttl` setting.
#[tokio::test]
async fn yandex_cloud_caller_ttl_covers_the_api_range() {
    let (mock, client) = setup().await;
    for (i, secs) in [0u32, 30, 604_801, 2_147_483_647].into_iter().enumerate() {
        let name = dn(&format!("_acme-challenge.t{i}.example.org"));
        let outcome = client
            .add_txt_value(
                &zone(),
                &name,
                &txt("AAA"),
                Some(RrsetTtl::from_secs(secs).unwrap()),
            )
            .await
            .unwrap();
        assert_eq!(outcome, AddOutcome::Created, "{secs}");
        let set = mock
            .control()
            .rrset(ZONE, &format!("_acme-challenge.t{i}.example.org"), "TXT")
            .unwrap();
        assert_eq!(set.ttl, secs.to_string());
    }
    let caps = &ProviderId::YandexCloud.meta().capabilities;
    assert!(caps.ttl.accepts(0) && caps.ttl.accepts(2_147_483_647));
}

/// A foreign value that the client can decode but stores in another form (two quoted
/// character-strings) is written back exactly as read, never re-encoded, when a value is added
/// next to it or removed from beside it.
#[tokio::test]
async fn yandex_cloud_kept_values_are_written_as_read() {
    let (mock, client) = setup().await;
    let foreign = "\"for\" \"eign\"";
    mock.control()
        .insert_rrset(ZONE, NAME, "TXT", "60", &[foreign]);
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    assert_eq!(data(&mock), [foreign, "ours"]);
    assert_eq!(
        last_update(&mock)["additions"][0]["data"],
        json!([foreign, "ours"])
    );
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(data(&mock), [foreign]);
    assert_eq!(last_update(&mock)["additions"][0]["data"], json!([foreign]));
}

/// After `updateRecordSets` was accepted (200), an answer whose operation cannot be read leaves
/// the outcome unknown: `Transient`, not `Protocol` (design section 3.7), and not repeated.
#[tokio::test]
async fn yandex_cloud_unreadable_operation_after_accepted_write_is_transient() {
    let (mock, client) = setup().await;
    for (label, body) in [
        ("not json", "not json".to_owned()),
        ("no operation", r#"{"unexpected":true}"#.to_owned()),
        (
            "unsafe id",
            json!({"id": "../op", "done": false}).to_string(),
        ),
    ] {
        let before = writes(&mock);
        mock.faults()
            .push(Fault::on("POST", UPDATE).respond(200, body));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient, "{label}: {e:?}");
        assert_eq!(writes(&mock), before + 1, "{label}: sent once");
    }
}

/// A record set holds at most 100 values: the 101st is refused before the write.
#[tokio::test]
async fn yandex_cloud_rrset_value_limit() {
    let (mock, client) = setup().await;
    let values: Vec<String> = (0..100).map(|i| format!("v{i}")).collect();
    let values: Vec<&str> = values.iter().map(String::as_str).collect();
    mock.control()
        .insert_rrset(ZONE, NAME, "TXT", "60", &values);
    let e = add(&client, "one-too-many").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), 0);
    assert_eq!(remove(&client, "v7").await.unwrap(), RemoveOutcome::Removed);
}

/// Record sets of another type at the same name are never touched.
#[tokio::test]
async fn yandex_cloud_other_types_at_the_name_are_untouched() {
    let (mock, client) = setup().await;
    mock.control()
        .insert_rrset(ZONE, NAME, "A", "300", &["192.0.2.1"]);
    let before = mock.control().rrset(ZONE, NAME, "A").unwrap();
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(
        remove(&client, "BBB").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(mock.control().rrset(ZONE, NAME, "A").unwrap(), before);
    assert!(mock.control().rrset(ZONE, NAME, "TXT").is_none());
}

/// A refusal of the strict write with the set unchanged is that refusal: `Rejected` with the
/// status and the provider's message. An answer outside the error mapping is `Protocol`.
#[tokio::test]
async fn yandex_cloud_refusals_are_rejected() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", UPDATE).respond(
        400,
        r#"{"code":3,"message":"data element is too long","details":[]}"#,
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    match e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(status, Some(400));
            assert_eq!(detail.as_str(), "data element is too long");
        }
        other => panic!("{other:?}"),
    }
    assert!(mock.control().rrsets().is_empty());
    mock.faults()
        .push(Fault::on("GET", GET_SET).respond(418, r#"{"code":2,"message":"teapot"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(e.to_string().contains("status 418: teapot"), "{e}");
    // A record set answer of an unexpected shape is never written back.
    mock.control().insert_rrset(ZONE, NAME, "TXT", "60", &["x"]);
    mock.faults().push(Fault::on("GET", GET_SET).respond(
        200,
        r#"{"name":"_acme-challenge.example.org.","type":"TXT","ttl":"60"}"#,
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 1);
}

// ---- Zones -------------------------------------------------------------------------------------

/// The zone is found on a later page of the folder listing.
#[tokio::test]
async fn yandex_cloud_zone_lookup_reads_every_page() {
    let (mock, client) = setup().await;
    mock.control().set_page_size(1);
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), ZONES), 2);
    let first = mock.log().matching(Some("GET"), ZONES)[0].clone();
    let query = first.query.unwrap();
    assert!(query.contains("folderId=b1gtestfolder000001"), "{query}");
    assert!(query.contains("pageSize=1000"), "{query}");
    let second = mock.log().matching(Some("GET"), ZONES)[1].clone();
    assert!(second.query.unwrap().contains("pageToken=1"));
}

/// A listing that cannot be read whole is an error, never a shorter result: a page that does
/// not parse, and a page token that does not advance.
#[tokio::test]
async fn yandex_cloud_truncated_listing_is_protocol() {
    let (mock, client) = setup().await;
    mock.control().set_page_size(1);
    mock.faults().push(
        Fault::on("GET", ZONES)
            .skip(1)
            .respond(200, r#"{"dnsZones":[{"id":"#),
    );
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults().push(
        Fault::on("GET", ZONES)
            .always()
            .respond(200, r#"{"dnsZones":[],"nextPageToken":"same"}"#),
    );
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults().clear();
    // An empty folder is an empty answer in proto3 JSON, not a truncated one.
    mock.faults()
        .push(Fault::on("GET", ZONES).respond(200, "{}"));
    assert!(client.list_zones().await.unwrap().is_empty());
}

/// `list_zones` returns the public zones of the folder, all pages, once each, sorted; the
/// identifiers are cached.
#[tokio::test]
async fn yandex_cloud_list_zones_public_all_pages() {
    let mut seed = Seed::standard();
    seed.zones.push(SeedZone {
        zone: "private.example.".into(),
        public: false,
    });
    seed.zones.push(SeedZone {
        zone: "example.net.".into(),
        public: true,
    });
    let (mock, client) = setup_with(seed).await;
    mock.control().set_page_size(1);
    let zones: Vec<DomainName> = client
        .list_zones()
        .await
        .unwrap()
        .into_iter()
        .map(|z| z.name)
        .collect();
    assert_eq!(zones, [dn("example.net"), zone()]);
    assert_eq!(mock.log().count(Some("GET"), ZONES), 4);
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        mock.log().count(Some("GET"), ZONES),
        4,
        "the zone was cached"
    );
}

#[tokio::test]
async fn yandex_cloud_zone_not_found() {
    let (mock, client) = setup().await;
    let missing = dn("example.net");
    let name = dn("_acme-challenge.example.net");
    let e = client
        .add_txt_value(&missing, &name, &txt("A"), None)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    let e = client
        .remove_txt_value(&missing, &name, &txt("A"))
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// Only a public zone is used (design section 11.3): a zone held as a private zone only is not
/// found, with a detail; two public zones of one name are `Config`, and `check` says why.
#[tokio::test]
async fn yandex_cloud_zone_selection() {
    let mut seed = Seed::standard();
    seed.zones = vec![SeedZone {
        zone: "example.org.".into(),
        public: false,
    }];
    let (mock, client) = setup_with(seed).await;
    let report = client.check(&[zone()]).await.unwrap();
    assert!(!report.zones[0].found);
    assert!(
        report.zones[0]
            .detail
            .as_ref()
            .unwrap()
            .as_str()
            .contains("private"),
        "{report:?}"
    );
    let e = add(&client, "A").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");

    mock.control().insert_zone(ZONE, true);
    mock.control().insert_zone(ZONE, true);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(!report.zones[0].found);
    assert!(
        report.zones[0]
            .detail
            .as_ref()
            .unwrap()
            .as_str()
            .contains("zone_ids"),
        "{report:?}"
    );
    let e = add(&client, "A").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// A zone that the listing holds twice, under one identifier, is one zone and not a name that
/// two zones carry: the operations work, `check` finds the zone, and `list_zones` lists the
/// name once and caches its identifier.
#[tokio::test]
async fn yandex_cloud_a_zone_listed_twice_is_one_zone() {
    let (mock, client) = setup().await;
    let id = mock.control().zone_id(ZONE);
    let entry = serde_json::json!({
        "id": id, "folderId": "b1gtestfolder000001", "name": "zone-1",
        "zone": "example.org.", "publicVisibility": {},
    });
    let body = serde_json::json!({"dnsZones": [entry.clone(), entry]});
    mock.faults().push(
        Fault::on("GET", ZONES)
            .always()
            .respond(200, body.to_string()),
    );
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found, "{:?}", report.zones[0]);
    assert!(report.zones[0].detail.is_none());

    // A new client, so that nothing is cached: the listing caches the identifier, and the
    // operation after it looks nothing up.
    let client = client_with(&mock, &context());
    let zones = client.list_zones().await.unwrap();
    assert_eq!(zones.len(), 1);
    assert_eq!(zones[0].name, zone());
    let lookups = mock.log().count(Some("GET"), ZONES);
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    assert_eq!(mock.log().count(Some("GET"), ZONES), lookups);
    assert_eq!(mock.control().txt(ZONE, NAME).len(), 2);
}

/// A name that a second public zone of the folder now carries loses the identifier cached for
/// it when `list_zones` sees both: the operation after it is `Config` and writes nothing, where
/// it would have gone on with the identifier cached before (design section 3.8).
#[tokio::test]
async fn yandex_cloud_list_zones_forgets_a_name_that_became_ambiguous() {
    let (mock, client) = setup().await;
    assert_eq!(client.list_zones().await.unwrap().len(), 1);
    mock.control().insert_zone(ZONE, true);
    let zones = client.list_zones().await.unwrap();
    assert_eq!(zones.len(), 1);
    assert_eq!(zones[0].name, zone());
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// A name whose configured zone ID the lookup refuses (the ID of a zone of another name, or of
/// no zone) is not cached by `list_zones` from the folder's own public zone of that name: the
/// operation after the listing fails as the one before it did and writes nothing (design
/// section 3.8).
#[tokio::test]
async fn yandex_cloud_list_zones_caches_no_stand_in_for_a_refused_configured_zone() {
    let mock = YandexCloudMock::start(Seed::standard()).await;
    let other = mock.control().insert_zone("example.net", true);
    for configured in [other, "dns0000000000missing".to_owned()] {
        let mut config = settings(&mock);
        config.zone_ids = Some(
            [(ZONE.to_owned(), configured.clone())]
                .into_iter()
                .collect(),
        );
        let client =
            YandexCloud::new(config, credentials(&test_key().private_pem), &context()).unwrap();
        let before = add(&client, "AAA").await.unwrap_err().kind();
        let listed = client.list_zones().await.unwrap();
        assert!(listed.iter().all(|z| z.name != zone()), "{configured}");
        let after = add(&client, "AAA").await.unwrap_err();
        assert_eq!(after.kind(), before, "{configured}: {after:?}");
        assert_eq!(writes(&mock), 0, "{configured}");
    }
}

/// Zones with a configured ID (design section 11.3) are used by that ID after it was verified
/// against the zone's name, without a folder; a configured ID of another zone is `Config`.
#[tokio::test]
async fn yandex_cloud_configured_zone_ids() {
    let mock = YandexCloudMock::start(Seed::standard()).await;
    let id = mock.control().zone_id(ZONE);
    let mut config = settings(&mock);
    config.folder_id = None;
    config.zone_ids = Some([(ZONE.to_owned(), id.clone())].into_iter().collect());
    let client = YandexCloud::new(
        config.clone(),
        credentials(&test_key().private_pem),
        &context(),
    )
    .unwrap();
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.log().count(Some("GET"), ZONES), 0);
    assert_eq!(zone_gets(&mock), 1);
    assert_eq!(
        client
            .list_zones()
            .await
            .unwrap()
            .into_iter()
            .map(|z| z.name)
            .collect::<Vec<_>>(),
        [zone()]
    );
    // Another zone without an ID and without a folder is not found.
    let report = client.check(&[zone(), dn("example.net")]).await.unwrap();
    assert!(report.zones[0].found);
    assert!(!report.zones[1].found);

    // From stored configuration, `zone_ids` as an object or as its JSON text.
    for zone_ids in [json!({ ZONE: id }), json!(json!({ ZONE: id }).to_string())] {
        let settings = json!({
            "zone_ids": zone_ids,
            "dns_url": mock.dns_url(),
            "iam_url": mock.iam_url(),
            "operation_url": mock.operation_url(),
        });
        let creds =
            json!({"authorized_key": Seed::standard().authorized_key(&test_key().private_pem)});
        let any = AnyProvider::from_json(
            ProviderId::YandexCloud,
            &settings.to_string(),
            &SecretString::from(creds.to_string()),
            &context(),
        )
        .unwrap();
        assert!(any.check(&[zone()]).await.unwrap().zones[0].found);
    }

    // The ID of another zone.
    let other = mock.control().insert_zone("example.net", true);
    config.zone_ids = Some([(ZONE.to_owned(), other)].into_iter().collect());
    let client =
        YandexCloud::new(config, credentials(&test_key().private_pem), &context()).unwrap();
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
}

/// `check` lists the folder once for all the zones it is given that have no configured ID, and
/// not at all when every zone has one; a zone with a configured ID is looked up by that ID.
#[tokio::test]
async fn yandex_cloud_check_lists_the_folder_once() {
    let (mock, client) = setup().await;
    let report = client
        .check(&[zone(), dn("missing.example"), dn("example.net")])
        .await
        .unwrap();
    assert_eq!(report.zones.len(), 3);
    assert!(report.zones[0].found);
    assert_eq!(mock.log().count(Some("GET"), ZONES), 1);

    let id = mock.control().zone_id(ZONE);
    let mut config = settings(&mock);
    config.zone_ids = Some([(ZONE.to_owned(), id)].into_iter().collect());
    let client =
        YandexCloud::new(config, credentials(&test_key().private_pem), &context()).unwrap();
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found);
    assert_eq!(mock.log().count(Some("GET"), ZONES), 1);
    assert_eq!(zone_gets(&mock), 1);
    let report = client
        .check(&[dn("missing.example"), zone(), dn("example.net")])
        .await
        .unwrap();
    assert!(report.zones[1].found);
    assert_eq!(mock.log().count(Some("GET"), ZONES), 2);
    assert_eq!(zone_gets(&mock), 2);
}

#[tokio::test]
async fn yandex_cloud_check_reports_zones() {
    let (mock, client) = setup().await;
    let report = client
        .check(&[zone(), dn("missing.example")])
        .await
        .unwrap();
    assert!(report.credentials_verified);
    assert_eq!(report.zones.len(), 2);
    assert_eq!(report.zones[0].zone, zone());
    assert!(report.zones[0].found);
    assert!(report.zones[0].detail.is_none());
    assert!(!report.zones[1].found);
    // Without zones the credentials are still verified: a token is obtained.
    let (mock2, client2) = setup().await;
    let report = client2.check(&[]).await.unwrap();
    assert!(report.credentials_verified);
    assert!(report.zones.is_empty());
    assert_eq!(mock2.control().tokens_issued(), 1);
    // A cached token proves nothing about the key now: every `check` exchanges a new JWT.
    client2.check(&[]).await.unwrap();
    assert_eq!(mock2.control().tokens_issued(), 2);
    add(&client2, "AAA").await.unwrap();
    assert_eq!(
        mock2.control().tokens_issued(),
        2,
        "the new token is cached"
    );
    // `check` looks zones up afresh every time, in one listing per call.
    client.check(&[zone()]).await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), ZONES), 2);
}

// ---- Authentication ----------------------------------------------------------------------------

fn decode_part(part: &str) -> Value {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// The JWT: `typ`, `alg` PS256 and `kid` in the header; `iss`, `aud` (the token URL), `iat` and
/// `exp` one hour later in the claims; the mock verified its signature. The API gets the IAM
/// token as a bearer token.
#[tokio::test]
async fn yandex_cloud_jwt_and_token_request_shape() {
    let (mock, client) = setup().await;
    client.check(&[zone()]).await.unwrap();
    let request = mock.log().matching(Some("POST"), TOKENS).pop().unwrap();
    let body = request.body_json().unwrap();
    assert_eq!(body.as_object().unwrap().len(), 1);
    let jwt = body["jwt"].as_str().unwrap();
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(
        decode_part(parts[0]),
        json!({"typ": "JWT", "alg": "PS256", "kid": "ajetestkey0000000001"})
    );
    let claims = decode_part(parts[1]);
    assert_eq!(claims["iss"], "ajetestsa00000000001");
    assert_eq!(claims["aud"], mock.iam_url());
    let (iat, exp) = (
        claims["iat"].as_i64().unwrap(),
        claims["exp"].as_i64().unwrap(),
    );
    assert_eq!(exp - iat, 3300);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!((iat - now).abs() < 60);
    let api = mock.log().matching(Some("GET"), ZONES).pop().unwrap();
    assert_eq!(
        api.header("authorization").unwrap(),
        format!("Bearer {}", mock.control().issued_tokens()[0])
    );
    assert!(request.header("authorization").is_none());
}

#[tokio::test]
async fn yandex_cloud_token_is_cached() {
    let (mock, client) = setup().await;
    for i in 0..5 {
        add(&client, &format!("V{i}")).await.unwrap();
    }
    assert_eq!(mock.control().tokens_issued(), 1);
}

/// A token whose stated expiry is already reached, which is what a host clock that runs ahead
/// makes of any token, is not fetched again for every request: it is kept for the floor of the
/// token cache (design section 5.7), and the requests of two operations share it.
#[tokio::test]
async fn yandex_cloud_token_stated_expired_is_not_fetched_for_every_request() {
    let (mock, client) = setup().await;
    mock.control().set_token_ttl(0);
    add(&client, "A1").await.unwrap();
    add(&client, "A2").await.unwrap();
    let api_requests = mock.log().count(None, "/dns/**") + mock.log().count(None, "/operations/**");
    assert!(api_requests >= 4);
    assert_eq!(mock.control().tokens_issued(), 1);
}

/// A revoked token is answered 401; the client signs a new JWT, obtains a new token and repeats
/// the read.
#[tokio::test]
async fn yandex_cloud_rejected_token_is_renewed() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    mock.control().revoke_tokens();
    add(&client, "BBB").await.unwrap();
    assert_eq!(mock.control().tokens_issued(), 2);
    let jwts: Vec<String> = mock
        .log()
        .matching(Some("POST"), TOKENS)
        .iter()
        .map(|r| r.body_json().unwrap()["jwt"].as_str().unwrap().to_owned())
        .collect();
    assert_ne!(jwts[0], jwts[1], "every exchange signs anew");
}

/// A 401 for a freshly obtained token is `Auth`, and nothing is written.
#[tokio::test]
async fn yandex_cloud_repeated_401_is_auth() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", GET_SET).times(5).status(401));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// A key the IAM service does not accept (another key pair, another key ID, another service
/// account) is `Auth`, and the DNS API is never contacted. A 400 of the IAM service is `Auth`.
#[tokio::test]
async fn yandex_cloud_wrong_key_is_auth() {
    let mock = YandexCloudMock::start(Seed::standard()).await;
    let seed = Seed::standard();
    let wrong = [
        seed.authorized_key(&other_test_key().private_pem),
        {
            let mut k = seed.authorized_key(&test_key().private_pem);
            k["id"] = json!("ajeotherkey000000001");
            k
        },
        {
            let mut k = seed.authorized_key(&test_key().private_pem);
            k["service_account_id"] = json!("ajeothersa0000000001");
            k
        },
    ];
    for key in wrong {
        let client = YandexCloud::new(settings(&mock), credentials_from(key), &context()).unwrap();
        let e = client.check(&[zone()]).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    }
    assert_eq!(mock.log().count(None, "/dns/**"), 0);
    let client = client_with(&mock, &context());
    mock.faults()
        .push(Fault::on("POST", TOKENS).respond(400, r#"{"code":3,"message":"invalid JWT"}"#));
    let e = client.check(&[]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
}

// ---- Transport ---------------------------------------------------------------------------------

/// A short `Retry-After` on a read is waited out; a long one is `RateLimited` with the wait.
#[tokio::test]
async fn yandex_cloud_rate_limit() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", GET_SET).rate_limited("1"));
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), GET_SET), 2);
    mock.faults()
        .push(Fault::on("GET", GET_SET).rate_limited("120"));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), Some(Duration::from_secs(120)));
}

/// A 5xx on a read is retried; three in a row are `Transient`, which is retryable.
#[tokio::test]
async fn yandex_cloud_server_errors_are_retried_then_transient() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("GET", GET_SET).status(500));
    add(&client, "AAA").await.unwrap();
    mock.faults()
        .push(Fault::on("GET", GET_SET).times(3).status(503));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(mock.log().count(Some("GET"), GET_SET), 5);
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn yandex_cloud_from_json_builds_the_client() {
    let mock = YandexCloudMock::start(Seed::standard()).await;
    let settings = json!({
        "folder_id": "b1gtestfolder000001",
        "dns_url": mock.dns_url(),
        "iam_url": mock.iam_url(),
        "operation_url": mock.operation_url(),
    });
    let key = Seed::standard().authorized_key(&test_key().private_pem);
    // The key file as an object and as its JSON text (a form field); unknown keys are ignored.
    for key in [key.clone(), json!(key.to_string())] {
        let creds = json!({"authorized_key": key, "other": 1});
        let client = AnyProvider::from_json(
            ProviderId::YandexCloud,
            &settings.to_string(),
            &SecretString::from(creds.to_string()),
            &context(),
        )
        .unwrap();
        assert_eq!(client.id(), ProviderId::YandexCloud);
        assert!(client.check(&[zone()]).await.unwrap().zones[0].found);
    }
}

/// Configuration errors are `Config`, name the key and never repeat a value; malformed key
/// material is a fixed text.
#[test]
fn yandex_cloud_config_errors_name_no_value() {
    let ctx = context();
    let canary = "cfg-canary-91d2";
    let base = || {
        json!({
            "folder_id": "b1gtestfolder000001",
            "dns_url": "http://127.0.0.1:1/dns/v1",
            "iam_url": "http://127.0.0.1:1/iam/v1/tokens",
            "operation_url": "http://127.0.0.1:1/operations",
        })
    };
    let with = |key: &str, value: Value| {
        let mut settings = base();
        settings[key] = value;
        settings
    };
    let key = |field: &str, value: Value| {
        let mut key = Seed::standard().authorized_key(&test_key().private_pem);
        key[field] = value;
        json!({"authorized_key": key}).to_string()
    };
    let good = key("id", json!("ajetestkey0000000001"));
    let truncated: String = test_key().private_pem.chars().take(400).collect();
    let cases = [
        (
            {
                let mut s = base();
                s.as_object_mut().unwrap().remove("folder_id");
                s
            },
            good.clone(),
            "folder_id",
        ),
        (with(canary, json!(canary)), good.clone(), "unknown keys"),
        (
            with("folder_id", json!(format!("{canary}/x"))),
            good.clone(),
            "folder_id",
        ),
        (
            with(
                "zone_ids",
                json!({ format!("{canary} not a name"): "dnszone1" }),
            ),
            good.clone(),
            "zone_ids",
        ),
        (
            with("zone_ids", json!({ "example.org": format!("{canary}/x") })),
            good.clone(),
            "zone_ids",
        ),
        (with("ttl", json!(30)), good.clone(), "ttl"),
        (
            with("operation_poll_ms", json!(10)),
            good.clone(),
            "operation_poll_ms",
        ),
        (
            with(
                "dns_url",
                json!(format!("https://u:{canary}@api.example.org")),
            ),
            good.clone(),
            "dns_url",
        ),
        (
            with(
                "iam_url",
                json!(format!("https://iam.example.org/?{canary}")),
            ),
            good.clone(),
            "iam_url",
        ),
        (
            with(
                "operation_url",
                json!(format!("ftp://{canary}.example.org")),
            ),
            good.clone(),
            "operation_url",
        ),
        (
            base(),
            json!({"authorized_key": canary}).to_string(),
            "authorized_key",
        ),
        (
            base(),
            json!({"secret": canary}).to_string(),
            "authorized_key",
        ),
        (base(), key("id", json!("")), "authorized_key.id"),
        (
            base(),
            key("service_account_id", json!("")),
            "authorized_key.service_account_id",
        ),
        (
            base(),
            key(
                "private_key",
                json!(format!(
                    "{canary}\n-----BEGIN PRIVATE KEY-----\n{canary}\n-----END PRIVATE KEY-----\n"
                )),
            ),
            "authorized_key.private_key",
        ),
        (
            base(),
            key("private_key", json!(ec_private_key_pem())),
            "authorized_key.private_key",
        ),
        (
            base(),
            key("private_key", json!(truncated)),
            "authorized_key.private_key",
        ),
    ];
    for (settings, credentials, key) in cases {
        let e = AnyProvider::from_json(
            ProviderId::YandexCloud,
            &settings.to_string(),
            &SecretString::from(credentials),
            &ctx,
        )
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config, "{key}: {e:?}");
        let text = format!("{e} | {e:?}");
        assert!(text.contains(key), "{key}: {text}");
        assert!(!text.contains(canary), "{key}: {text}");
        assert!(!text.contains("MII"), "{key}: key material in {text}");
    }
    // The line the provider's CLI writes before the PEM section is ignored.
    let pem = &test_key().private_pem;
    assert!(pem.contains("PLEASE DO NOT REMOVE THIS LINE!"));
    AnyProvider::from_json(
        ProviderId::YandexCloud,
        &base().to_string(),
        &SecretString::from(good),
        &ctx,
    )
    .unwrap();
}

/// Every key of the metadata is a key of the settings or of the credentials, and the other way
/// round; the metadata's defaults are those of the settings type.
#[test]
fn yandex_cloud_config_keys_match_metadata() {
    let meta = ProviderId::YandexCloud.meta();
    let settings = serde_json::to_value(YandexCloudConfig::default()).unwrap();
    let mut settings_keys: Vec<&str> = settings
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    settings_keys.sort_unstable();
    let mut meta_settings: Vec<&str> = meta
        .fields
        .iter()
        .filter(|f| !f.secret)
        .map(|f| f.key)
        .collect();
    meta_settings.sort_unstable();
    assert_eq!(settings_keys, meta_settings);
    let secret: Vec<&str> = meta
        .fields
        .iter()
        .filter(|f| f.secret)
        .map(|f| f.key)
        .collect();
    assert_eq!(secret, ["authorized_key"]);
    for field in meta.fields.iter().filter(|f| f.default.is_some()) {
        let value = &settings[field.key];
        let text = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        assert_eq!(Some(text.as_str()), field.default, "{}", field.key);
    }
    let caps = &meta.capabilities;
    assert!(caps.add_txt_value && caps.remove_txt_value && caps.list_zones);
    assert_eq!(caps.txt_values, zonewright::ValueGuarantee::Conditional);
}

// ---- Record level ------------------------------------------------------------------------------

/// The API's text of a canonical value: the canonical text, with `alpn` unquoted for SVCB and
/// HTTPS (the record types page's form).
fn api_text(text: &str) -> String {
    match text.find("alpn=\"") {
        Some(start) => {
            let rest = &text[start + 6..];
            let end = rest.find('"').unwrap();
            format!(
                "{}alpn={}{}",
                &text[..start],
                &rest[..end],
                &rest[end + 1..]
            )
        }
        None => text.to_owned(),
    }
}

/// Every writable type in the record-level list goes through set, get and list with canonical
/// equality (an internationalized name, a wildcard, the apex, a long TXT value and multi-value
/// sets, TLSA, and a TXT value with a quote, a backslash, a semicolon and bytes outside ASCII
/// among them), is written in the form of the record types page with the absolute name, is
/// `Unchanged` on a repeat without a write, and is deleted under an exact expectation. The mock
/// refuses text outside ASCII and stores what it is sent, as the live API was observed to on
/// 2026-12-06, so the stored text shows the `\DDD` form of those bytes.
#[tokio::test]
async fn yandex_cloud_record_round_trips() {
    let (mock, client) = setup().await;
    let long = Txt::new("k".repeat(300)).unwrap().to_data().unwrap();
    let escaped = Txt::new("say \"hi\"; back\\slash caf\u{e9}".as_bytes())
        .unwrap()
        .to_data()
        .unwrap();
    assert_eq!(escaped.as_str(), r#""say \"hi\"; back\\slash caf\195\169""#);
    let idn = DomainName::parse("пример.example.org").unwrap().to_string();
    let cases: Vec<(String, RecordType, Vec<String>)> = vec![
        (
            REC.into(),
            RecordType::A,
            vec!["192.0.2.1".into(), "192.0.2.2".into()],
        ),
        (idn.clone(), RecordType::A, vec!["192.0.2.7".into()]),
        (
            "*.wild.example.org".into(),
            RecordType::A,
            vec!["192.0.2.8".into()],
        ),
        (
            REC.into(),
            RecordType::AAAA,
            vec!["2001:db8::1".into(), "2001:db8::2:1".into()],
        ),
        (
            "example.org".into(),
            RecordType::ANAME,
            vec!["site.example.net.".into()],
        ),
        (
            "example.org".into(),
            RecordType::CAA,
            vec![
                "0 issue \"ca.example.net\"".into(),
                "128 iodef \"mailto:ops@example.org\"".into(),
                "0 issue \";\"".into(),
                // An escaped quote: accepted and served as written by the live API.
                "0 issue \"ca.example.net; account=\\\"x\\\"\"".into(),
            ],
        ),
        (
            "cname.example.org".into(),
            RecordType::CNAME,
            vec!["target.example.net.".into()],
        ),
        (
            REC.into(),
            RecordType::HTTPS,
            vec![
                "1 . alpn=\"h3,h3-29,h2\" ipv4hint=10.0.0.1 ipv6hint=::1".into(),
                "0 svc4.example.net.".into(),
            ],
        ),
        (
            "example.org".into(),
            RecordType::MX,
            vec!["10 mail.example.org.".into(), "20 mx2.example.net.".into()],
        ),
        (
            "sub.example.org".into(),
            RecordType::NS,
            vec!["ns1.example.net.".into(), "ns2.example.net.".into()],
        ),
        (
            "1.2.0.192.example.org".into(),
            RecordType::PTR,
            vec!["host1.example.com.".into()],
        ),
        (
            "_sip._tcp.example.org".into(),
            RecordType::SRV,
            vec!["10 20 5060 sip.example.org.".into(), "0 0 0 .".into()],
        ),
        (
            "_svc.example.org".into(),
            RecordType::SVCB,
            vec!["1 svc1.example.net. port=1234 ipv6hint=2001:db8::1".into()],
        ),
        (
            "example.org".into(),
            RecordType::TXT,
            vec![
                "\"v=spf1 mx -all\"".into(),
                long.as_str().to_owned(),
                "\"plain\"".into(),
                escaped.as_str().to_owned(),
            ],
        ),
        (
            "_25._tcp.example.org".into(),
            RecordType::TLSA,
            vec![
                "3 1 1 0000000000000000000000000000000000000000000000000000000000000000".into(),
                "2 0 1 a1b2c3d4".into(),
            ],
        ),
    ];
    for (name, rtype, texts) in &cases {
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        let wanted = rrset(name, *rtype, Some(300), &texts);
        assert_eq!(
            client
                .set_rrset(&zone(), &wanted, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{name} {rtype}"
        );
        let body = last_update(&mock);
        assert_eq!(body["deletions"], json!([]), "{rtype}");
        assert_eq!(
            body["additions"][0]["name"],
            json!(dn(name).as_str()),
            "{rtype}"
        );
        let set = mock
            .control()
            .rrset(ZONE, name, &rtype.to_string())
            .unwrap();
        assert_eq!(set.ttl, "300", "{rtype}");
        let mut expected: Vec<String> = texts.iter().map(|t| api_text(t)).collect();
        expected.sort();
        assert_eq!(stored(&mock, name, &rtype.to_string()), expected, "{rtype}");
        let read = client
            .get_rrset(&zone(), &dn(name), *rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, wanted, "{rtype}");
        assert!(read.records().iter().all(RecordData::is_canonical));
        let before = writes(&mock);
        assert_eq!(
            client
                .set_rrset(&zone(), &wanted, Expect::Matches(&read))
                .await
                .unwrap(),
            SetOutcome::Unchanged,
            "{rtype}"
        );
        assert_eq!(writes(&mock), before, "{rtype}: an unchanged set wrote");
    }
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
    assert_eq!(listing.rrsets.len(), cases.len());
    for (name, rtype, texts) in &cases {
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        let wanted = rrset(name, *rtype, Some(300), &texts);
        assert!(
            listing.rrsets.contains(&wanted),
            "{name} {rtype} not listed"
        );
        assert_eq!(
            client
                .delete_rrset(&zone(), &dn(name), *rtype, Expect::Matches(&wanted))
                .await
                .unwrap(),
            DeleteOutcome::Deleted,
            "{rtype}"
        );
        let body = last_update(&mock);
        assert_eq!(body["additions"], json!([]), "{rtype}");
        assert_eq!(body["deletions"].as_array().unwrap().len(), 1, "{rtype}");
    }
    assert!(mock.control().rrsets().is_empty());
}

/// Values the API returns in another valid spelling read as canonical data and compare equal
/// to the canonical form; writing the same set back is `Unchanged` and leaves the provider's
/// text alone. (For a name without the trailing dot, or `@`, inside a value see
/// `yandex_cloud_dotless_names_inside_values`.)
#[tokio::test]
async fn yandex_cloud_reads_provider_spellings() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for (rtype, provider, canonical) in [
        ("AAAA", "2001:0DB8:0000::0001", "2001:db8::1"),
        ("MX", "10 MAIL.Example.org.", "10 mail.example.org."),
        ("CNAME", "target.example.net.", "target.example.net."),
        ("ANAME", "Site.Example.net.", "site.example.net."),
        ("NS", "NS1.example.net.", "ns1.example.net."),
        ("TXT", "\"a\" \"b\"", "\"ab\""),
        ("TXT", "a b", "\"ab\""),
        (
            "CAA",
            "0 ISSUE ca.example.net",
            "0 issue \"ca.example.net\"",
        ),
        (
            "HTTPS",
            "1 . alpn=h2 port=8443",
            "1 . alpn=\"h2\" port=8443",
        ),
        // The API stores `alpn` in the spelling it was given (observed on 2026-12-06: both
        // listed as sent, both served as `alpn="h2"`): either reads as the one value, and
        // writing that value is `Unchanged` whichever is stored.
        (
            "HTTPS",
            "1 . alpn=\"h2,h3\" port=8443",
            "1 . alpn=\"h2,h3\" port=8443",
        ),
        (
            "CAA",
            "0 issue \"ca.example.net; account=\\\"x\\\"\"",
            "0 issue \"ca.example.net; account=\\\"x\\\"\"",
        ),
        // A closing quote that runs into the next parameter: two parameters in a provider's
        // answer, as up to 0.2.3 (`RecordData::parse` refuses such text from an application).
        (
            "SVCB",
            "1 . alpn=\"h2\"port=8443",
            "1 . alpn=\"h2\" port=8443",
        ),
    ] {
        let name = format!("{}.example.org", rtype.to_lowercase());
        control.insert_rrset(ZONE, &name, rtype, "600", &[provider]);
        let rtype: RecordType = rtype.parse().unwrap();
        let read = client
            .get_rrset(&zone(), &dn(&name), rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            read,
            rrset(&name, rtype, Some(600), &[canonical]),
            "{rtype}"
        );
        let before = writes(&mock);
        assert_eq!(
            client
                .set_rrset(
                    &zone(),
                    &rrset(&name, rtype, None, &[canonical]),
                    Expect::Any
                )
                .await
                .unwrap(),
            SetOutcome::Unchanged
        );
        assert_eq!(writes(&mock), before);
        assert_eq!(stored(&mock, &name, &rtype.to_string()), [provider]);
    }
    // An unquoted TXT string is the string itself: what the TXT value operations write reads
    // back as the same value at record level.
    add(&client, "plain-value").await.unwrap();
    let read = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records(), [txt("plain-value").to_data().unwrap()]);
}

/// Names inside values. Observed against the live API on 2026-12-06 and 2026-12-07: a CNAME,
/// ANAME, NS or PTR target, an MX exchange, an SRV target and an HTTPS or SVCB target without the
/// trailing dot are listed as sent and served by the name servers as absolute names, and `@` as
/// an SRV target is served as the root. Such a value therefore reads as the canonical absolute name, the value the
/// mock publishes and the inspector sees: `Expect::Matches` with the absolute reading holds, a
/// `set_rrset` of it is `Unchanged` and leaves the provider's text alone, the relative reading
/// fails the expectation, and a write that adds another value sends the provider's text back
/// verbatim.
///
/// `@` as a CNAME, ANAME, NS or MX value is refused by the API (observed), so the mock holds one
/// only when a test inserts it. Such a value is non-canonical data, whether it looks relative or absolute: it equals neither the absolute
/// nor the relative reading, so `Expect::Matches` with either reading fails and writes nothing,
/// `Expect::Matches` with the value as read succeeds, a `set_rrset` of either reading replaces
/// it (one write), and get and list report the provider's text. A name with the dot is
/// canonical and compares equal.
#[tokio::test]
async fn yandex_cloud_dotless_names_inside_values() {
    // Type, the provider's text, the absolute reading (none for `@`), the relative reading.
    let cases: &[(&str, &str, Option<&str>, &str)] = &[
        (
            "CNAME",
            "mail.example.org",
            Some("mail.example.org."),
            "mail.example.org.example.org.",
        ),
        (
            "CNAME",
            "target.example.net",
            Some("target.example.net."),
            "target.example.net.example.org.",
        ),
        ("CNAME", "www", Some("www."), "www.example.org."),
        ("CNAME", "@", None, "example.org."),
        (
            "MX",
            "10 mx.example.net",
            Some("10 mx.example.net."),
            "10 mx.example.net.example.org.",
        ),
        ("MX", "10 mail", Some("10 mail."), "10 mail.example.org."),
        ("MX", "10 @", None, "10 example.org."),
        (
            "NS",
            "ns1.example.net",
            Some("ns1.example.net."),
            "ns1.example.net.example.org.",
        ),
        ("NS", "ns1", Some("ns1."), "ns1.example.org."),
        ("NS", "@", None, "example.org."),
        (
            "SRV",
            "0 5 443 host.example.org",
            Some("0 5 443 host.example.org."),
            "0 5 443 host.example.org.example.org.",
        ),
        (
            "SRV",
            "0 5 443 host",
            Some("0 5 443 host."),
            "0 5 443 host.example.org.",
        ),
        // Observed on 2026-12-07: `@` as an SRV target is served as the root.
        (
            "SRV",
            "0 5 443 @",
            Some("0 5 443 ."),
            "0 5 443 example.org.",
        ),
        (
            "ANAME",
            "example.org.website.yandexcloud.test",
            Some("example.org.website.yandexcloud.test."),
            "example.org.website.yandexcloud.test.example.org.",
        ),
        ("ANAME", "www", Some("www."), "www.example.org."),
        ("ANAME", "@", None, "example.org."),
        (
            "HTTPS",
            "1 svc.example.net alpn=h2",
            Some("1 svc.example.net. alpn=h2"),
            "1 svc.example.net.example.org. alpn=h2",
        ),
        (
            "SVCB",
            "1 svc port=8443",
            Some("1 svc. port=8443"),
            "1 svc.example.org. port=8443",
        ),
    ];
    let observed = |rtype: &str| {
        matches!(
            rtype,
            "CNAME" | "ANAME" | "MX" | "NS" | "PTR" | "SRV" | "HTTPS" | "SVCB"
        )
    };
    let name = "m.sub.example.org";
    // The observed forms: canonical, absolute.
    for &(rtype_name, provider, absolute, relative) in cases {
        let (Some(absolute), true) = (absolute, observed(rtype_name)) else {
            continue;
        };
        let rtype: RecordType = rtype_name.parse().unwrap();
        let (mock, client) = setup().await;
        mock.control()
            .insert_rrset(ZONE, name, rtype_name, "600", &[provider]);
        let expected = rrset(name, rtype, Some(600), &[absolute]);
        let read = client
            .get_rrset(&zone(), &dn(name), rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, expected, "{rtype} {provider}");
        assert!(read.records()[0].is_canonical(), "{rtype} {provider}");
        let listing = client.list_rrsets(&zone()).await.unwrap();
        assert!(listing.rrsets.contains(&expected), "{rtype} {provider}");
        // What the reader gets is what DNS serves: the mock publishes the same value.
        let published = zonewright_mock::changes::ChangeSource::published(&mock);
        // (The mock publishes `alpn` in the spelling stored, so the text of an HTTPS value is
        // not compared here.)
        assert!(
            // ANAME is not published: a name server answers A and AAAA for it.
            matches!(rtype, RecordType::HTTPS | RecordType::ANAME)
                || format!("{published:?}").contains(absolute),
            "{rtype} {provider}: {published:?}"
        );
        // The relative reading is not the value.
        let wanted = rrset(name, rtype, None, &[absolute]);
        let e = client
            .set_rrset(
                &zone(),
                &wanted,
                Expect::Matches(&rrset(name, rtype, Some(600), &[relative])),
            )
            .await
            .unwrap_err();
        assert_eq!(
            e.kind(),
            ErrorKind::PreconditionFailed,
            "{rtype} {provider}"
        );
        // Asking for the value held changes nothing, the provider's spelling included.
        assert_eq!(
            client
                .set_rrset(&zone(), &wanted, Expect::Matches(&expected))
                .await
                .unwrap(),
            SetOutcome::Unchanged,
            "{rtype} {provider}"
        );
        assert_eq!(writes(&mock), 0, "{rtype} {provider}");
        assert_eq!(stored(&mock, name, rtype_name), [provider]);
        let second = match rtype {
            RecordType::MX => Some("20 second.example.net."),
            RecordType::SRV => Some("1 1 443 second.example.net."),
            RecordType::HTTPS | RecordType::SVCB => Some("2 second.example.net."),
            _ => None,
        };
        if let Some(second) = second {
            // A write that adds a value sends the one held back as it was read.
            let both = rrset(name, rtype, None, &[absolute, second]);
            assert_eq!(
                client
                    .set_rrset(&zone(), &both, Expect::Matches(&expected))
                    .await
                    .unwrap(),
                SetOutcome::Replaced,
                "{provider}"
            );
            let body = last_update(&mock);
            assert_eq!(body["deletions"][0]["data"], json!([provider]));
            assert_eq!(body["additions"][0]["data"], json!([provider, second]));
        }
    }
    for &(rtype, provider, absolute, relative) in cases {
        if absolute.is_some() && observed(rtype) {
            continue;
        }
        let rtype_name = rtype;
        let rtype: RecordType = rtype.parse().unwrap();
        for reading in absolute.into_iter().chain([relative]) {
            let (mock, client) = setup().await;
            mock.control()
                .insert_rrset(ZONE, name, rtype_name, "600", &[provider]);
            let read = client
                .get_rrset(&zone(), &dn(name), rtype)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(read.records().len(), 1, "{rtype} {provider}");
            assert!(!read.records()[0].is_canonical(), "{rtype} {provider}");
            assert_eq!(read.records()[0].as_str(), provider);
            let listing = client.list_rrsets(&zone()).await.unwrap();
            assert!(listing.rrsets.contains(&read), "{rtype} {provider}");
            // A storage round trip keeps the value non-canonical, so writing the stored set
            // back changes nothing.
            let round_tripped: RrSet =
                serde_json::from_str(&serde_json::to_string(&read).unwrap()).unwrap();
            assert_eq!(round_tripped, read, "{rtype} {provider}");
            assert_eq!(
                client
                    .set_rrset(&zone(), &round_tripped, Expect::Matches(&round_tripped))
                    .await
                    .unwrap(),
                SetOutcome::Unchanged,
                "{rtype} {provider}"
            );
            assert_eq!(writes(&mock), 0, "{rtype} {provider}");
            let wanted = rrset(name, rtype, None, &[reading]);
            let as_read = rrset(name, rtype, Some(600), &[reading]);
            let e = client
                .set_rrset(&zone(), &wanted, Expect::Matches(&as_read))
                .await
                .unwrap_err();
            assert_eq!(
                e.kind(),
                ErrorKind::PreconditionFailed,
                "{rtype} {provider} as {reading}"
            );
            assert_eq!(writes(&mock), 0, "{rtype} {provider} as {reading}");
            assert_eq!(
                client
                    .set_rrset(&zone(), &wanted, Expect::Matches(&read))
                    .await
                    .unwrap(),
                SetOutcome::Replaced,
                "{rtype} {provider} as {reading}"
            );
            assert_eq!(writes(&mock), 1, "{rtype} {provider} as {reading}");
            assert_eq!(stored(&mock, name, rtype_name), [reading]);
        }
    }
    // With the trailing dot the name is canonical, absolute, and compares equal.
    for (rtype, provider) in [
        ("CNAME", "mail.example.org."),
        ("MX", "10 mx.example.org."),
        ("NS", "ns1.example.net."),
        ("SRV", "0 5 443 host.example.org."),
        ("ANAME", "example.org.website.yandexcloud.test."),
    ] {
        let (mock, client) = setup().await;
        mock.control()
            .insert_rrset(ZONE, name, rtype, "600", &[provider]);
        let rtype: RecordType = rtype.parse().unwrap();
        let expected = rrset(name, rtype, Some(600), &[provider]);
        let read = client.get_rrset(&zone(), &dn(name), rtype).await.unwrap();
        assert_eq!(read.as_ref(), Some(&expected), "{rtype}");
        assert_eq!(
            client
                .set_rrset(
                    &zone(),
                    &rrset(name, rtype, None, &[provider]),
                    Expect::Matches(&expected)
                )
                .await
                .unwrap(),
            SetOutcome::Unchanged,
            "{rtype}"
        );
        assert_eq!(writes(&mock), 0, "{rtype}");
    }
}

/// The data element the TXT value operations write for a plain value: the value unquoted, or
/// in double quotes when it holds `;`, `(` or `)`.
fn written(value: &str) -> String {
    if value.contains([';', '(', ')']) {
        format!("\"{value}\"")
    } else {
        value.to_owned()
    }
}

/// Both levels read stored TXT data by one rule: for each spelling, the TXT value operations
/// take the record for a value of theirs exactly when `get_rrset` reports that value. Spellings
/// the rule leaves undecided are non-canonical at record level, and the value operations put
/// the value next to them and answer `NotPresent` to its removal, leaving them untouched.
#[tokio::test]
async fn yandex_cloud_txt_levels_agree() {
    // Stored data, what `get_rrset` reports (`None`: non-canonical), the plain value probed.
    let cases: &[(&str, Option<&str>, &str)] = &[
        // One quoted string.
        (r#""abc""#, Some(r#""abc""#), "abc"),
        // Several quoted strings.
        (r#""ab" "c""#, Some(r#""abc""#), "abc"),
        // Unquoted, without spaces.
        ("abc", Some(r#""abc""#), "abc"),
        // Unquoted with spaces: several strings.
        ("ab c", Some(r#""abc""#), "abc"),
        ("v=spf1 -all", Some(r#""v=spf1-all""#), "v=spf1-all"),
        // Mixed.
        (r#""ab" c"#, Some(r#""abc""#), "abc"),
        (r#"ab "c""#, Some(r#""abc""#), "abc"),
        // Escapes.
        (r#""a\059b""#, Some(r#""a;b""#), "a;b"),
        (r"a\059b", Some(r#""a;b""#), "a;b"),
        (r#""a\"b""#, Some(r#""a\"b""#), "ab"),
        // Empty.
        (r#""""#, Some(r#""""#), "x"),
        // Two quoted strings with nothing between them: two strings (observed on 2026-12-06:
        // served as `"a" "b"`).
        (r#""a""b""#, Some(r#""ab""#), "ab"),
        // An escaped backslash outside quotes (observed: served as `back\slash`).
        (r"back\\slash", Some(r#""back\\slash""#), "x"),
        // A quoted string and an unquoted one with nothing between them: two strings
        // (observed on 2026-12-07: served as `"a" "b"`).
        (r#""a"b"#, Some(r#""ab""#), "ab"),
        (r#"a"b""#, Some(r#""ab""#), "ab"),
        // Undecided: a comment or a group outside quotes, an unterminated quote.
        ("a;b", None, "a;b"),
        ("a(b)", None, "a(b)"),
        (r#""a" b ""#, None, "ab"),
    ];
    for &(spelling, reported, probe) in cases {
        let (mock, client) = setup().await;
        mock.control()
            .insert_rrset(ZONE, NAME, "TXT", "600", &[spelling]);
        let read = client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap()
            .unwrap();
        let record = read.records()[0].clone();
        match reported {
            Some(text) => assert_eq!(record, rd(RecordType::TXT, text), "{spelling}"),
            None => {
                assert!(!record.is_canonical(), "{spelling}");
                assert_eq!(record.as_str(), spelling);
            }
        }
        let value = txt(probe).to_data().unwrap();
        if record == value {
            assert_eq!(
                add(&client, probe).await.unwrap(),
                AddOutcome::AlreadyPresent,
                "{spelling}"
            );
            assert_eq!(writes(&mock), 0, "{spelling}");
            assert_eq!(
                remove(&client, probe).await.unwrap(),
                RemoveOutcome::RrsetDeleted,
                "{spelling}"
            );
            assert!(data(&mock).is_empty(), "{spelling}");
        } else {
            assert_eq!(
                remove(&client, probe).await.unwrap(),
                RemoveOutcome::NotPresent,
                "{spelling}"
            );
            assert_eq!(writes(&mock), 0, "{spelling}");
            assert_eq!(
                add(&client, probe).await.unwrap(),
                AddOutcome::Appended,
                "{spelling}"
            );
            assert_eq!(data(&mock), [spelling.to_owned(), written(probe)]);
            let read = client
                .get_rrset(&zone(), &name(), RecordType::TXT)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(read.records().len(), 2, "{spelling}");
            assert!(read.records().contains(&record), "{spelling}");
            assert!(read.records().contains(&value), "{spelling}");
            assert_eq!(
                remove(&client, probe).await.unwrap(),
                RemoveOutcome::Removed,
                "{spelling}"
            );
            assert_eq!(data(&mock), [spelling], "{spelling}");
        }
    }
}

/// What one level writes, the other reads back as the same value: a value added by the TXT
/// value operations (unquoted, or quoted when it holds `;`, `(` or `)`) is that value at record
/// level, and a `set_rrset` of it is `Unchanged`; a value written by `set_rrset` (quoted
/// chunks) is found by the value operations and removed by them.
#[tokio::test]
async fn yandex_cloud_txt_round_trips_through_both_levels() {
    let long = "z".repeat(255);
    for probe in ["abc", "a;b", "a(b)", "v=DKIM1;k=rsa", long.as_str()] {
        let value = txt(probe).to_data().unwrap();
        // Value operation, then record level.
        let (mock, client) = setup().await;
        assert_eq!(add(&client, probe).await.unwrap(), AddOutcome::Created);
        assert_eq!(data(&mock), [written(probe)]);
        let read = client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.records(), std::slice::from_ref(&value), "{probe}");
        let set = RrSet::new(name(), RecordType::TXT, None, [value.clone()]).unwrap();
        assert_eq!(
            client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged,
            "{probe}"
        );
        assert_eq!(writes(&mock), 1, "{probe}");
        // Record level, then value operation.
        let (mock, client) = setup().await;
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created
        );
        assert_eq!(
            add(&client, probe).await.unwrap(),
            AddOutcome::AlreadyPresent,
            "{probe}"
        );
        assert_eq!(writes(&mock), 1, "{probe}");
        assert_eq!(
            remove(&client, probe).await.unwrap(),
            RemoveOutcome::RrsetDeleted,
            "{probe}"
        );
        assert!(data(&mock).is_empty(), "{probe}");
    }
}

/// A TXT value of any bytes goes through both levels (the application finding "OPER-1"): a
/// quote, a backslash, a semicolon with a space, text outside ASCII, bytes that are not text,
/// and more than 255 octets. It is written as quoted strings with the escapes `\"`, `\\` and
/// `\DDD`, never as bytes outside ASCII, which the API refuses (observed on 2026-12-06, as the
/// mock does); it reads back as the same value at both levels, and each level finds and removes
/// what the other wrote.
#[tokio::test]
async fn yandex_cloud_txt_values_of_any_bytes() {
    let long = "z".repeat(300);
    let cases: Vec<(Vec<u8>, String)> = vec![
        (b"say \"hi\"".to_vec(), r#""say \"hi\"""#.into()),
        (br"back\slash".to_vec(), r#""back\\slash""#.into()),
        ("caf\u{e9}".as_bytes().to_vec(), r#""caf\195\169""#.into()),
        (
            "\u{44e}\u{43d}\u{438}".as_bytes().to_vec(),
            r#""\209\142\208\189\208\184""#.into(),
        ),
        (
            b"v=DKIM1; k=rsa; p=abc".to_vec(),
            r#""v=DKIM1; k=rsa; p=abc""#.into(),
        ),
        (b"two words".to_vec(), r#""two words""#.into()),
        (vec![0xff, 0x00, b'"'], r#""\255\000\"""#.into()),
        (
            long.clone().into_bytes(),
            format!("\"{}\" \"{}\"", "z".repeat(255), "z".repeat(45)),
        ),
    ];
    assert!(!ProviderId::YandexCloud.meta().capabilities.txt_plain_only);
    for (bytes, expected) in &cases {
        let value = Txt::new(bytes.clone()).unwrap();
        let data = value.to_data().unwrap();
        let set = RrSet::new(name(), RecordType::TXT, None, [data.clone()]).unwrap();

        // The value operations, then the record level.
        let (mock, client) = setup().await;
        assert_eq!(
            client
                .add_txt_value(&zone(), &name(), &value, None)
                .await
                .unwrap(),
            AddOutcome::Created,
            "{expected}"
        );
        assert_eq!(data_of(&mock), [expected.as_str()]);
        assert!(expected.is_ascii());
        let read = client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.records(), std::slice::from_ref(&data), "{expected}");
        assert_eq!(
            client
                .add_txt_value(&zone(), &name(), &value, None)
                .await
                .unwrap(),
            AddOutcome::AlreadyPresent,
            "{expected}"
        );
        assert_eq!(
            client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged,
            "{expected}"
        );
        assert_eq!(writes(&mock), 1, "{expected}");
        // A second value joins it; the first is sent back as read, and removed alone.
        assert_eq!(add(&client, "plain").await.unwrap(), AddOutcome::Appended);
        assert_eq!(data_of(&mock), [expected.as_str(), "plain"]);
        assert_eq!(
            client
                .remove_txt_value(&zone(), &name(), &value)
                .await
                .unwrap(),
            RemoveOutcome::Removed,
            "{expected}"
        );
        assert_eq!(data_of(&mock), ["plain"]);

        // The record level, then the value operations.
        let (mock, client) = setup().await;
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{expected}"
        );
        assert_eq!(data_of(&mock), [expected.as_str()]);
        assert_eq!(
            client
                .get_rrset(&zone(), &name(), RecordType::TXT)
                .await
                .unwrap()
                .unwrap()
                .records(),
            std::slice::from_ref(&data),
            "{expected}"
        );
        assert_eq!(
            client
                .remove_txt_value(&zone(), &name(), &value)
                .await
                .unwrap(),
            RemoveOutcome::RrsetDeleted,
            "{expected}"
        );
        assert!(data_of(&mock).is_empty(), "{expected}");
    }

    // A value too long for one data element of 1024 characters is refused after the read and
    // before any write, at both levels: 255 octets outside ASCII are 1020 characters in the `\DDD` form, 257 are
    // more than 1024.
    let (mock, client) = setup().await;
    let fits = Txt::new(vec![0xe9; 255]).unwrap();
    assert_eq!(
        client
            .add_txt_value(&zone(), &name(), &fits, None)
            .await
            .unwrap(),
        AddOutcome::Created
    );
    let requests = mock.log().len();
    let too_long = Txt::new(vec![0xe9; 257]).unwrap();
    let e = client
        .add_txt_value(&zone(), &name(), &too_long, None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), 1);
    assert!(mock.log().len() > requests, "the read is made first");
}

/// The forms the live API was observed to store a long value in on 2026-12-06, a quoted string
/// of 300 octets as `"<255>" "<45>"` and an unquoted word of 300 octets as `<255> <45>`, read as
/// the one value that was written, at both levels. The mock splits a long string it is sent the
/// same way.
#[tokio::test]
async fn yandex_cloud_reads_the_split_form_of_a_long_value() {
    let value = "q".repeat(300);
    let (head, tail) = value.split_at(255);
    for (sent, listed) in [
        (format!("\"{value}\""), format!("\"{head}\" \"{tail}\"")),
        (value.clone(), format!("{head} {tail}")),
    ] {
        let (mock, client) = setup().await;
        // A foreign writer sends one long string through the API; the API splits it.
        let foreign = foreign_txt(&mock, &sent).await;
        assert_eq!(foreign, [listed.as_str()], "stored split");
        let read = client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.records(), [txt(&value).to_data().unwrap()]);
        assert_eq!(
            add(&client, &value).await.unwrap(),
            AddOutcome::AlreadyPresent
        );
        // The strict deletion carries the split form as read, so the removal is accepted.
        assert_eq!(
            remove(&client, &value).await.unwrap(),
            RemoveOutcome::RrsetDeleted
        );
        assert!(data_of(&mock).is_empty());
    }
}

/// The answers the live API was observed to give on 2026-12-06, in the mock's shapes, and what
/// the client makes of each.
#[tokio::test]
async fn yandex_cloud_observed_refusals_are_classified() {
    // A folder that does not exist: `400`, code 9, with the provider's message.
    let (mock, _) = setup().await;
    let mut config = settings(&mock);
    config.folder_id = Some("b1gnosuchfolder00001".into());
    let client =
        YandexCloud::new(config, credentials(&test_key().private_pem), &context()).unwrap();
    let e = client.check([&zone()]).await.unwrap_err();
    match &e {
        Error::Rejected {
            status,
            detail,
            code,
            ..
        } => {
            assert_eq!(*status, Some(400));
            assert_eq!(
                detail.as_str(),
                "Folder with id b1gnosuchfolder00001 not found"
            );
            assert_eq!(code.as_ref().map(|c| c.as_str()), Some("9"));
        }
        other => panic!("{other:?}"),
    }

    // "Some of added RecordSets already exist": a set created by another writer between the
    // read and the write. `Expect::Absent` ends in `PreconditionFailed`, an add keeps both.
    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", UPDATE).run(move || {
        hook.insert_rrset(ZONE, REC, "A", "300", &["192.0.2.9"]);
    }));
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.1"]),
            Expect::Absent,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    assert_eq!(writes(&mock), 1);
    assert_eq!(stored(&mock, REC, "A"), ["192.0.2.9"]);
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", UPDATE).run(move || {
        hook.append_txt(ZONE, NAME, "foreign");
    }));
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    assert_eq!(data_of(&mock), ["foreign", "ours"]);

    // "Some of deleted RecordSets have been changed": a foreign value joined the set. The
    // repeat keeps it.
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", UPDATE).run(move || {
        hook.append_txt(ZONE, NAME, "foreign2");
    }));
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(data_of(&mock), ["foreign", "foreign2"]);

    // "Some of deleted RecordSets not found": the set was deleted by another writer. A removal
    // has nothing left to do; a replacement runs again from the new state and creates the set.
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", UPDATE).run(move || {
        hook.delete_rrset(ZONE, NAME, "TXT");
    }));
    let outcome = remove(&client, "foreign").await.unwrap();
    assert!(
        matches!(outcome, RemoveOutcome::Removed | RemoveOutcome::NotPresent),
        "{outcome:?}"
    );
    assert!(data_of(&mock).is_empty());
    mock.control()
        .insert_rrset(ZONE, NAME, "TXT", "60", &["old"]);
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", UPDATE).run(move || {
        hook.delete_rrset(ZONE, NAME, "TXT");
    }));
    assert_eq!(add(&client, "new").await.unwrap(), AddOutcome::Created);
    assert_eq!(data_of(&mock), ["new"]);

    // An operation is done when the write is answered: the Operation API is not asked.
    assert_eq!(mock.log().count(Some("GET"), OPERATIONS), 0);

    // A token the API no longer accepts: `401` with code 16; the client renews it once.
    mock.control().revoke_tokens();
    let issued = mock.control().tokens_issued();
    assert_eq!(add(&client, "after").await.unwrap(), AddOutcome::Appended);
    assert_eq!(mock.control().tokens_issued(), issued + 1);
}

/// The answer to `getRecordSet` must be the record set asked for: another name or type is
/// `Protocol`, and nothing is written over it. So is a name without the trailing dot that ends
/// with the zone's name, which the listing skips too: a write over the set would send that name
/// back, and the API takes a name without the dot as relative to the zone.
#[tokio::test]
async fn yandex_cloud_record_set_answer_of_another_name_or_type_is_protocol() {
    for body in [
        r#"{"name":"other.example.org.","type":"A","ttl":"600","data":["192.0.2.1"]}"#,
        r#"{"name":"rec.example.org.","type":"AAAA","ttl":"600","data":["2001:db8::1"]}"#,
        r#"{"name":"other","type":"A","ttl":"600","data":["192.0.2.1"]}"#,
        r#"{"type":"A","ttl":"600","data":["192.0.2.1"]}"#,
        r#"{"name":"rec.example.org","type":"A","ttl":"600","data":["192.0.2.1"]}"#,
    ] {
        let (mock, client) = setup().await;
        mock.control()
            .insert_rrset(ZONE, REC, "A", "600", &["192.0.2.1"]);
        mock.faults()
            .push(Fault::on("GET", GET_SET).respond(200, body));
        let e = client
            .set_rrset(
                &zone(),
                &rrset(REC, RecordType::A, None, &["192.0.2.9"]),
                Expect::Any,
            )
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}");
        assert_eq!(writes(&mock), 0, "{body}");
    }
    // The same set spelled relative to the zone is the one asked for.
    let (mock, client) = setup().await;
    mock.control()
        .insert_rrset(ZONE, REC, "A", "600", &["192.0.2.1"]);
    mock.faults().push(Fault::on("GET", GET_SET).respond(
        200,
        r#"{"name":"rec","type":"A","ttl":"600","data":["192.0.2.1"]}"#,
    ));
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(REC), RecordType::A)
            .await
            .unwrap(),
        Some(rrset(REC, RecordType::A, Some(600), &["192.0.2.1"]))
    );
}

/// Forms the standard probe of 2026-12-07 (`values`, `foreign`) saw the live API store as sent
/// and its name servers serve, which the client therefore sends or reads: a CAA tag the record
/// types page does not list (`tbs`), an HTTPS `ech` and an SVCB numbered key (sent unquoted, the
/// form observed), an `echconfig` another writer stored (served as `ech`, read so), and `@` as an
/// SVCB target (served as the root).
#[tokio::test]
async fn yandex_cloud_forms_seen_on_2026_12_07_are_sent() {
    for (rtype, text, sent) in [
        (RecordType::CAA, "0 tbs \"x\"", "0 tbs \"x\""),
        (RecordType::HTTPS, "1 . ech=AAAA", "1 . ech=AAAA"),
        (RecordType::SVCB, "1 . key65000=abc", "1 . key65000=abc"),
        (
            RecordType::SVCB,
            "1 . alpn=h2 key65000=abc",
            "1 . alpn=h2 key65000=abc",
        ),
    ] {
        let (mock, client) = setup().await;
        let set = rrset(REC, rtype, None, &[text]);
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{rtype} {text}"
        );
        assert_eq!(
            last_update(&mock)["additions"][0]["data"],
            json!([sent]),
            "{rtype} {text}"
        );
        let read = client
            .get_rrset(&zone(), &dn(REC), rtype)
            .await
            .unwrap()
            .unwrap();
        assert!(read.same_records(&set), "{rtype} {text}: {read:?}");
        assert_eq!(
            client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged
        );
    }
    // Stored by another writer: read as what the name servers serve.
    for (rtype, stored, read_as) in [
        ("SVCB", "1 . echconfig=AAAA", "1 . ech=AAAA"),
        ("HTTPS", "1 . echconfig=AAAA", "1 . ech=AAAA"),
        ("SVCB", "1 @ alpn=h2", "1 . alpn=h2"),
        ("NS", "ns.example.net", "ns.example.net."),
        ("PTR", "ptr.example.net", "ptr.example.net."),
    ] {
        let (mock, client) = setup().await;
        mock.control()
            .insert_rrset(ZONE, REC, rtype, "600", &[stored]);
        let rtype: RecordType = rtype.parse().unwrap();
        let read = client
            .get_rrset(&zone(), &dn(REC), rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.records(), [rd(rtype, read_as)], "{rtype} {stored}");
    }
}

/// An addition over the account's quota of record sets, as observed on 2026-12-07 (standard
/// probe `page`): `429` with the gRPC code 8 and a `QuotaFailure` detail, no `Retry-After`,
/// nothing written. The client reports it as `Rejected` with the code, not as a rate limit to
/// wait out, after the one request (a write is not repeated), and the write is known not to
/// have happened (`maybe_applied` false).
#[tokio::test]
async fn yandex_cloud_quota_of_record_sets_is_rejected() {
    let (mock, client) = setup().await;
    mock.control().set_record_set_quota(0);
    let set = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    let e = client
        .set_rrset(&zone(), &set, Expect::Absent)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("8"));
    assert_eq!(writes(&mock), 1);
    assert!(mock.control().rrsets().is_empty());
    let e = client
        .add_txt_value(&zone(), &name(), &txt("v"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(writes(&mock), 2);

    // The bound of one request, observed the same day: more than 1000 additions are refused.
    let additions: Vec<Value> = (0..1001)
        .map(|n| json!({"name": format!("p{n}.example.org."), "type": "A", "ttl": "60", "data": ["192.0.2.1"]}))
        .collect();
    mock.control().set_record_set_quota(5000);
    let (status, answer) = mock
        .control()
        .update_record_sets(ZONE, &json!({ "additions": additions }))
        .await;
    assert_eq!(status, 400);
    assert_eq!(
        answer["message"],
        "Validation failed:\n  - additions: Number of elements must be less than or equal to 1000"
    );
}

/// The TTL bounds as the standard probe of 2026-12-07 (`ttl`) showed them: a TTL of 0 is stored
/// and answered without a `ttl` field (proto3 JSON leaves out a zero), which the client reads as
/// 0, keeps through a replacement and does not rewrite on a repeat; 2147483648 and -1 are
/// refused by the API, and the client's range ends where the API's does.
#[tokio::test]
async fn yandex_cloud_ttl_zero_is_answered_without_the_field() {
    let (mock, client) = setup().await;
    let zero = rrset(REC, RecordType::A, Some(0), &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &zero, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    assert_eq!(mock.control().rrset(ZONE, REC, "A").unwrap().ttl, "0");
    let read = client
        .get_rrset(&zone(), &dn(REC), RecordType::A)
        .await
        .unwrap();
    assert_eq!(read, Some(zero.clone()));
    assert_eq!(
        client.set_rrset(&zone(), &zero, Expect::Any).await.unwrap(),
        SetOutcome::Unchanged
    );
    let next = rrset(REC, RecordType::A, None, &["192.0.2.2"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &next, Expect::Matches(&zero))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(mock.control().rrset(ZONE, REC, "A").unwrap().ttl, "0");
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(
        listing
            .rrsets
            .contains(&rrset(REC, RecordType::A, Some(0), &["192.0.2.2"]))
    );

    for ttl in ["2147483648", "-1"] {
        let body = json!({"additions": [{
            "name": "ttl.example.org.", "type": "A", "ttl": ttl, "data": ["192.0.2.40"],
        }]});
        let (status, answer) = mock.control().update_record_sets(ZONE, &body).await;
        assert_eq!(status, 400, "{ttl}");
        assert_eq!(
            answer["message"],
            "Validation failed:\n  - additions[0].ttl: Value must be in the range of 0 to \
             2147483647",
            "{ttl}"
        );
    }
    let ttl = ProviderId::YandexCloud.meta().capabilities.ttl;
    assert_eq!(
        ttl,
        zonewright::TtlSupport::PerRrset {
            min: 0,
            max: 2_147_483_647
        }
    );
}

#[tokio::test]
async fn yandex_cloud_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(ZONE, REC, "A", "600", &["192.0.2.1"]);
    let wanted = rrset(REC, RecordType::A, None, &["192.0.2.9"]);
    let wrong = rrset(REC, RecordType::A, None, &["192.0.2.2"]);
    let wrong_ttl = rrset(REC, RecordType::A, Some(300), &["192.0.2.1"]);
    for expect in [
        Expect::Absent,
        Expect::Matches(&wrong),
        Expect::Matches(&wrong_ttl),
    ] {
        let e = client
            .set_rrset(&zone(), &wanted, expect)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{expect:?}: {e:?}");
        assert!(!e.is_retryable());
    }
    for expect in [Expect::Matches(&wrong), Expect::Matches(&wrong_ttl)] {
        let e = client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, expect)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{expect:?}: {e:?}");
    }
    let missing = rrset(REC, RecordType::MX, None, &["10 mail.example.org."]);
    let e = client
        .set_rrset(&zone(), &missing, Expect::Matches(&missing))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::MX, Expect::Matches(&missing))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    assert_eq!(writes(&mock), 0);
    assert_eq!(stored(&mock, REC, "A"), ["192.0.2.1"]);

    // The expectation holds: with the TTL, and without one.
    let current = rrset(REC, RecordType::A, Some(600), &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&current))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &missing, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
}

/// `Expect::Any` replaces the data; the strict call repeats the set exactly as read in its
/// deletion and keeps the name, the TTL (unless one is requested) and the description in its
/// addition; a new set gets the configured TTL, the relative name and no description.
#[tokio::test]
async fn yandex_cloud_set_replaces_and_keeps_the_description() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(ZONE, REC, "A", "600", &["192.0.2.1", "192.0.2.2"]);
    control.set_description(ZONE, REC, "A", Some("set by hand"));
    let wanted = rrset(REC, RecordType::A, None, &["192.0.2.2", "192.0.2.9"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let body = last_update(&mock);
    assert_eq!(
        body["deletions"],
        json!([{
            "name": "rec.example.org.",
            "type": "A",
            "ttl": "600",
            "data": ["192.0.2.1", "192.0.2.2"],
            "description": "set by hand"
        }])
    );
    assert_eq!(
        body["additions"],
        json!([{
            "name": "rec.example.org.",
            "type": "A",
            "ttl": "600",
            "data": ["192.0.2.2", "192.0.2.9"],
            "description": "set by hand"
        }])
    );
    let set = control.rrset(ZONE, REC, "A").unwrap();
    assert_eq!(set.ttl, "600", "the TTL is kept");
    assert_eq!(set.description.as_deref(), Some("set by hand"));

    // A requested TTL is applied, as a string.
    let retuned = rrset(REC, RecordType::A, Some(120), &["192.0.2.2", "192.0.2.9"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &retuned, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(last_update(&mock)["additions"][0]["ttl"], json!("120"));
    let set = control.rrset(ZONE, REC, "A").unwrap();
    assert_eq!(
        (set.ttl.as_str(), set.description.as_deref()),
        ("120", Some("set by hand"))
    );

    // A new set without a TTL gets the configured one.
    let fresh = rrset("fresh.example.org", RecordType::A, None, &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &fresh, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    assert_eq!(
        last_update(&mock),
        json!({
            "deletions": [],
            "additions": [{
                "name": "fresh.example.org.",
                "type": "A",
                "ttl": "60",
                "data": ["192.0.2.1"],
            }]
        })
    );
}

/// `delete_rrset` with each expectation: a deletion only, `NotPresent` without a write, and
/// `Absent` refused before any request.
#[tokio::test]
async fn yandex_cloud_delete_rrset_expectations() {
    let (mock, client) = setup().await;
    let a = rrset(REC, RecordType::A, Some(300), &["192.0.2.1"]);
    client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap();
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Matches(&a))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert_eq!(
        last_update(&mock),
        json!({
            "deletions": [{
                "name": "rec.example.org.", "type": "A", "ttl": "300", "data": ["192.0.2.1"]
            }],
            "additions": []
        })
    );
    let before = writes(&mock);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
    assert_eq!(writes(&mock), before);
    let requests = mock.log().len();
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Absent)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(
        mock.log().len(),
        requests,
        "an invalid delete made a request"
    );
    mock.control()
        .insert_rrset(ZONE, REC, "A", "60", &["192.0.2.5"]);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(mock.control().rrsets().is_empty());
}

/// SOA is not written by the record level (`update_soa` changes it), and the apex NS set is
/// written only under `Expect::Matches` and never deleted: the other writes are refused before
/// any request; reading them works, and a delegation below the apex is ordinary data.
#[tokio::test]
async fn yandex_cloud_protected_sets_send_nothing() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let soa_text = "ns1.yandexcloud.test. mx.cloud.yandex.test. 1 10800 900 604800 86400";
    control.insert_rrset(ZONE, ZONE, "SOA", "3600", &[soa_text]);
    control.insert_rrset(
        ZONE,
        ZONE,
        "NS",
        "3600",
        &["ns1.yandexcloud.test.", "ns2.yandexcloud.test."],
    );
    let soa = rrset(ZONE, RecordType::SOA, None, &[soa_text]);
    let apex_ns = rrset(ZONE, RecordType::NS, None, &["ns.example.com."]);
    let errors = [
        (
            client
                .set_rrset(&zone(), &soa, Expect::Any)
                .await
                .unwrap_err(),
            ErrorKind::UnsupportedRecordType,
        ),
        (
            client
                .delete_rrset(&zone(), &zone(), RecordType::SOA, Expect::Any)
                .await
                .unwrap_err(),
            ErrorKind::UnsupportedRecordType,
        ),
        (
            client
                .set_rrset(&zone(), &apex_ns, Expect::Any)
                .await
                .unwrap_err(),
            // Written under `Expect::Matches` only since 0.5 (design section 3.4).
            ErrorKind::InvalidInput,
        ),
        (
            client
                .delete_rrset(&zone(), &zone(), RecordType::NS, Expect::Any)
                .await
                .unwrap_err(),
            ErrorKind::InvalidInput,
        ),
    ];
    for (e, kind) in errors {
        assert_eq!(e.kind(), kind, "{e:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
    assert_eq!(
        client
            .get_rrset(&zone(), &zone(), RecordType::SOA)
            .await
            .unwrap(),
        Some(rrset(ZONE, RecordType::SOA, Some(3600), &[soa_text]))
    );
    let read = client
        .get_rrset(&zone(), &zone(), RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records().len(), 2);
    assert_eq!(
        mock.log()
            .matching(Some("GET"), GET_SET)
            .last()
            .unwrap()
            .query
            .as_deref(),
        Some("name=example.org.&type=NS"),
        "the apex is addressed by the zone's absolute name"
    );
    let delegation = rrset(
        "sub.example.org",
        RecordType::NS,
        None,
        &["ns.example.com."],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &delegation, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Created
    );
}

/// The TTL range of the API, 0 to 2147483647 inclusive, is the whole range of `Ttl`: both ends
/// are written as sent. (A larger value cannot be built as a `Ttl`.)
#[tokio::test]
async fn yandex_cloud_record_ttl_bounds() {
    let (mock, client) = setup().await;
    assert!(Ttl::from_secs(2_147_483_648).is_err());
    for ttl in [0, 2_147_483_647] {
        let set = rrset(REC, RecordType::A, Some(ttl), &["192.0.2.1"]);
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
        assert_eq!(
            mock.control().rrset(ZONE, REC, "A").unwrap().ttl,
            ttl.to_string()
        );
    }
}

/// A record set holds at most 100 values: a larger request is refused before any request.
#[tokio::test]
async fn yandex_cloud_record_level_value_limit() {
    let (mock, client) = setup().await;
    let texts: Vec<String> = (0..101)
        .map(|i| format!("10.0.{}.{}", i / 250, i % 250))
        .collect();
    let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &refs),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty());
    client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &refs[..100]),
            Expect::Any,
        )
        .await
        .unwrap();
    assert_eq!(stored(&mock, REC, "A").len(), 100);
}

/// A CAA value with an escaped backslash that another writer stored is listed as sent but served
/// without the backslash (observed on 2026-12-07, modeled by the mock): it is read as
/// non-canonical, not as the canonical value no name server serves, and asking for that
/// canonical value is not `Unchanged`. An escaped quote alone is read as canonical.
#[tokio::test]
async fn yandex_cloud_reads_a_caa_backslash_as_non_canonical() {
    for stored in [
        "0 issue \"ca\\\\example.net\"",
        "0 issue \"ca.example.net; account=\\\"x\\\\\\\"\"",
    ] {
        let (mock, client) = setup().await;
        mock.control()
            .insert_rrset(ZONE, REC, "CAA", "600", &[stored]);
        let read = client
            .get_rrset(&zone(), &dn(REC), RecordType::CAA)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.records().len(), 1, "{stored}");
        assert!(!read.records()[0].is_canonical(), "{stored}");
        assert_eq!(read.records()[0].as_str(), stored);
        let listing = client.list_rrsets(&zone()).await.unwrap();
        assert!(listing.rrsets.contains(&read), "{stored}");
        let wanted = rrset(REC, RecordType::CAA, None, &[stored]);
        let e = client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{stored}: {e:?}");
        assert_eq!(writes(&mock), 0, "{stored}");
    }
    let (mock, client) = setup().await;
    let quoted = "0 issue \"ca.example.net; account=\\\"x\\\"\"";
    mock.control()
        .insert_rrset(ZONE, REC, "CAA", "600", &[quoted]);
    let read = client
        .get_rrset(&zone(), &dn(REC), RecordType::CAA)
        .await
        .unwrap()
        .unwrap();
    assert!(read.records()[0].is_canonical());
}

/// Values whose form neither a source nor an observation establishes are not sent (an escape
/// outside TXT and the CAA quote, a data element over 1024 characters, an SVCB value that needs
/// quotes); what the probe of 2026-12-07 saw stored and served is sent (a CAA tag the page does
/// not list, `ech`, a numbered key: `yandex_cloud_forms_seen_on_2026_12_07_are_sent`); one the set already holds is written back exactly as the API
/// returned it. Non-canonical data can be written back, never introduced. (TXT with escapes is
/// sent: `yandex_cloud_txt_values_of_any_bytes`.)
#[tokio::test]
async fn yandex_cloud_escapes_and_non_canonical_data() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let too_long = Txt::new("x".repeat(1020)).unwrap().to_data().unwrap();
    for (rtype, text) in [
        (RecordType::TXT, too_long.as_str()),
        // Observed on 2026-12-07: a CAA backslash is served dropped.
        (RecordType::CAA, "0 issue \"a\\\\b\""),
        // Values that need a quoted or escaped form, which was not observed.
        (RecordType::HTTPS, "1 . alpn=\"a b\""),
        (RecordType::SVCB, "1 . key65000=\"a b\""),
    ] {
        let set = rrset(REC, rtype, None, &[text]);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{rtype} {text}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);

    // Held by the provider in a spelling the client would not write: kept verbatim while
    // another value joins it.
    let held = "\"say\\032\\\"hi\\\"\"";
    control.insert_rrset(ZONE, REC, "TXT", "600", &[held]);
    let both = rrset(REC, RecordType::TXT, None, &[held, "\"plain words\""]);
    assert_eq!(
        client.set_rrset(&zone(), &both, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        control.rrset(ZONE, REC, "TXT").unwrap().data,
        [held, "\"plain words\""]
    );

    // Provider text the parser refuses (a label of 64 octets): carried as non-canonical data,
    // written back unchanged.
    let odd = format!("{}.example.net.", "x".repeat(64));
    control.insert_rrset(ZONE, "odd.example.org", "NS", "600", &[odd.as_str()]);
    let listed = client
        .get_rrset(&zone(), &dn("odd.example.org"), RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    assert!(!listed.records()[0].is_canonical());
    assert_eq!(listed.records()[0].as_str(), odd);
    let mut members = listed.records().to_vec();
    members.push(rd(RecordType::NS, "ns1.example.net."));
    let extended = RrSet::new(dn("odd.example.org"), RecordType::NS, None, members).unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &extended, Expect::Matches(&listed))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        control.rrset(ZONE, "odd.example.org", "NS").unwrap().data,
        [odd.clone(), "ns1.example.net.".to_owned()]
    );
    let introduced: RrSet = serde_json::from_value(json!({
        "name": "new.example.org.",
        "type": "A",
        "ttl": null,
        "records": [{"raw": "not an address"}]
    }))
    .unwrap();
    let before = writes(&mock);
    let e = client
        .set_rrset(&zone(), &introduced, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), before);
}

/// The listing holds every record set of every type, also outside the record-level list
/// (SSHFP), SOA and the apex NS set included; data the parser refuses is non-canonical; what the
/// model cannot hold (an unknown type name, an owner name that is not a valid name or cannot be
/// interpreted, two records of a singleton type) is in `skipped`, with one `WARN` event. Names
/// spelled relative to the zone give the same listing.
#[tokio::test(flavor = "current_thread")]
async fn yandex_cloud_listing_reports_skipped_sets() {
    let (capture, _guard) = LogCapture::install();
    let (mock, client) = setup().await;
    let control = mock.control();
    let soa_text = "ns1.yandexcloud.test. mx.cloud.yandex.test. 1 10800 900 604800 86400";
    control.insert_rrset(ZONE, ZONE, "SOA", "3600", &[soa_text]);
    control.insert_rrset(ZONE, ZONE, "NS", "3600", &["ns1.yandexcloud.test."]);
    control.insert_rrset(ZONE, REC, "A", "600", &["192.0.2.1"]);
    control.insert_rrset(ZONE, REC, "TXT", "600", &["\"v=spf1 -all\""]);
    control.insert_rrset(ZONE, "_25._tcp.example.org", "SSHFP", "600", &["1 1 ABCD"]);
    control.insert_rrset(ZONE, "odd.example.org", "A", "600", &["not-an-address"]);
    control.insert_rrset(ZONE, "w.example.org", "WIZARD", "600", &["magic"]);
    let long_label = format!("{}.example.org", "x".repeat(64));
    control.insert_rrset(ZONE, &long_label, "A", "600", &["192.0.2.1"]);
    control.insert_rrset(
        ZONE,
        "c.example.org",
        "CNAME",
        "600",
        &["a.example.net.", "b.example.net."],
    );

    let expected_sets = [
        ("_25._tcp.example.org.", RecordType::SSHFP),
        ("example.org.", RecordType::NS),
        ("example.org.", RecordType::SOA),
        ("odd.example.org.", RecordType::A),
        ("rec.example.org.", RecordType::A),
        ("rec.example.org.", RecordType::TXT),
    ];
    let mut first = None;
    for names in [ListingNames::Absolute, ListingNames::Relative] {
        control.set_listing_names(names);
        let listing = client.list_rrsets(&zone()).await.unwrap();
        let sets: Vec<(String, RecordType)> = listing
            .rrsets
            .iter()
            .map(|s| (s.name().to_string(), s.rtype()))
            .collect();
        let expected: Vec<(String, RecordType)> = expected_sets
            .iter()
            .map(|(n, t)| ((*n).to_owned(), *t))
            .collect();
        assert_eq!(sets, expected, "{names:?}");
        assert_eq!(
            listing.rrsets[0].records()[0].as_str(),
            "1 1 abcd",
            "SSHFP parses"
        );
        assert_eq!(
            listing.rrsets[4],
            rrset(REC, RecordType::A, Some(600), &["192.0.2.1"])
        );
        let odd = &listing.rrsets[3];
        assert!(!odd.records()[0].is_canonical());
        assert_eq!(odd.records()[0].as_str(), "not-an-address");
        let mut skipped: Vec<(String, String, SkipReason)> = listing
            .skipped
            .iter()
            .map(|s| (s.name.to_string(), s.type_name.clone(), s.reason))
            .collect();
        skipped.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            skipped,
            [
                (
                    "c.example.org.".to_owned(),
                    "CNAME".to_owned(),
                    SkipReason::NotPlainRecords
                ),
                (
                    "example.org.".to_owned(),
                    "A".to_owned(),
                    SkipReason::UnsupportedName
                ),
                (
                    "w.example.org.".to_owned(),
                    "WIZARD".to_owned(),
                    SkipReason::UnknownType
                ),
            ],
            "{names:?}"
        );
        match &first {
            None => first = Some(listing.rrsets.clone()),
            Some(first) => assert_eq!(first, &listing.rrsets),
        }
    }
    let warnings: Vec<_> = capture
        .entries()
        .into_iter()
        .filter(|e| e.target == "zonewright::rrsets" && e.level == tracing::Level::WARN)
        .collect();
    assert_eq!(warnings.len(), 2, "one per listing: {warnings:?}");
    assert_eq!(warnings[0].field("skipped"), Some("3"));
    assert_eq!(warnings[0].field("provider"), Some("yandex_cloud"));
    let lists = mock.log().matching(Some("GET"), LIST_SETS);
    assert_eq!(lists.len(), 2);
    let query = lists[0].query.clone().unwrap_or_default();
    assert_eq!(query, "pageSize=1000");

    // A name without the trailing dot that ends with the zone's name could be absolute or
    // relative: it is skipped, never guessed.
    mock.faults().push(Fault::on("GET", LIST_SETS).respond(
        200,
        r#"{"recordSets":[{"name":"x.example.org","type":"A","ttl":"60","data":["192.0.2.1"]}]}"#,
    ));
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.rrsets.is_empty());
    assert_eq!(listing.skipped.len(), 1);
    assert_eq!(listing.skipped[0].reason, SkipReason::UnsupportedName);
}

/// The listing reads every page.
#[tokio::test]
async fn yandex_cloud_listing_reads_every_page() {
    let (mock, client) = setup().await;
    mock.control().set_record_page_size(2);
    for i in 0..5 {
        mock.control().insert_rrset(
            ZONE,
            &format!("h{i}.example.org"),
            "A",
            "60",
            &["192.0.2.1"],
        );
    }
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets.len(), 5);
    let lists = mock.log().matching(Some("GET"), LIST_SETS);
    assert_eq!(lists.len(), 3);
    assert!(lists[1].query.as_deref().unwrap().contains("pageToken=2"));
}

/// A listing that cannot be read whole is an error, never a shorter result: a page that does
/// not parse, a page token that does not advance, a record set of an unexpected shape. A write
/// after a read of an unexpected shape sends nothing. An empty zone is `{}` in proto3 JSON.
#[tokio::test]
async fn yandex_cloud_truncated_rrset_listing_is_protocol() {
    let (mock, client) = setup().await;
    for body in [
        r#"{"recordSets":[{"name":"#,
        r#"{"recordSets":[],"nextPageToken":"same"}"#,
        r#"{"recordSets":[{"name":"a.example.org.","type":"A","ttl":"60","data":[1]}]}"#,
        r#"{"recordSets":[{"type":"A","ttl":"60","data":["192.0.2.1"]}]}"#,
        r#"{"recordSets":{}}"#,
    ] {
        mock.faults()
            .push(Fault::on("GET", LIST_SETS).always().respond(200, body));
        let e = client.list_rrsets(&zone()).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
        mock.faults().clear();
    }
    mock.faults()
        .push(Fault::on("GET", LIST_SETS).respond(200, "{}"));
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.rrsets.is_empty() && listing.skipped.is_empty());

    mock.control()
        .insert_rrset(ZONE, REC, "A", "60", &["192.0.2.1"]);
    mock.faults().push(
        Fault::on("GET", GET_SET)
            .respond(200, r#"{"name":"rec.example.org.","type":"A","ttl":"60"}"#),
    );
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.9"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// Record sets at other names (a longer name, a name below) and other types at the same name
/// are never touched by a set or a delete.
#[tokio::test]
async fn yandex_cloud_record_operations_leave_other_sets_alone() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let others = [
        ("xrec.example.org", "A"),
        ("a.rec.example.org", "A"),
        (REC, "TXT"),
        (REC, "MX"),
    ];
    for (name, rtype) in others {
        let content = match rtype {
            "TXT" => "\"foreign\"",
            "MX" => "10 mail.example.org.",
            _ => "198.51.100.1",
        };
        control.insert_rrset(ZONE, name, rtype, "900", &[content]);
    }
    let before: Vec<_> = others
        .iter()
        .map(|(name, rtype)| control.rrset(ZONE, name, rtype).unwrap())
        .collect();
    let a = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap();
    let b = rrset(REC, RecordType::A, Some(120), &["192.0.2.2"]);
    client.set_rrset(&zone(), &b, Expect::Any).await.unwrap();
    client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap();
    for ((name, rtype), before) in others.iter().zip(before) {
        assert_eq!(
            control.rrset(ZONE, name, rtype).unwrap(),
            before,
            "{name} {rtype}"
        );
    }
    assert!(control.rrset(ZONE, REC, "A").is_none());
    // Every read asked for exactly the name and the type of the operation.
    for read in mock.log().matching(Some("GET"), GET_SET) {
        assert_eq!(read.query.as_deref(), Some("name=rec.example.org.&type=A"));
    }
}

/// Two clients sharing a `Context` create the same set at once, the first write delayed: the
/// second reads after the first wrote and its `Absent` fails. A delete and a set at once: the
/// one that runs second sees the first one's result.
#[tokio::test]
async fn yandex_cloud_concurrent_sets_are_serialized() {
    let mock = YandexCloudMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, &ctx);
    let b = client_with(&mock, &ctx);
    mock.faults()
        .push(Fault::on("POST", UPDATE).delay(Duration::from_millis(300)));
    let first = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    let second = rrset(REC, RecordType::A, None, &["192.0.2.2"]);
    let (zone, rec) = (zone(), dn(REC));
    let (ra, rb) = tokio::join!(
        a.set_rrset(&zone, &first, Expect::Absent),
        b.set_rrset(&zone, &second, Expect::Absent),
    );
    let mut kinds = [ra.map_err(|e| e.kind()), rb.map_err(|e| e.kind())];
    kinds.sort_by_key(|r| format!("{r:?}"));
    assert_eq!(
        kinds,
        [Err(ErrorKind::PreconditionFailed), Ok(SetOutcome::Created)]
    );
    assert_eq!(writes(&mock), 1);
    mock.faults()
        .push(Fault::on("POST", UPDATE).delay(Duration::from_millis(300)));
    let (rd_, rs) = tokio::join!(
        a.delete_rrset(&zone, &rec, RecordType::A, Expect::Any),
        b.set_rrset(&zone, &second, Expect::Any),
    );
    rd_.unwrap();
    rs.unwrap();
    let left = stored(&mock, REC, "A");
    assert!(left.is_empty() || left == ["192.0.2.2"], "{left:?}");
}

/// A foreign change between the read and the strict write is never overwritten unseen,
/// however the provider reports the failed condition: the write is refused, and the operation
/// runs once more from the read. With `Any` the re-run replaces the new state; with `Matches`
/// and `Absent` it fails the expectation; a second refusal is a retryable `Conflict`.
#[tokio::test]
async fn yandex_cloud_record_concurrent_change_is_conflict() {
    for mode in [StrictFailure::Http, StrictFailure::Operation] {
        let (mock, client) = setup().await;
        let control = mock.control();
        control.set_strict_failure(mode);
        control.insert_rrset(ZONE, REC, "A", "60", &["192.0.2.1"]);
        let foreign_change = |data: &'static [&'static str]| {
            let hook = control.clone();
            Fault::on("POST", UPDATE).run(move || hook.insert_rrset(ZONE, REC, "A", "60", data))
        };

        // `Any`: refused once, re-read, replaced.
        mock.faults().push(foreign_change(&["198.51.100.1"]));
        let wanted = rrset(REC, RecordType::A, None, &["192.0.2.9"]);
        let before = writes(&mock);
        assert_eq!(
            client
                .set_rrset(&zone(), &wanted, Expect::Any)
                .await
                .unwrap(),
            SetOutcome::Replaced,
            "{mode:?}"
        );
        assert_eq!(writes(&mock), before + 2, "{mode:?}");
        assert_eq!(stored(&mock, REC, "A"), ["192.0.2.9"], "{mode:?}");
        assert_eq!(
            last_update(&mock)["deletions"][0]["data"],
            json!(["198.51.100.1"]),
            "{mode:?}: the re-run is conditional on the new state"
        );

        // `Matches`: the re-run sees the change and fails the expectation.
        let current = rrset(REC, RecordType::A, None, &["192.0.2.9"]);
        mock.faults().push(foreign_change(&["198.51.100.2"]));
        let e = client
            .set_rrset(
                &zone(),
                &rrset(REC, RecordType::A, None, &["192.0.2.10"]),
                Expect::Matches(&current),
            )
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{mode:?}: {e:?}");
        assert_eq!(stored(&mock, REC, "A"), ["198.51.100.2"], "{mode:?}");

        // Two changes in a row: `Conflict`, nothing of ours written.
        let hook = control.clone();
        let n = Arc::new(std::sync::atomic::AtomicU32::new(0));
        mock.faults()
            .push(Fault::on("POST", UPDATE).times(2).run(move || {
                let i = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                hook.insert_rrset(
                    ZONE,
                    REC,
                    "A",
                    "60",
                    &[["198.51.100.3", "198.51.100.4"][i as usize]],
                );
            }));
        let before = writes(&mock);
        let e = client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Conflict, "{mode:?}: {e:?}");
        assert!(e.is_retryable());
        assert_eq!(writes(&mock), before + 2, "{mode:?}");
        assert_eq!(stored(&mock, REC, "A"), ["198.51.100.4"], "{mode:?}");

        // `Absent`, and the set is created by someone else after the read.
        let other = "other.example.org";
        let hook = control.clone();
        mock.faults().push(Fault::on("POST", UPDATE).run(move || {
            hook.insert_rrset(ZONE, other, "A", "60", &["198.51.100.5"]);
        }));
        let e = client
            .set_rrset(
                &zone(),
                &rrset(other, RecordType::A, None, &["192.0.2.1"]),
                Expect::Absent,
            )
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{mode:?}: {e:?}");
        assert_eq!(stored(&mock, other, "A"), ["198.51.100.5"], "{mode:?}");

        // A delete under `Matches` meets a change: the changed set stays.
        let seen = client
            .get_rrset(&zone(), &dn(other), RecordType::A)
            .await
            .unwrap()
            .unwrap();
        let hook = control.clone();
        mock.faults().push(Fault::on("POST", UPDATE).run(move || {
            hook.insert_rrset(ZONE, other, "A", "60", &["198.51.100.6"]);
        }));
        let e = client
            .delete_rrset(&zone(), &dn(other), RecordType::A, Expect::Matches(&seen))
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{mode:?}: {e:?}");
        assert_eq!(stored(&mock, other, "A"), ["198.51.100.6"], "{mode:?}");
    }
}

/// Every record-level write is sent exactly once: a 502, a 429 and a 401 on the strict call
/// each end the operation with nothing changed, and the repeat converges.
#[tokio::test]
async fn yandex_cloud_record_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let a = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    let b = rrset(REC, RecordType::A, None, &["192.0.2.2"]);
    for status in [502u16, 429, 401] {
        for step in ["create", "replace", "delete"] {
            if step != "create" {
                client.set_rrset(&zone(), &a, Expect::Any).await.unwrap();
            }
            let fault = Fault::on("POST", UPDATE);
            mock.faults().push(if status == 429 {
                fault.rate_limited("1")
            } else {
                fault.status(status)
            });
            let before = writes(&mock);
            let state = stored(&mock, REC, "A");
            let e = match step {
                "create" => client
                    .set_rrset(&zone(), &a, Expect::Absent)
                    .await
                    .unwrap_err(),
                "replace" => client
                    .set_rrset(&zone(), &b, Expect::Any)
                    .await
                    .unwrap_err(),
                _ => client
                    .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
                    .await
                    .unwrap_err(),
            };
            let expected = match status {
                429 => ErrorKind::RateLimited,
                _ => ErrorKind::Transient,
            };
            assert_eq!(e.kind(), expected, "{status} {step}: {e:?}");
            assert_eq!(writes(&mock), before + 1, "{status} {step}");
            assert_eq!(stored(&mock, REC, "A"), state, "{status} {step}");
            let again = match step {
                "create" => client
                    .set_rrset(&zone(), &a, Expect::Absent)
                    .await
                    .map(|_| ()),
                "replace" => client.set_rrset(&zone(), &b, Expect::Any).await.map(|_| ()),
                _ => client
                    .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
                    .await
                    .map(|_| ()),
            };
            again.unwrap();
            client
                .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
                .await
                .unwrap();
            assert!(mock.control().rrsets().is_empty(), "{status} {step}");
        }
    }
}

/// The zone is recreated under a new identifier: the read confirms the zone and resolves it
/// again, the listing resolves it again, and a write that meets the stale identifier runs once
/// more.
#[tokio::test]
async fn yandex_cloud_record_stale_zone_id() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let a = rrset(REC, RecordType::A, Some(60), &["192.0.2.1"]);
    client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap();
    control.recreate_zone(ZONE);
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(REC), RecordType::A)
            .await
            .unwrap(),
        Some(a.clone())
    );
    control.recreate_zone(ZONE);
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets, std::slice::from_ref(&a));
    let hook = control.clone();
    mock.faults().push(Fault::on("POST", UPDATE).run(move || {
        hook.recreate_zone(ZONE);
    }));
    let b = rrset(REC, RecordType::A, None, &["192.0.2.2"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &b, Expect::Matches(&a))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, REC, "A"), ["192.0.2.2"]);
}

// ---- TXT strings kept (design section 2.6) -----------------------------------------------------

/// A TXT rrset of the kept reading at `name` with these strings, one record per list.
fn kept_set(name: &str, records: &[&[&[u8]]]) -> RrSet {
    RrSet::new_txt_kept(
        dn(name),
        None,
        records
            .iter()
            .map(|strings| CharacterStrings::new(strings.iter().copied()).unwrap()),
    )
    .unwrap()
}

/// A kept TXT rrset is written as one data element per record, its strings quoted and
/// separated by one space; read back equal in the kept reading and in a kept listing,
/// `Unchanged` on a repeat without a write, replaced when only its cuts change, and deleted
/// under a kept expectation; the joined reading of the same records is their joined value.
#[tokio::test]
async fn yandex_cloud_kept_txt_round_trip() {
    let (mock, client) = setup().await;
    let long = [b'k'; 255];
    let wanted = kept_set(REC, &[&[b"v=a", b"b c"], &[&long, b"tail"], &[b"in\"ner"]]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let mut expected = vec![
        "\"v=a\" \"b c\"".to_owned(),
        format!("\"{}\" \"tail\"", "k".repeat(255)),
        "\"in\\\"ner\"".to_owned(),
    ];
    expected.sort();
    assert_eq!(stored(&mock, REC, "TXT"), expected);
    let read = client
        .get_rrset_with(&zone(), &dn(REC), RecordType::TXT, TxtBoundaries::Kept)
        .await
        .unwrap()
        .unwrap();
    assert!(read.same_records(&wanted), "{read:?}");
    assert_eq!(read.txt_boundaries(), TxtBoundaries::Kept);
    let listing = client
        .list_rrsets_with(&zone(), TxtBoundaries::Kept)
        .await
        .unwrap();
    let listed = listing
        .rrsets
        .iter()
        .find(|set| set.name() == &dn(REC) && set.rtype() == RecordType::TXT)
        .unwrap();
    assert!(listed.same_records(&wanted), "{listed:?}");
    assert_eq!(listed.txt_boundaries(), TxtBoundaries::Kept);

    let before = writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), before);

    let joined = client
        .get_rrset(&zone(), &dn(REC), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(joined.txt_boundaries(), TxtBoundaries::Joined);
    assert!(
        joined
            .records()
            .contains(&Txt::new("v=ab c").unwrap().to_data().unwrap()),
        "{joined:?}"
    );

    // Only the cuts change: the old element goes in the deletion, the new one in the addition.
    let recut = kept_set(REC, &[&[b"v=ab", b" c"], &[&long, b"tail"], &[b"in\"ner"]]);
    assert_eq!(
        client
            .set_rrset(&zone(), &recut, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(writes(&mock), before + 1);
    let update = last_update(&mock);
    assert!(
        update["additions"][0]["data"]
            .as_array()
            .unwrap()
            .contains(&json!("\"v=ab\" \" c\"")),
        "{update}"
    );
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::TXT, Expect::Matches(&recut))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(mock.control().rrset(ZONE, REC, "TXT").is_none());
}

/// Kept forms not seen at the API are refused after the read and before any write: every form
/// with an empty string beside others but `"a" "" "b"` (decision 149 (7)): an empty string first
/// or last among several, two empty strings in a row, two empty strings each between others, and
/// one empty string with more than one string on a side. A record of such a form another writer
/// stored reads as non-canonical data, as listed (its serving was not seen), and is kept as it is
/// when the set is written.
#[tokio::test]
async fn yandex_cloud_kept_txt_refuses_unseen_forms() {
    let (mock, client) = setup().await;
    let forms: [&[&[u8]]; 6] = [
        &[b"", b"x"],
        &[b"x", b""],
        &[b"a", b"", b"", b"b"],
        &[b"", b""],
        &[b"a", b"", b"b", b"", b"c"],
        &[b"a", b"b", b"", b"c"],
    ];
    for strings in forms {
        let set = kept_set(REC, &[strings]);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{strings:?}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);

    // Other writers' forms not seen served read as non-canonical data, as listed.
    for (at, content) in [
        ("first.example.org", "\"\" \"x\""),
        ("last.example.org", "\"x\" \"\""),
        ("two.example.org", "\"a\" \"\" \"\" \"b\""),
        ("five.example.org", "\"a\" \"\" \"b\" \"\" \"c\""),
        ("four.example.org", "\"a\" \"b\" \"\" \"c\""),
    ] {
        mock.control()
            .insert_rrset(ZONE, at, "TXT", "60", &[content]);
        let read = client
            .get_rrset_with(&zone(), &dn(at), RecordType::TXT, TxtBoundaries::Kept)
            .await
            .unwrap()
            .unwrap();
        let [record] = read.records() else {
            panic!("{content}: {read:?}");
        };
        assert!(!record.is_canonical(), "{content}: {record:?}");
        assert_eq!(record.as_str(), content);
    }

    // Another writer's `"" "x"`: written back as it was next to a new record.
    mock.control()
        .insert_rrset(ZONE, REC, "TXT", "60", &["\"\" \"x\""]);
    let read = client
        .get_rrset_with(&zone(), &dn(REC), RecordType::TXT, TxtBoundaries::Kept)
        .await
        .unwrap()
        .unwrap();
    assert!(read.records().iter().all(|r| !r.is_canonical()), "{read:?}");
    let wider = RrSet::new(
        dn(REC),
        RecordType::TXT,
        read.ttl(),
        read.records()
            .iter()
            .cloned()
            .chain([Txt::new("cd").unwrap().to_data().unwrap()]),
    )
    .unwrap()
    .with_txt_boundaries(TxtBoundaries::Kept)
    .unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &wider, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, REC, "TXT"), ["\"\" \"x\"", "\"cd\""]);
}

/// The kept forms the probe of 2026-12-09 saw taken, listed as sent and served as written are
/// written as sent: an empty string between two others, one string of exactly 255 octets, and
/// two records of one joined value in other cuts in one set (no duplicate refusal), also next to
/// another writer's record of that value; each reads back string for string and is `Unchanged`
/// on a repeat. One quoted string of 256 octets another writer sent is stored cut (255 and 1)
/// and reads so.
#[tokio::test]
async fn yandex_cloud_kept_txt_writes_the_forms_seen() {
    let (mock, client) = setup().await;
    let a255 = [b'a'; 255];
    let wanted = kept_set(
        REC,
        &[&[b"a", b"", b"b"], &[&a255], &[b"ab"], &[b"a", b"b"]],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let mut expected = vec![
        "\"a\" \"\" \"b\"".to_owned(),
        format!("\"{}\"", "a".repeat(255)),
        "\"ab\"".to_owned(),
        "\"a\" \"b\"".to_owned(),
    ];
    expected.sort();
    assert_eq!(stored(&mock, REC, "TXT"), expected);
    let read = client
        .get_rrset_with(&zone(), &dn(REC), RecordType::TXT, TxtBoundaries::Kept)
        .await
        .unwrap()
        .unwrap();
    assert!(read.same_records(&wanted), "{read:?}");
    let before = writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), before);

    // Another writer's `"a" "b"`, and a new record of its joined value in one string.
    mock.control()
        .insert_rrset(ZONE, "other.example.org", "TXT", "60", &["\"c\" \"d\""]);
    let theirs = client
        .get_rrset_with(
            &zone(),
            &dn("other.example.org"),
            RecordType::TXT,
            TxtBoundaries::Kept,
        )
        .await
        .unwrap()
        .unwrap();
    let both = kept_set("other.example.org", &[&[b"c", b"d"], &[b"cd"]]);
    assert_eq!(
        client
            .set_rrset(&zone(), &both, Expect::Matches(&theirs))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        stored(&mock, "other.example.org", "TXT"),
        ["\"c\" \"d\"", "\"cd\""]
    );

    // A quoted string of 256 octets, stored cut by the API.
    let cut = foreign_txt(&mock, &format!("\"{}b\"", "a".repeat(255))).await;
    assert_eq!(cut, [format!("\"{}\" \"b\"", "a".repeat(255))]);
    let read = client
        .get_rrset_with(&zone(), &name(), RecordType::TXT, TxtBoundaries::Kept)
        .await
        .unwrap()
        .unwrap();
    assert!(
        read.same_records(&kept_set(NAME, &[&[&a255, b"b"]])),
        "{read:?}"
    );
}

/// What other writers store reads in the kept reading as the name servers were seen to serve
/// it: quoted strings as they are, also with nothing between them, unquoted words as strings
/// of their own, a long quoted string as the API stored it (already cut), escapes decoded; data
/// the reading leaves undecided as non-canonical data.
#[tokio::test]
async fn yandex_cloud_kept_read_of_foreign_forms() {
    let (mock, client) = setup().await;
    let long = "x".repeat(300);
    let stored_long = foreign_txt(&mock, &format!("\"{long}\"")).await;
    assert_eq!(
        stored_long,
        [format!("\"{}\" \"{}\"", "x".repeat(255), "x".repeat(45))]
    );
    mock.control().insert_rrset(
        ZONE,
        NAME,
        "TXT",
        "60",
        &[
            &stored_long[0],
            "\"a\"\"b\"",
            "two words",
            "\"caf\\195\\169\" \"\\\"q\\\"\"",
            "\"\"",
            "a;b",
        ],
    );
    let read = client
        .get_rrset_with(&zone(), &name(), RecordType::TXT, TxtBoundaries::Kept)
        .await
        .unwrap()
        .unwrap();
    let canonical: Vec<&RecordData> = read.records().iter().filter(|d| d.is_canonical()).collect();
    let expected = kept_set(
        NAME,
        &[
            &[&[b'x'; 255], &[b'x'; 45]],
            &[b"a", b"b"],
            &[b"two", b"words"],
            &[b"caf\xc3\xa9", b"\"q\""],
            &[b""],
        ],
    );
    assert_eq!(canonical.len(), expected.records().len(), "{read:?}");
    for data in expected.records() {
        assert!(read.records().contains(data), "{data}: {read:?}");
    }
    assert!(
        read.records()
            .iter()
            .any(|d| !d.is_canonical() && d.as_str() == "a;b"),
        "{read:?}"
    );
    // The joined reading of the same records.
    let joined = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    for value in [long.as_str(), "ab", "twowords", "caf\u{e9}\"q\"", ""] {
        assert!(
            joined
                .records()
                .contains(&Txt::new(value.as_bytes()).unwrap().to_data().unwrap()),
            "{value}: {joined:?}"
        );
    }
    // The client only read.
    assert_eq!(writes(&mock), 0);
}

/// The kept reading tells `"a" "b"` from `"ab"`, and a change of the cuts alone is a write
/// (`common::kept`).
#[tokio::test]
async fn yandex_cloud_kept_txt_tells_cuts_apart() {
    let (_mock, client) = setup().await;
    common::kept::tells_cuts_apart(&client, &zone(), "kept-cuts").await;
}

/// A joined write, a TTL change and the TXT value operations next to a record of several
/// strings keep its strings (`common::kept`).
#[tokio::test]
async fn yandex_cloud_kept_txt_joined_writes_keep_cuts() {
    let (_mock, client) = setup().await;
    common::kept::joined_writes_keep_cuts(&client, &zone(), "kept-joined").await;
}

// ---- SOA and the apex NS set (design section 3.10) ---------------------------------------------

/// The SOA fields of the observed SOA of a new zone (`APEX_SOA`) with its TTL, 3600.
fn seed_soa() -> SoaFields {
    let data = RecordData::parse(RecordType::SOA, APEX_SOA).unwrap();
    SoaFields::of(
        &Soa::from_data(&data).unwrap(),
        Some(RrsetTtl::from_secs(3600).unwrap()),
    )
}

/// The SOA record set the mock holds for the zone: its TTL and its data.
fn mock_soa(mock: &YandexCloudMock) -> (String, Vec<String>) {
    let set = mock.control().rrset(ZONE, ZONE, "SOA").unwrap();
    (set.ttl, set.data)
}

/// A client and a mock whose zone holds the SOA and NS sets the provider creates with a zone.
async fn setup_apex() -> (YandexCloudMock, YandexCloud) {
    let (mock, client) = setup().await;
    mock.control().insert_apex(ZONE);
    (mock, client)
}

/// `get_soa` reports the seven fields and the TTL of the SOA record set with one read of that
/// set; a TTL the answer leaves out is 0; a zone without the set, or with data the client cannot
/// read, is `Protocol`.
#[tokio::test]
async fn yandex_cloud_get_soa() {
    let (mock, client) = setup_apex().await;
    assert_eq!(client.get_soa(&zone()).await.unwrap(), seed_soa());
    let reads = mock.log().matching(Some("GET"), GET_SET);
    assert_eq!(reads.len(), 1);
    assert_eq!(
        reads[0].query.as_deref(),
        Some("name=example.org.&type=SOA")
    );
    assert_eq!(writes(&mock), 0);

    mock.control()
        .insert_rrset(ZONE, ZONE, "SOA", "0", &[APEX_SOA]);
    assert_eq!(
        client.get_soa(&zone()).await.unwrap().ttl,
        Some(RrsetTtl::from_secs(0).unwrap())
    );
    mock.control()
        .insert_rrset(ZONE, ZONE, "SOA", "3600", &["not an soa"]);
    let e = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.control()
        .insert_rrset(ZONE, ZONE, "SOA", "3600", &[APEX_SOA, APEX_SOA]);
    let e = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.control().delete_rrset(ZONE, ZONE, "SOA");
    let e = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// Each of the eight fields is changed by one strict `updateRecordSets` that deletes the SOA set
/// as read and adds the new one; every other field, the serial as read included, is written
/// back; a repeat is `Unchanged` without a write; a change of the set by another writer after the
/// read is run again from a new read.
#[tokio::test]
async fn yandex_cloud_update_soa_fields() {
    let (mock, client) = setup_apex().await;
    let caps = ProviderId::YandexCloud.meta().capabilities;
    let name = |text: &str| Some(TargetName::parse(text).unwrap());
    let updates = [
        (
            SoaField::Mname,
            SoaFields {
                mname: name("ns-zw.example.org."),
                ..SoaFields::default()
            },
        ),
        (
            SoaField::Rname,
            SoaFields {
                rname: name("dns-admin.example.org."),
                ..SoaFields::default()
            },
        ),
        (
            SoaField::Serial,
            SoaFields {
                serial: Some(2_026_120_901),
                ..SoaFields::default()
            },
        ),
        (
            SoaField::Refresh,
            SoaFields {
                refresh: Some(14_400),
                ..SoaFields::default()
            },
        ),
        (
            SoaField::Retry,
            SoaFields {
                retry: Some(4500),
                ..SoaFields::default()
            },
        ),
        (
            SoaField::Expire,
            SoaFields {
                expire: Some(608_400),
                ..SoaFields::default()
            },
        ),
        (
            SoaField::Minimum,
            SoaFields {
                minimum: Some(4500),
                ..SoaFields::default()
            },
        ),
        (
            SoaField::Ttl,
            SoaFields {
                ttl: Some(RrsetTtl::from_secs(7200).unwrap()),
                ..SoaFields::default()
            },
        ),
    ];
    assert_eq!(
        updates.iter().map(|(field, _)| *field).collect::<Vec<_>>(),
        caps.soa_fields
    );
    let mut expected = seed_soa();
    for (field, update) in &updates {
        let (old_ttl, old_data) = mock_soa(&mock);
        let before = writes(&mock);
        assert_eq!(
            client.update_soa(&zone(), update).await.unwrap(),
            SetOutcome::Replaced,
            "{field}"
        );
        assert_eq!(writes(&mock), before + 1, "{field}");
        let body = last_update(&mock);
        assert_eq!(
            body["deletions"],
            json!([{"name": "example.org.", "type": "SOA", "ttl": old_ttl, "data": old_data}]),
            "{field}"
        );
        let (new_ttl, new_data) = mock_soa(&mock);
        assert_eq!(
            body["additions"],
            json!([{"name": "example.org.", "type": "SOA", "ttl": new_ttl, "data": new_data}]),
            "{field}"
        );
        expected = SoaFields {
            mname: update.mname.clone().or(expected.mname),
            rname: update.rname.clone().or(expected.rname),
            serial: update.serial.or(expected.serial),
            refresh: update.refresh.or(expected.refresh),
            retry: update.retry.or(expected.retry),
            expire: update.expire.or(expected.expire),
            minimum: update.minimum.or(expected.minimum),
            ttl: update.ttl.or(expected.ttl),
        };
        assert_eq!(client.get_soa(&zone()).await.unwrap(), expected, "{field}");
        assert_eq!(
            client.update_soa(&zone(), update).await.unwrap(),
            SetOutcome::Unchanged,
            "{field}"
        );
        assert_eq!(writes(&mock), before + 1, "{field}");
    }
    assert_eq!(
        mock_soa(&mock),
        (
            "7200".to_owned(),
            vec![
                "ns-zw.example.org. dns-admin.example.org. 2026120901 14400 4500 608400 4500"
                    .to_owned()
            ]
        )
    );
    // A record set written below the apex leaves the serial as it is (the provider never moves
    // it, observed on 2026-12-09).
    client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, Some(60), &["192.0.2.1"]),
            Expect::Absent,
        )
        .await
        .unwrap();
    assert_eq!(
        client.get_soa(&zone()).await.unwrap().serial,
        Some(2_026_120_901)
    );
    // Another writer changes the SOA between the read and the write: the deletion no longer
    // matches, and the update runs once more from a new read.
    let control = mock.control().clone();
    mock.faults().push(Fault::on("POST", UPDATE).run(move || {
        control.insert_rrset(
            ZONE,
            ZONE,
            "SOA",
            "7200",
            &["ns-zw.example.org. other.example.org. 2026120902 14400 4500 608400 4500"],
        );
    }));
    let before = writes(&mock);
    let retry = SoaFields {
        retry: Some(1200),
        ..SoaFields::default()
    };
    assert_eq!(
        client.update_soa(&zone(), &retry).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(writes(&mock), before + 2);
    assert_eq!(
        mock_soa(&mock).1,
        ["ns-zw.example.org. other.example.org. 2026120902 14400 1200 608400 4500"]
    );
}

/// What `update_soa` refuses before any request: an empty update, the provider's default as the
/// TTL, an MNAME or RNAME whose text needs an escape; after the read, with nothing written, a
/// serial that does not follow the one read (the API itself takes a smaller one, observed on
/// 2026-12-09). An equal serial is no change.
#[tokio::test]
async fn yandex_cloud_update_soa_refusals() {
    let (mock, client) = setup_apex().await;
    let escaped = || Some(TargetName::parse("first\\.last.example.org.").unwrap());
    for (what, update) in [
        ("empty", SoaFields::default()),
        (
            "the provider's default",
            SoaFields {
                ttl: Some(RrsetTtl::ProviderDefault),
                ..SoaFields::default()
            },
        ),
        (
            "an escaped RNAME",
            SoaFields {
                rname: escaped(),
                ..SoaFields::default()
            },
        ),
        (
            "an escaped MNAME",
            SoaFields {
                mname: escaped(),
                ..SoaFields::default()
            },
        ),
    ] {
        let e = client.update_soa(&zone(), &update).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{what}: {e:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
    mock.control().insert_rrset(
        ZONE,
        ZONE,
        "SOA",
        "3600",
        &["ns1.yandexcloud.test. mx.cloud.yandex.test. 5 10800 900 604800 900"],
    );
    let smaller = SoaFields {
        serial: Some(4),
        ..SoaFields::default()
    };
    let e = client.update_soa(&zone(), &smaller).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    let equal = SoaFields {
        serial: Some(5),
        ..SoaFields::default()
    };
    assert_eq!(
        client.update_soa(&zone(), &equal).await.unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), 0);
}

/// An `updateRecordSets` the provider answers as done while the SOA keeps its old value is found
/// by the read after the write: `Rejected`, which may have been applied.
#[tokio::test]
async fn yandex_cloud_update_soa_read_back() {
    let (mock, client) = setup_apex().await;
    mock.faults().push(
        Fault::on("POST", UPDATE).respond(
            200,
            json!({
                "id": "dnsop0000000000000099",
                "description": "Update DNS RecordSets",
                "done": true,
                "response": {"@type": "type.googleapis.com/yandex.cloud.dns.v1.RecordSetDiff"},
            })
            .to_string(),
        ),
    );
    let update = SoaFields {
        minimum: Some(4500),
        ..SoaFields::default()
    };
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(writes(&mock), 1);
    assert_eq!(mock_soa(&mock).1, [APEX_SOA]);
}

/// The apex NS set under `Expect::Matches`: widened by a name server, reduced to a name server
/// without the provider's two (the API takes it, observed on 2026-12-09), and put back, each one
/// strict `updateRecordSets` that deletes the set as read and adds the new one; `Any`, `Absent`
/// and a delete refused before any request.
#[tokio::test]
async fn yandex_cloud_apex_ns_replace() {
    let (mock, client) = setup_apex().await;
    let read = client
        .get_rrset(&zone(), &zone(), RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records().len(), 2);
    let set = |texts: &[&str]| rrset(ZONE, RecordType::NS, Some(3600), texts);
    let wider = set(&[APEX_NS[0], APEX_NS[1], "ns.other.example.net."]);
    let alone = set(&["ns.other.example.net."]);
    let mut current = read.clone();
    for (wanted, data) in [
        (
            &wider,
            vec![APEX_NS[0], APEX_NS[1], "ns.other.example.net."],
        ),
        (&alone, vec!["ns.other.example.net."]),
        (&read, APEX_NS.to_vec()),
    ] {
        let before = writes(&mock);
        assert_eq!(
            client
                .set_rrset(&zone(), wanted, Expect::Matches(&current))
                .await
                .unwrap(),
            SetOutcome::Replaced
        );
        assert_eq!(writes(&mock), before + 1);
        let body = last_update(&mock);
        assert_eq!(body["deletions"][0]["type"], "NS");
        assert_eq!(body["deletions"][0]["name"], "example.org.");
        assert_eq!(body["additions"][0]["ttl"], "3600");
        let mut held = mock.control().rrset(ZONE, ZONE, "NS").unwrap().data;
        held.sort();
        let mut data: Vec<String> = data.iter().map(|d| (*d).to_owned()).collect();
        data.sort();
        assert_eq!(held, data);
        current = client
            .get_rrset(&zone(), &zone(), RecordType::NS)
            .await
            .unwrap()
            .unwrap();
        assert!(current.same_records(wanted), "{current:?}");
        assert_eq!(
            client
                .set_rrset(&zone(), wanted, Expect::Matches(&current))
                .await
                .unwrap(),
            SetOutcome::Unchanged
        );
    }
    mock.log().clear();
    for expect in [Expect::Any, Expect::Absent] {
        let e = client.set_rrset(&zone(), &wider, expect).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    }
    let e = client
        .delete_rrset(&zone(), &zone(), RecordType::NS, Expect::Matches(&current))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

/// The apex steps of `tests/common/apex.rs` hold against the mock, every offered step taken, and
/// the restore of the live test puts back what a body that stopped half-way changed
/// (`common::apex::twin`).
#[tokio::test]
async fn yandex_cloud_apex_steps_hold_against_the_mock() {
    let (mock, client) = setup_apex().await;
    let log = mock.log().clone();
    common::apex::twin(&client, &zone(), move || log.len()).await;
}

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------

/// The connection check and the listings; writes nothing (`common::live::read_only`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_yandex_cloud_read_only() {
    common::live::read_only(ProviderId::YandexCloud).await;
}

/// The steps of `live_yandex_cloud_read_only` against the mock, `get_soa` among them (the SOA and
/// NS sets a new zone holds, `Control::insert_apex`): no write.
#[tokio::test]
async fn yandex_cloud_read_only_holds_against_the_mock() {
    let (mock, client) = setup_apex().await;
    let log = mock.log().clone();
    common::live::read_only_at(&client, &zone(), move || log.len()).await;
    assert_eq!(writes(&mock), 0);
}

/// The apex test in the throwaway zone the maintainer names in
/// `ZONEWRIGHT_LIVE_YANDEX_CLOUD_APEX_ZONE` (`common::live::apex`): refused when it equals,
/// contains or lies within the zone of the series, or when the public DNS delegates it; the steps
/// of `common::apex::apex_steps`; everything they changed put back afterwards, also when the body
/// failed. Every SOA field (MNAME, RNAME, the serial, REFRESH, RETRY, EXPIRE, MINIMUM and the
/// TTL), each one strict `updateRecordSets` that deletes the SOA set as read and adds the new
/// one, and the apex NS set widened by a name server under the zone and put back. The zone's
/// folder must be the configured `folder_id`, or its identifier set in `zone_ids`. No run
/// exists: about 45 requests, a few minutes (an estimate).
///
/// After a rate refusal nothing more is sent, the cleanup included (`TESTING_PROVIDERS.md`,
/// section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_yandex_cloud_apex() {
    common::live::apex(ProviderId::YandexCloud).await;
}

/// A zone the account does not hold, an AAAA and an NS set, the bounds of the TTL
/// (`common::live::probes`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_yandex_cloud_probes() {
    common::live::probes(ProviderId::YandexCloud).await;
}

fn live_env(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| panic!("set {key} to run the live test"))
}

/// A random 64-bit number without a dependency: the standard library seeds its hasher keys
/// randomly per process.
fn random_u64() -> u64 {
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

/// Adds and removes two values under a generated label in the zone the maintainer names, and
/// removes exactly the values it added afterwards, also when the body failed. A second client
/// on its own context then races the first on a fresh name, so that the strict call's refusal
/// of a stale write is observed. The record-level round trip is
/// `live_yandex_cloud_record_round_trip`.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_yandex_cloud_add_and_remove() {
    common::live::log();
    let settings = live_env("ZONEWRIGHT_LIVE_YANDEX_CLOUD_SETTINGS");
    let credentials = live_env("ZONEWRIGHT_LIVE_YANDEX_CLOUD_CREDENTIALS");
    let zone = dn(&live_env("ZONEWRIGHT_LIVE_YANDEX_CLOUD_ZONE"));
    let build = |ctx: &Context| {
        AnyProvider::from_json(
            ProviderId::YandexCloud,
            &settings,
            &SecretString::from(credentials.clone()),
            ctx,
        )
        .unwrap()
    };
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = Arc::new(build(&ctx));
    let tag = random_u64();
    let name = zone.prepend(&format!("_zw-live-{tag:016x}")).unwrap();
    let values = [
        txt(&format!("zw-live-{tag:016x}-a")),
        txt(&format!("zw-live-{tag:016x}-b")),
    ];
    let probe = zone.prepend(&format!("_zw-live-{tag:016x}-probe")).unwrap();
    let probe_values = [
        txt(&format!("zw-live-{tag:016x}-p")),
        txt(&format!("zw-live-{tag:016x}-q")),
    ];

    common::live::announce("add_and_remove", &[&name, &probe]);
    // The client of the second writer in the probe at the end of the body.
    let other_ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let second = build(&other_ctx);
    let body = {
        let (client, zone, name, values) =
            (client.clone(), zone.clone(), name.clone(), values.clone());
        let (probe, probe_values) = (probe.clone(), probe_values.clone());
        tokio::spawn(async move {
            let report = client.check([&zone]).await.unwrap();
            assert!(report.zones[0].found, "{report:?}");
            let [a, b] = &values;
            // A write of unknown outcome is settled by a read (`common::live::settle`).
            let add = |value: &Txt, applied: AddOutcome| {
                let (client, zone, name, value) =
                    (client.clone(), zone.clone(), name.clone(), value.clone());
                async move {
                    common::live::settle_value(
                        "add_and_remove",
                        "add",
                        &client,
                        &zone,
                        &name,
                        &value,
                        true,
                        applied,
                        || client.add_txt_value(&zone, &name, &value, None),
                    )
                    .await
                }
            };
            let remove = |value: &Txt, applied: RemoveOutcome| {
                let (client, zone, name, value) =
                    (client.clone(), zone.clone(), name.clone(), value.clone());
                async move {
                    common::live::settle_value(
                        "add_and_remove",
                        "removal",
                        &client,
                        &zone,
                        &name,
                        &value,
                        false,
                        applied,
                        || client.remove_txt_value(&zone, &name, &value),
                    )
                    .await
                }
            };
            assert_eq!(
                add(a, AddOutcome::Created).await.unwrap(),
                AddOutcome::Created
            );
            assert_eq!(
                add(b, AddOutcome::Appended).await.unwrap(),
                AddOutcome::Appended
            );
            common::live::stop_if_rate_refused("add_and_remove");
            assert_eq!(
                client.add_txt_value(&zone, &name, b, None).await.unwrap(),
                AddOutcome::AlreadyPresent
            );
            // What the API accepted is what the name servers serve.
            let served = values.iter().map(|v| v.to_data().unwrap()).collect();
            common::live::dns(
                ProviderId::YandexCloud,
                &zone,
                &name,
                RecordType::TXT,
                Dns::Exact(served),
            )
            .await;
            assert_eq!(
                remove(a, RemoveOutcome::Removed).await.unwrap(),
                RemoveOutcome::Removed
            );
            common::live::stop_if_rate_refused("add_and_remove");
            assert_eq!(
                client.remove_txt_value(&zone, &name, a).await.unwrap(),
                RemoveOutcome::NotPresent
            );
            assert_eq!(
                remove(b, RemoveOutcome::RrsetDeleted).await.unwrap(),
                RemoveOutcome::RrsetDeleted
            );
            common::live::dns(
                ProviderId::YandexCloud,
                &zone,
                &name,
                RecordType::TXT,
                Dns::Exact(vec![]),
            )
            .await;

            // Two clients on separate contexts add to a fresh name at once: both read "no set",
            // and the strict call refuses the second create. Neither value may be lost.
            common::live::stop_if_rate_refused("add_and_remove");
            let (a, b) = tokio::join!(
                client.add_txt_value(&zone, &probe, &probe_values[0], None),
                second.add_txt_value(&zone, &probe, &probe_values[1], None),
            );
            eprintln!("strict-call probe: {a:?} / {b:?}");
            for result in [&a, &b] {
                if let Err(e) = result {
                    common::live::note(e);
                    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
                }
            }
            for value in &probe_values {
                client
                    .add_txt_value(&zone, &probe, value, None)
                    .await
                    .unwrap();
            }
            for value in &probe_values {
                common::live::stop_if_rate_refused("add_and_remove");
                assert_eq!(
                    client
                        .add_txt_value(&zone, &probe, value, None)
                        .await
                        .unwrap(),
                    AddOutcome::AlreadyPresent
                );
            }
        })
    };
    let outcome = common::live::body_ended("add_and_remove", &[&name, &probe], body.await);

    // Cleanup: exactly the values this test added, with the value operations.
    let mut cleanup = Vec::new();
    for (at, list) in [(&name, &values), (&probe, &probe_values)] {
        for value in list {
            if !common::live::cleanup_may_send(&mut cleanup, &format!("{at} TXT {value:?}")) {
                continue;
            }
            if let Err(e) = client.remove_txt_value(&zone, at, value).await {
                common::live::note(&e);
                cleanup.push(format!("{at} TXT {value:?}: {e}"));
            }
        }
    }
    common::live::report_cleanup("add_and_remove", &cleanup);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}

/// A record-level round trip on names the test generates (`_zw-live-<random>-rr` and
/// `-cn` below the zone the maintainer names): A with the smallest TTL (0, which the API takes:
/// `live_yandex_cloud_probes`), TXT with spaces, a `;` and more than 255 characters, HTTPS with
/// an unquoted `alpn`, and a CNAME whose target lies in the zone (written absolute with the
/// trailing dot; the run of 2026-12-06 read it back as written). Created with `Expect::Absent`,
/// read back, `Unchanged` when written again, listed, replaced under `Expect::Matches`, its TTL
/// alone changed to 60, and deleted under `Expect::Matches`, each delete followed by a read
/// that finds nothing. Every set is asked at every name server of the zone after its create,
/// after the replacement and the change of the TTL, and after its delete
/// (`common::live::dns`, `Dns::Exact`).
///
/// About 40 requests and 10 questions to the name servers; on 2026-12-06 a new set was served
/// at once and a removed one after about 6 s, so a run takes about a minute. Whatever the body
/// left is deleted afterwards, also when it failed, and only while the set holds nothing but
/// what the test wrote.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_yandex_cloud_record_round_trip() {
    common::live::log();
    let settings = live_env("ZONEWRIGHT_LIVE_YANDEX_CLOUD_SETTINGS");
    let credentials = live_env("ZONEWRIGHT_LIVE_YANDEX_CLOUD_CREDENTIALS");
    let zone = dn(&live_env("ZONEWRIGHT_LIVE_YANDEX_CLOUD_ZONE"));
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = Arc::new(
        AnyProvider::from_json(
            ProviderId::YandexCloud,
            &settings,
            &SecretString::from(credentials),
            &ctx,
        )
        .unwrap(),
    );
    let tag = random_u64();
    let outcome: Result<(), Box<dyn std::any::Any + Send>>;
    let cname_name = zone.prepend(&format!("_zw-live-{tag:016x}-cn")).unwrap();
    let cname_set = RrSet::new(
        cname_name.clone(),
        RecordType::CNAME,
        None,
        [RecordData::parse(
            RecordType::CNAME,
            &format!("_zw-live-{tag:016x}-rr.{}", zone.without_dot()),
        )
        .unwrap()],
    )
    .unwrap();
    // A round trip of A, TXT, HTTPS and CNAME record sets on fresh names of the test's own. The
    // cleanup deletes exactly these sets, under an expectation that they hold only what the test
    // wrote, so nothing written by anyone else is removed.
    let records = zone.prepend(&format!("_zw-live-{tag:016x}-rr")).unwrap();
    let a_set = RrSet::new(
        records.clone(),
        RecordType::A,
        Some(RrsetTtl::from_secs(0).unwrap()),
        [
            rd(RecordType::A, "192.0.2.1"),
            rd(RecordType::A, "192.0.2.2"),
        ],
    )
    .unwrap();
    let a_next = RrSet::new(
        records.clone(),
        RecordType::A,
        None,
        [rd(RecordType::A, "192.0.2.3")],
    )
    .unwrap();
    let txt_set = RrSet::new(
        records.clone(),
        RecordType::TXT,
        None,
        [
            Txt::new(format!("zw-live {tag:016x} with spaces; and a semicolon"))
                .unwrap()
                .to_data()
                .unwrap(),
            Txt::new("z".repeat(300)).unwrap().to_data().unwrap(),
        ],
    )
    .unwrap();
    let https_set = RrSet::new(
        records.clone(),
        RecordType::HTTPS,
        None,
        [rd(RecordType::HTTPS, "1 . alpn=h3,h2 port=8443")],
    )
    .unwrap();
    common::live::announce("record_round_trip", &[&records, &cname_name]);
    {
        let record_body = tokio::spawn({
            let (client, zone, records) = (client.clone(), zone.clone(), records.clone());
            let (cname_name, cname_set) = (cname_name.clone(), cname_set.clone());
            let (a_set, a_next, txt_set, https_set) = (
                a_set.clone(),
                a_next.clone(),
                txt_set.clone(),
                https_set.clone(),
            );
            async move {
                // A write of unknown outcome is settled by a read (`common::live::settle`).
                // `prior`: `None` writes with `Expect::Absent`, a set with `Expect::Matches`.
                let write = |set: &RrSet, prior: Option<&RrSet>, applied: SetOutcome| {
                    let (client, zone, set) = (client.clone(), zone.clone(), set.clone());
                    let prior = prior.cloned();
                    async move {
                        common::live::settle(
                            "record_round_trip",
                            "write",
                            &client,
                            &zone,
                            set.name(),
                            set.rtype(),
                            |read| {
                                read.is_some_and(|r| {
                                    r.same_records(&set)
                                        && set.ttl().is_none_or(|ttl| r.ttl() == Some(ttl))
                                })
                            },
                            applied,
                            || {
                                let expect = prior.as_ref().map_or(Expect::Absent, Expect::Matches);
                                client.set_rrset(&zone, &set, expect)
                            },
                        )
                        .await
                    }
                };
                for set in [&a_set, &txt_set, &https_set] {
                    assert_eq!(
                        write(set, None, SetOutcome::Created).await.unwrap(),
                        SetOutcome::Created,
                        "{}",
                        set.rtype()
                    );
                    let read = client
                        .get_rrset(&zone, &records, set.rtype())
                        .await
                        .unwrap()
                        .unwrap();
                    eprintln!("record-level probe: {} read back as {read:?}", set.rtype());
                    assert!(read.same_records(set), "{read:?}");
                    common::live::stop_if_rate_refused("record_round_trip");
                    assert_eq!(
                        client.set_rrset(&zone, set, Expect::Any).await.unwrap(),
                        SetOutcome::Unchanged
                    );
                }
                let listing = client.list_rrsets(&zone).await.unwrap();
                // A set written without a TTL is listed with the TTL of the client's settings.
                for set in [&a_set, &txt_set, &https_set] {
                    assert!(
                        listing.rrsets.iter().any(|listed| listed.same_records(set)
                            && set.ttl().is_none_or(|ttl| listed.ttl() == Some(ttl))),
                        "{} not listed",
                        set.rtype()
                    );
                }
                eprintln!("record-level probe: skipped {:?}", listing.skipped);
                // What the API accepted is what the name servers serve.
                for set in [&a_set, &txt_set, &https_set] {
                    common::live::dns(
                        ProviderId::YandexCloud,
                        &zone,
                        &records,
                        set.rtype(),
                        Dns::Exact(set.records().to_vec()),
                    )
                    .await;
                }
                assert_eq!(
                    write(&a_next, Some(&a_set), SetOutcome::Replaced)
                        .await
                        .unwrap(),
                    SetOutcome::Replaced
                );
                // A replacement without a TTL keeps the set's.
                let a_replaced = a_next.clone().with_ttl(a_set.ttl());
                assert_eq!(
                    client
                        .get_rrset(&zone, &records, RecordType::A)
                        .await
                        .unwrap(),
                    Some(a_replaced.clone())
                );
                common::live::dns(
                    ProviderId::YandexCloud,
                    &zone,
                    &records,
                    RecordType::A,
                    Dns::Exact(a_next.records().to_vec()),
                )
                .await;
                // The TTL alone: the values stay.
                let a_retuned = a_next
                    .clone()
                    .with_ttl(Some(RrsetTtl::from_secs(60).unwrap()));
                assert_eq!(
                    write(&a_retuned, Some(&a_replaced), SetOutcome::Replaced)
                        .await
                        .unwrap(),
                    SetOutcome::Replaced
                );
                let read = client
                    .get_rrset(&zone, &records, RecordType::A)
                    .await
                    .unwrap();
                eprintln!("record-level probe: A after the TTL change reads {read:?}");
                assert_eq!(read, Some(a_retuned.clone()));
                common::live::dns(
                    ProviderId::YandexCloud,
                    &zone,
                    &records,
                    RecordType::A,
                    Dns::Exact(a_next.records().to_vec()),
                )
                .await;
                common::live::stop_if_rate_refused("record_round_trip");
                let e = client
                    .set_rrset(&zone, &a_set, Expect::Matches(&a_set))
                    .await
                    .unwrap_err();
                assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
                common::live::stop_if_rate_refused("record_round_trip");
                let e = client
                    .set_rrset(&zone, &a_set, Expect::Absent)
                    .await
                    .unwrap_err();
                assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
                assert_eq!(
                    write(&cname_set, None, SetOutcome::Created).await.unwrap(),
                    SetOutcome::Created
                );
                let read = client
                    .get_rrset(&zone, &cname_name, RecordType::CNAME)
                    .await
                    .unwrap()
                    .unwrap();
                eprintln!("record-level probe: CNAME read back as {read:?}");
                assert!(read.same_records(&cname_set), "{read:?}");
                common::live::stop_if_rate_refused("record_round_trip");
                assert_eq!(
                    client
                        .set_rrset(&zone, &cname_set, Expect::Any)
                        .await
                        .unwrap(),
                    SetOutcome::Unchanged
                );
                common::live::dns(
                    ProviderId::YandexCloud,
                    &zone,
                    &cname_name,
                    RecordType::CNAME,
                    Dns::Exact(cname_set.records().to_vec()),
                )
                .await;

                // Deletes, each read at once afterwards and then asked at the name servers.
                for (name, set) in [
                    (&records, &a_retuned),
                    (&records, &txt_set),
                    (&records, &https_set),
                    (&cname_name, &cname_set),
                ] {
                    let rtype = set.rtype();
                    assert_eq!(
                        common::live::settle_delete(
                            "record_round_trip",
                            "delete",
                            &client,
                            &zone,
                            name,
                            rtype,
                            DeleteOutcome::Deleted,
                            || client.delete_rrset(&zone, name, rtype, Expect::Matches(set)),
                        )
                        .await
                        .unwrap(),
                        DeleteOutcome::Deleted,
                        "{rtype}"
                    );
                    assert_eq!(
                        client.get_rrset(&zone, name, rtype).await.unwrap(),
                        None,
                        "{rtype}"
                    );
                    common::live::dns(
                        ProviderId::YandexCloud,
                        &zone,
                        name,
                        rtype,
                        Dns::Exact(vec![]),
                    )
                    .await;
                }
            }
        });
        outcome = common::live::body_ended(
            "record_round_trip",
            &[&records, &cname_name],
            record_body.await,
        );
    }

    let mut cleanup = Vec::new();
    // The record-level sets: deleted only while they hold nothing but what the test wrote.
    for (rtype, ours) in [
        (RecordType::A, [a_set.records(), a_next.records()].concat()),
        (RecordType::TXT, txt_set.records().to_vec()),
        (RecordType::HTTPS, https_set.records().to_vec()),
    ] {
        let what = format!("{records} {rtype}");
        if !common::live::cleanup_may_send(&mut cleanup, &what) {
            continue;
        }
        match client.get_rrset(&zone, &records, rtype).await {
            Ok(Some(current)) => {
                if !current.records().iter().all(|r| ours.contains(r)) {
                    cleanup.push(format!("{rtype} at the test's name holds foreign records"));
                } else if common::live::cleanup_may_send(&mut cleanup, &what)
                    && let Err(e) = client
                        .delete_rrset(&zone, &records, rtype, Expect::Matches(&current))
                        .await
                {
                    common::live::note(&e);
                    cleanup.push(format!("{what}: {e}"));
                }
            }
            Ok(None) => {}
            Err(e) => {
                common::live::note(&e);
                cleanup.push(format!("{what}: {e}"));
            }
        }
    }
    // The CNAME the test wrote, also if the API returned its target in a spelling the client
    // reads as non-canonical data.
    let our_cname = |record: &RecordData| {
        cname_set.records().contains(record)
            || (!record.is_canonical()
                && RecordData::parse(RecordType::CNAME, record.as_str())
                    .ok()
                    .is_some_and(|data| cname_set.records().contains(&data)))
    };
    let what = format!("{cname_name} CNAME");
    let read = if common::live::cleanup_may_send(&mut cleanup, &what) {
        client
            .get_rrset(&zone, &cname_name, RecordType::CNAME)
            .await
            .map(Some)
    } else {
        Ok(None)
    };
    match read {
        Ok(Some(Some(current))) if current.records().iter().all(our_cname) => {
            if common::live::cleanup_may_send(&mut cleanup, &what)
                && let Err(e) = client
                    .delete_rrset(
                        &zone,
                        &cname_name,
                        RecordType::CNAME,
                        Expect::Matches(&current),
                    )
                    .await
            {
                common::live::note(&e);
                cleanup.push(format!("{what}: {e}"));
            }
        }
        Ok(Some(Some(_))) => {
            cleanup.push("the CNAME at the test's name holds foreign data".into());
        }
        Ok(Some(None) | None) => {}
        Err(e) => {
            common::live::note(&e);
            cleanup.push(format!("{what}: {e}"));
        }
    }
    common::live::report_cleanup("record_round_trip", &cleanup);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}

/// What a request path calls, without the identifiers in it (zone, operation): the custom
/// method of a zone (`updateRecordSets`), or the kind of resource.
fn live_call(path: &str) -> String {
    if let Some((_, method)) = path.rsplit_once(':') {
        method.to_owned()
    } else if path.contains("/operations/") {
        "operation".to_owned()
    } else if path.ends_with("/tokens") {
        "token".to_owned()
    } else if path.contains("/zones/") {
        "zone".to_owned()
    } else {
        "zones".to_owned()
    }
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

    /// Method, call (see [`live_call`]) and status of every request since `mark`.
    fn since(&self, mark: usize) -> Vec<(String, String, Option<u16>)> {
        match self {
            Requests::Live => common::live::log()
                .since(mark)
                .into_iter()
                .map(|s| (s.method, live_call(&s.path), s.status))
                .collect(),
            Requests::Mock(log) => log
                .entries()
                .into_iter()
                .skip(mark)
                .map(|r| (r.method.to_string(), live_call(&r.path), r.status))
                .collect(),
        }
    }

    /// Method, call and status of every request since `mark`, as one line of the run's record.
    fn sent(&self, mark: usize) -> String {
        let sent: Vec<String> = self
            .since(mark)
            .into_iter()
            .map(|(method, call, status)| match status {
                Some(status) => format!("{method} {call} {status}"),
                None => format!("{method} {call} no answer"),
            })
            .collect();
        format!("[{}]", sent.join(", "))
    }

    /// The number of requests since `mark` whose call is `call`.
    fn count(&self, mark: usize, call: &str) -> usize {
        self.since(mark)
            .iter()
            .filter(|(_, c, _)| c == call)
            .count()
    }

    /// The number of requests since `mark`.
    fn total(&self, mark: usize) -> usize {
        self.since(mark).len()
    }

    /// True when a request since `mark` was a write: the client writes only with
    /// `updateRecordSets` (a `POST` alone is no write: the IAM token is a `POST` too).
    fn wrote(&self, mark: usize) -> bool {
        self.count(mark, "updateRecordSets") > 0
    }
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
        common::live::dns(
            ProviderId::YandexCloud,
            &zone,
            &name,
            rtype,
            Dns::Exact(expected),
        )
        .await;
    })
    .await
    .is_ok()
}

/// Asks every authoritative name server of `zone` for `name` and `rtype` until each answers
/// exactly `expected` or `timeout` has passed, and prints what each server answered last and when
/// it first answered as expected. An observation: it fails nothing, whatever the servers say.
/// `ZONEWRIGHT_LIVE_DNS=off` skips it, as it skips `common::live::dns`.
#[cfg(feature = "inspector")]
// The output of a live run is its record.
#[allow(clippy::print_stderr)]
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
#[allow(clippy::print_stderr)]
async fn live_observe(
    _zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    _expected: Vec<RecordData>,
    _timeout: Duration,
) {
    eprintln!("live: observe: SKIPPED for {name} {rtype} (built without the inspector feature)");
}

/// `live_observe`, or, without the name servers (the twin), a printed line.
#[allow(clippy::print_stderr)]
async fn observe(
    dns: bool,
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    expected: Vec<RecordData>,
    timeout: Duration,
) {
    if !dns {
        eprintln!("live: observe: NOT ASKED for {name} {rtype} (run without the name servers)");
        return;
    }
    live_observe(zone, name, rtype, expected, timeout).await;
}

/// What a live test that collects its findings met: the steps that did not hold, and the
/// questions to the name servers that failed.
#[derive(Default)]
struct LiveFindings {
    failed: Vec<String>,
    dns_failures: usize,
    /// Ask the name servers; false in the twin, which prints every question as not asked.
    dns: bool,
}

// The output of a live run is its record.
#[allow(clippy::print_stderr)]
impl LiveFindings {
    /// Name-server questions that may fail before the rest are skipped: each failed one waits
    /// for the whole propagation timeout.
    const DNS_FAILURES: usize = 2;

    /// Records `what` when `ok` is false; returns `ok`.
    fn note(&mut self, ok: bool, what: String) -> bool {
        if !ok {
            eprintln!("live: assumptions: FAILED: {what}");
            self.failed.push(what);
        }
        ok
    }

    /// Asks every name server for `name` and `rtype` (`Dns::Exact(expected)`, an empty list: the
    /// set is gone) and records a failure. An NS set below the zone is a delegation, which a name
    /// server answers with a referral; ANAME is not a type of the DNS, a name server answers A
    /// and AAAA for it: both are skipped with a printed line. After two failed questions the rest
    /// are recorded as not asked.
    async fn served(
        &mut self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        expected: Vec<RecordData>,
        when: &str,
    ) {
        if rtype == RecordType::NS && name != zone {
            eprintln!(
                "live: dns: SKIPPED for {name} {rtype} {when} (a delegation is answered with a \
                 referral)"
            );
            return;
        }
        if rtype == RecordType::ANAME {
            eprintln!(
                "live: dns: SKIPPED for {name} {rtype} {when} (not a type of the DNS: the name \
                 servers answer A and AAAA at the name)"
            );
            return;
        }
        if !self.dns {
            eprintln!(
                "live: dns: NOT ASKED for {name} {rtype} {when} (run without the name servers)"
            );
            return;
        }
        if self.dns_failures >= Self::DNS_FAILURES {
            self.note(
                false,
                format!("{name} {rtype} {when}: not asked at the name servers"),
            );
            return;
        }
        if !live_served(zone, name, rtype, expected).await {
            self.dns_failures += 1;
            self.note(
                false,
                format!("the name servers do not serve {name} {rtype} {when}"),
            );
        }
    }
}
/// The TTL every set of the assumptions is written with: the smallest, see the test's
/// documentation.
const PLAN_TTL: u32 = 0;
/// The TTL the changes of the TTL alone ask for.
const PLAN_RAISED_TTL: u32 = 60;

/// A set of the assumptions with the given TTL.
fn plan_set(name: DomainName, rtype: RecordType, ttl: Option<u32>, texts: &[String]) -> RrSet {
    RrSet::new(
        name,
        rtype,
        ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
        texts.iter().map(|t| rd(rtype, t)),
    )
    .unwrap()
}

fn plan_strings(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|t| (*t).to_owned()).collect()
}

/// A TXT set of the assumptions, with [`PLAN_TTL`].
fn plan_txt_set(name: DomainName, values: &[Txt]) -> RrSet {
    RrSet::new(
        name,
        RecordType::TXT,
        Some(RrsetTtl::from_secs(PLAN_TTL).unwrap()),
        values.iter().map(|v| v.to_data().unwrap()),
    )
    .unwrap()
}

/// What `live_yandex_cloud_assumptions` and its twin write, under one generated label
/// `<prefix>-<16 hex digits>` and a second one for the experiment.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    base: DomainName,
    tag: String,
    host: DomainName,
    txt_name: DomainName,
    value_name: DomainName,
    race_name: DomainName,
    refused_name: DomainName,
    txt_values: Vec<Txt>,
    sets: Vec<RrSet>,
    experiment: [RrSet; 2],
    writable: Vec<RecordType>,
    /// Every name and type a run may write at, for the announcement and the cleanup.
    created: Vec<(DomainName, RecordType)>,
}

impl Plan {
    fn new(zone: &DomainName, prefix: &str) -> Plan {
        let capabilities = ProviderId::YandexCloud.meta().capabilities;
        let zone = zone.clone();
        let tag = format!("{:016x}", common::live::random_u64());
        let base = zone.prepend(&format!("{prefix}-{tag}")).unwrap();
        assert_ne!(base, zone);
        // `prepend` takes one label, and some of the names below have two.
        let owner = |labels: &str| {
            labels
                .rsplit('.')
                .fold(base.clone(), |name, label| name.prepend(label).unwrap())
        };
        let set = plan_set;
        let strings = plan_strings;
        let txt_set = plan_txt_set;
        let host = owner("host");
        let (h, z) = (host.to_string(), zone.to_string());
        let ttl = Some(PLAN_TTL);
        // The experiment of step 11, under a label of its own.
        let experiment_base = zone
            .prepend(&format!("{prefix}-{:016x}", common::live::random_u64()))
            .unwrap();
        assert_ne!(experiment_base, base);
        let experiment = [
            set(
                experiment_base.prepend("asked-first").unwrap(),
                RecordType::A,
                ttl,
                &strings(&["192.0.2.30"]),
            ),
            set(
                experiment_base.prepend("*").unwrap(),
                RecordType::A,
                ttl,
                &strings(&["192.0.2.31"]),
            ),
        ];
        let txt_values = [
            txt(&format!("zw-live-{tag}-plain")),
            txt(&format!("zw-live {tag} says \"hi\"")),
            txt(&format!("zw-live-{tag}-back\\slash")),
            txt(&format!("zw-live-{tag}-caf\u{e9}-\u{44e}\u{43d}\u{438}")),
            txt(&format!("v=zw-live{tag}; k=rsa; p=abc")),
            txt(&"z".repeat(300)),
        ];
        let txt_name = owner("txt");
        let value_name = owner("txt-values");
        let race_name = owner("txt-race");
        let refused_name = owner("refused");
        let sets: Vec<RrSet> = vec![
            // The address of the name the targets inside the zone point at; written first.
            set(
                host.clone(),
                RecordType::A,
                ttl,
                &strings(&["192.0.2.1", "192.0.2.2"]),
            ),
            set(owner("*"), RecordType::A, ttl, &strings(&["192.0.2.20"])),
            set(
                owner("v6"),
                RecordType::AAAA,
                ttl,
                &strings(&["2001:db8::10", "2001:db8::11"]),
            ),
            // The one set without a TTL: the client's configured TTL.
            set(
                owner("v6-default"),
                RecordType::AAAA,
                None,
                &strings(&["2001:db8::20"]),
            ),
            set(
                owner("aname"),
                RecordType::ANAME,
                ttl,
                std::slice::from_ref(&h),
            ),
            set(
                owner("aname-out"),
                RecordType::ANAME,
                ttl,
                &strings(&["target.example.net."]),
            ),
            set(
                owner("aname-apex"),
                RecordType::ANAME,
                ttl,
                std::slice::from_ref(&z),
            ),
            set(
                base.clone(),
                RecordType::CAA,
                ttl,
                &strings(&[
                    "0 issue \"ca.example.net\"",
                    "0 issuewild \"ca.example.net\"",
                ]),
            ),
            set(
                owner("caa-contact"),
                RecordType::CAA,
                ttl,
                &strings(&[
                    "0 iodef \"mailto:security@example.net\"",
                    "0 contactemail \"security@example.net\"",
                    "0 contactphone \"+15550100\"",
                    // A tag the page does not list, seen stored and served on 2026-12-07.
                    "0 tbs \"zw\"",
                ]),
            ),
            set(
                owner("caa-critical"),
                RecordType::CAA,
                ttl,
                // An escaped quote inside a CAA value: seen by the probe of 2026-12-06, written by
                // the client since.
                &strings(&[
                    "128 issue \"ca.example.net\"",
                    "0 issue \"ca.example.net; account=\\\"zw\\\"\"",
                ]),
            ),
            set(
                owner("alias"),
                RecordType::CNAME,
                ttl,
                &strings(&["target.example.net."]),
            ),
            set(
                owner("alias-in"),
                RecordType::CNAME,
                ttl,
                std::slice::from_ref(&h),
            ),
            set(
                owner("alias-apex"),
                RecordType::CNAME,
                ttl,
                std::slice::from_ref(&z),
            ),
            set(
                owner("https"),
                RecordType::HTTPS,
                ttl,
                &[
                    "1 . alpn=h3,h2 port=8443".to_owned(),
                    format!("2 {h} alpn=h2 ipv4hint=192.0.2.1"),
                    "3 svc.example.net. alpn=h2".to_owned(),
                    format!("4 {z} alpn=h2"),
                    // Seen stored and served as sent on 2026-12-07.
                    "5 . ech=AAAA".to_owned(),
                ],
            ),
            set(
                owner("mx"),
                RecordType::MX,
                ttl,
                &[format!("10 {h}"), "20 mx.example.net.".to_owned()],
            ),
            set(owner("mx-apex"), RecordType::MX, ttl, &[format!("10 {z}")]),
            set(
                owner("sub"),
                RecordType::NS,
                ttl,
                &[h.clone(), "ns.zw-live.example.net.".to_owned()],
            ),
            set(
                owner("sub-apex"),
                RecordType::NS,
                ttl,
                std::slice::from_ref(&z),
            ),
            set(
                owner("ptr"),
                RecordType::PTR,
                ttl,
                &[h.clone(), "ptr.example.net.".to_owned()],
            ),
            set(
                owner("ptr-apex"),
                RecordType::PTR,
                ttl,
                std::slice::from_ref(&z),
            ),
            set(
                owner("_svc._tcp"),
                RecordType::SRV,
                ttl,
                &[
                    format!("10 20 5060 {h}"),
                    "20 0 5061 sip.example.net.".to_owned(),
                ],
            ),
            set(
                owner("_apex._tcp"),
                RecordType::SRV,
                ttl,
                &[format!("10 20 5060 {z}")],
            ),
            set(
                owner("svcb"),
                RecordType::SVCB,
                ttl,
                &[
                    "1 svc.example.net. port=8443".to_owned(),
                    format!("2 {h} alpn=h2 ipv4hint=192.0.2.1"),
                    format!("3 {z} mandatory=alpn alpn=h2"),
                    // Seen stored and served as sent on 2026-12-07.
                    "4 . key65000=abc".to_owned(),
                ],
            ),
            set(
                owner("_443._tcp"),
                RecordType::TLSA,
                ttl,
                &[
                    "3 1 1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
                        .to_owned(),
                    format!("2 0 1 {tag}"),
                ],
            ),
            txt_set(txt_name.clone(), &txt_values),
            txt_set(
                owner("txt-spaces"),
                &[
                    txt(&format!(" zw-live-{tag} leading and trailing ")),
                    txt(&format!("zw-live-{tag}  two  spaces")),
                ],
            ),
        ];
        // Every type the capabilities say the client writes has a set.
        let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
            panic!("the client's record types are not a list");
        };
        let writable: Vec<RecordType> = types
            .iter()
            .copied()
            .filter(|t| capabilities.can_write(*t))
            .collect();
        for rtype in &writable {
            assert!(
                sets.iter().any(|s| s.rtype() == *rtype),
                "no set of type {rtype}"
            );
        }
        for s in &sets {
            assert!(capabilities.can_write(s.rtype()), "{}", s.rtype());
            assert!(s.name() != &zone, "a set at the zone itself");
        }
        let refused_types = [
            RecordType::A,
            RecordType::CAA,
            RecordType::HTTPS,
            RecordType::SVCB,
            RecordType::TXT,
        ];
        let mut created: Vec<(DomainName, RecordType)> =
            sets.iter().map(|s| (s.name().clone(), s.rtype())).collect();
        created.extend(refused_types.iter().map(|t| (refused_name.clone(), *t)));
        created.push((value_name.clone(), RecordType::TXT));
        created.push((race_name.clone(), RecordType::TXT));
        created.push((common::live::kept_txt_name(&base), RecordType::TXT));
        created.extend(experiment.iter().map(|s| (s.name().clone(), s.rtype())));
        Plan {
            zone,
            base,
            tag,
            host,
            txt_name,
            value_name,
            race_name,
            refused_name,
            txt_values: txt_values.to_vec(),
            sets,
            experiment,
            writable,
            created,
        }
    }

    /// The labels the plan writes under: every name it writes is within one of them.
    fn labels(&self) -> Vec<DomainName> {
        let [first, _] = &self.experiment;
        vec![self.base.clone(), first.name().parent().unwrap()]
    }
}

/// The two clients of a run, of different contexts (so with name locks of their own).
struct Clients {
    client: Arc<AnyProvider>,
    other: Arc<AnyProvider>,
}

/// The items of the assumptions (`TESTING_PROVIDERS.md`, section 6), run by
/// `live_yandex_cloud_assumptions` against the live API and by
/// `yandex_cloud_assumptions_steps_hold_against_the_mock` against the mock. Returns what did not
/// hold. `dns` asks the zone's name servers; without it every question is printed as not asked.
/// The documentation of the live test says what each item does.
// The output of a run is its record.
#[allow(clippy::print_stderr, clippy::too_many_lines)]
async fn assumptions_steps(
    plan: Plan,
    clients: Clients,
    requests: Requests,
    dns: bool,
) -> Vec<String> {
    const TEST: &str = "assumptions";
    const TTL: u32 = PLAN_TTL;
    const RAISED_TTL: u32 = PLAN_RAISED_TTL;
    let Clients { client, other } = clients;
    let Plan {
        zone,
        base,
        tag,
        host,
        txt_name,
        value_name,
        race_name,
        refused_name,
        txt_values,
        sets,
        experiment,
        writable,
        created: _,
    } = plan;
    {
        let start = requests.mark();
        let set = plan_set;
        let strings = plan_strings;
        let txt_set = plan_txt_set;
        let ttl = Some(TTL);
        let (h, z) = (host.to_string(), zone.to_string());
        // What did not meet the client's assumption; the run goes on.
        let mut findings = LiveFindings {
            dns,
            ..LiveFindings::default()
        };
        let named = |what: &str| {
            if what.is_empty() {
                base.clone()
            } else {
                what.rsplit('.')
                    .fold(base.clone(), |name, label| name.prepend(label).unwrap())
            }
        };
        let secs = |n: u32| Some(RrsetTtl::from_secs(n).unwrap());

        // 1. The zone itself, read only.
        let report = client.check([&zone]).await.unwrap();
        assert!(
            report.credentials_verified && report.zones[0].found,
            "{report:?}"
        );
        let soa = client.get_rrset(&zone, &zone, RecordType::SOA).await;
        eprintln!("live: {TEST}: the zone's SOA reads as {soa:?}");
        findings.note(
            matches!(&soa, Ok(Some(_))),
            "the zone's SOA cannot be read".to_owned(),
        );
        let apex_ns = client.get_rrset(&zone, &zone, RecordType::NS).await;
        eprintln!("live: {TEST}: the zone's NS rrset reads as {apex_ns:?}");
        if let Ok(Some(apex_ns)) = &apex_ns {
            findings.note(
                apex_ns.records().iter().all(RecordData::is_canonical),
                "the zone's NS rrset holds non-canonical data".to_owned(),
            );
            findings
                .served(
                    &zone,
                    &zone,
                    RecordType::NS,
                    apex_ns.records().to_vec(),
                    "as the API lists it",
                )
                .await;
        } else {
            findings.note(false, "the zone's NS rrset cannot be read".to_owned());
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
            if !findings.note(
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
            let equal = matches!(&read, Ok(Some(read)) if read.same_records(set)
                    && read.records().iter().all(RecordData::is_canonical));
            findings.note(
                equal,
                format!("{name} {rtype} does not read back as written: {read:?}"),
            );
            match (set.ttl(), &read) {
                (Some(asked), Ok(Some(read))) => {
                    findings.note(
                        read.ttl() == Some(asked),
                        format!(
                            "{name} {rtype} written with TTL {asked:?} reads {:?}",
                            read.ttl()
                        ),
                    );
                }
                (None, Ok(Some(read))) => eprintln!(
                    "live: {TEST}: {name} {rtype} written without a TTL reads TTL {:?} (the \
                         client's settings)",
                    read.ttl()
                ),
                _ => {}
            }
            // What is in the zone now, with the TTL it was read with.
            written.push(match &read {
                Ok(Some(read)) if equal => read.clone(),
                _ => set.clone(),
            });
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
            findings.note(
                matches!(repeat, Ok(SetOutcome::Unchanged)) && !requests.wrote(mark),
                format!("a repeat of {name} {rtype} is not unchanged: {repeat:?}"),
            );
        }

        // 3. The listing of the zone.
        let mark = requests.mark();
        let listing = client.list_rrsets(&zone).await;
        eprintln!(
            "live: {TEST}: the listing: {:?} in {} listing requests, sent {}",
            listing
                .as_ref()
                .map(|l| (l.rrsets.len(), l.skipped.len()))
                .map_err(ToString::to_string),
            requests.count(mark, "listRecordSets"),
            requests.sent(mark)
        );
        match &listing {
            Ok(listing) => {
                for skipped in &listing.skipped {
                    eprintln!(
                        "live: {TEST}: the listing skipped {} {}: {:?}",
                        skipped.name, skipped.type_name, skipped.reason
                    );
                }
                let below: Vec<&RrSet> = listing
                    .rrsets
                    .iter()
                    .filter(|l| l.name().is_within(&base))
                    .collect();
                for listed in &below {
                    eprintln!(
                        "live: {TEST}: listed {} {} TTL {:?}: {:?}",
                        listed.name(),
                        listed.rtype(),
                        listed.ttl(),
                        listed.records()
                    );
                }
                for set in &written {
                    findings.note(
                        below.contains(&set),
                        format!(
                            "{} {} is not in the listing as written, with its TTL",
                            set.name(),
                            set.rtype()
                        ),
                    );
                }
                findings.note(
                    below.len() == written.len(),
                    format!(
                        "the listing holds {} rrsets under the label, {} were written",
                        below.len(),
                        written.len()
                    ),
                );
            }
            Err(e) => {
                findings.note(false, format!("the listing failed: {e:?}"));
            }
        }

        // 4. The name servers.
        for set in &written {
            findings
                .served(
                    &zone,
                    set.name(),
                    set.rtype(),
                    set.records().to_vec(),
                    "as written",
                )
                .await;
        }
        // An ANAME is answered with the addresses of its target: observed, not required.
        if let Some(host_a) = written
            .iter()
            .find(|w| w.name() == &host && w.rtype() == RecordType::A)
        {
            let aname = named("aname");
            eprintln!("live: {TEST}: observe the A answer at the ANAME {aname}");
            observe(
                dns,
                &zone,
                &aname,
                RecordType::A,
                host_a.records().to_vec(),
                Duration::from_secs(30),
            )
            .await;
        }

        // 5. Replacements that keep the TTL, each read back and asked at the name servers.
        // The sets as they are now are in `written`; a replacement that held takes the place
        // of its set.
        let position = |written: &[RrSet], name: &DomainName, rtype: RecordType| {
            written
                .iter()
                .position(|w| w.name() == name && w.rtype() == rtype)
        };
        let mut replaced_types = Vec::new();
        let mut changed_txt = txt_values.to_vec();
        changed_txt[0] = txt(&format!("zw-live-{tag}-plain-changed"));
        for (what, rtype, after) in [
            (
                "host",
                RecordType::A,
                vec![
                    rd(RecordType::A, "192.0.2.2"),
                    rd(RecordType::A, "192.0.2.3"),
                ],
            ),
            (
                "alias",
                RecordType::CNAME,
                vec![rd(RecordType::CNAME, &host.to_string())],
            ),
            (
                "mx",
                RecordType::MX,
                vec![
                    rd(RecordType::MX, &format!("30 {host}")),
                    rd(RecordType::MX, "20 mx.example.net."),
                ],
            ),
            (
                "_svc._tcp",
                RecordType::SRV,
                vec![
                    rd(RecordType::SRV, &format!("10 20 5070 {host}")),
                    rd(RecordType::SRV, "20 0 5061 sip.example.net."),
                ],
            ),
            (
                "txt",
                RecordType::TXT,
                changed_txt.iter().map(|v| v.to_data().unwrap()).collect(),
            ),
            (
                "v6",
                RecordType::AAAA,
                vec![
                    rd(RecordType::AAAA, "2001:db8::10"),
                    rd(RecordType::AAAA, "2001:db8::12"),
                ],
            ),
            (
                "aname",
                RecordType::ANAME,
                vec![rd(RecordType::ANAME, "target.example.net.")],
            ),
            (
                "",
                RecordType::CAA,
                vec![
                    rd(RecordType::CAA, "0 issue \"ca.example.net\""),
                    rd(RecordType::CAA, "0 issuewild \"ca2.example.net\""),
                ],
            ),
            (
                "https",
                RecordType::HTTPS,
                vec![
                    rd(RecordType::HTTPS, "1 . alpn=h3,h2 port=8444"),
                    rd(
                        RecordType::HTTPS,
                        &format!("2 {h} alpn=h2 ipv4hint=192.0.2.1"),
                    ),
                    rd(RecordType::HTTPS, "3 svc.example.net. alpn=h2"),
                ],
            ),
            (
                "sub",
                RecordType::NS,
                vec![
                    rd(RecordType::NS, &h),
                    rd(RecordType::NS, "ns2.zw-live.example.net."),
                ],
            ),
            (
                "ptr",
                RecordType::PTR,
                vec![
                    rd(RecordType::PTR, &h),
                    rd(RecordType::PTR, "ptr2.example.net."),
                ],
            ),
            (
                "svcb",
                RecordType::SVCB,
                vec![
                    rd(RecordType::SVCB, "1 svc.example.net. port=8443"),
                    rd(
                        RecordType::SVCB,
                        &format!("5 {h} alpn=h2 ipv4hint=192.0.2.1"),
                    ),
                    rd(RecordType::SVCB, &format!("3 {z} mandatory=alpn alpn=h2")),
                ],
            ),
            (
                "_443._tcp",
                RecordType::TLSA,
                vec![
                    rd(
                        RecordType::TLSA,
                        "3 1 1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                    ),
                    rd(RecordType::TLSA, &format!("3 1 1 {tag}{tag}{tag}{tag}")),
                ],
            ),
        ] {
            let name = named(what);
            let Some(at) = position(&written, &name, rtype) else {
                findings.note(
                    false,
                    format!("{name} {rtype} was not written: no replacement"),
                );
                continue;
            };
            let after = RrSet::new(name.clone(), rtype, None, after).unwrap();
            let mark = requests.mark();
            let outcome = common::live::settle_set(
                TEST,
                "replacement",
                &client,
                &zone,
                &after,
                SetOutcome::Replaced,
                || client.set_rrset(&zone, &after, Expect::Any),
            )
            .await;
            eprintln!(
                "live: {TEST}: replace {name} {rtype} with {:?}: {outcome:?}, sent {}",
                after.records(),
                requests.sent(mark)
            );
            let read = client.get_rrset(&zone, &name, rtype).await;
            eprintln!("live: {TEST}: after the replacement {name} {rtype} reads {read:?}");
            let ok = matches!(outcome, Ok(SetOutcome::Replaced))
                && matches!(&read, Ok(Some(read)) if read.same_records(&after));
            findings.note(
                ok,
                format!("the replacement of {name} {rtype} did not hold"),
            );
            if let Ok(Some(read)) = &read {
                findings.note(
                    read.ttl() == secs(TTL),
                    format!(
                        "{name} {rtype} replaced without a TTL reads {:?}, the set had {TTL}",
                        read.ttl()
                    ),
                );
            }
            if !ok {
                continue;
            }
            replaced_types.push(rtype);
            if let Some(slot) = written.get_mut(at) {
                *slot = after.clone().with_ttl(secs(TTL));
            }
            findings
                .served(&zone, &name, rtype, after.records().to_vec(), "as replaced")
                .await;
        }

        for rtype in &writable {
            findings.note(
                replaced_types.contains(rtype),
                format!("no replacement of a set of type {rtype} held"),
            );
        }

        // 6. A change of the TTL alone, on one set of every type.
        let mut retuned_types = Vec::new();
        for (what, rtype) in [
            ("host", RecordType::A),
            ("v6", RecordType::AAAA),
            ("aname", RecordType::ANAME),
            ("", RecordType::CAA),
            ("alias", RecordType::CNAME),
            ("https", RecordType::HTTPS),
            ("mx", RecordType::MX),
            ("sub", RecordType::NS),
            ("ptr", RecordType::PTR),
            ("_svc._tcp", RecordType::SRV),
            ("svcb", RecordType::SVCB),
            ("_443._tcp", RecordType::TLSA),
            ("txt", RecordType::TXT),
        ] {
            let name = named(what);
            let Some(at) = position(&written, &name, rtype) else {
                continue;
            };
            let Some(retuned) = written
                .get(at)
                .map(|w| w.clone().with_ttl(secs(RAISED_TTL)))
            else {
                continue;
            };
            let mark = requests.mark();
            // The records stay: only a read with the new TTL shows the change applied.
            let outcome = common::live::settle(
                TEST,
                "TTL change",
                &client,
                &zone,
                &name,
                rtype,
                |read| read == Some(&retuned),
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
            findings.note(
                ok,
                format!("a TTL change of {name} {rtype} did not leave the set with the new TTL"),
            );
            if !ok {
                continue;
            }
            retuned_types.push(rtype);
            if let Some(slot) = written.get_mut(at) {
                *slot = retuned.clone();
            }
            findings
                .served(
                    &zone,
                    &name,
                    rtype,
                    retuned.records().to_vec(),
                    "after the TTL change",
                )
                .await;
        }
        for rtype in &writable {
            findings.note(
                retuned_types.contains(rtype),
                format!("no TTL change of a set of type {rtype} held"),
            );
        }

        // 7. What the client refuses before any write.
        let long = txt(&"x".repeat(1100));
        let addresses: Vec<String> = (0..=100).map(|n| format!("192.0.2.{n}")).collect();
        for (what, refused) in [
            (
                "a CAA value with a backslash (served without it on 2026-12-07)",
                set(
                    refused_name.clone(),
                    RecordType::CAA,
                    ttl,
                    &strings(&["0 issue \"ca\\\\example.net\""]),
                ),
            ),
            (
                "an HTTPS alpn that needs quotes",
                set(
                    refused_name.clone(),
                    RecordType::HTTPS,
                    ttl,
                    &strings(&["1 . alpn=\"a b\""]),
                ),
            ),
            (
                "an SVCB numbered key that needs quotes",
                set(
                    refused_name.clone(),
                    RecordType::SVCB,
                    ttl,
                    &strings(&["1 . key65000=\"a b\""]),
                ),
            ),
            (
                "a TXT value over 1024 characters",
                txt_set(refused_name.clone(), std::slice::from_ref(&long)),
            ),
            (
                "an A set of 101 records",
                set(refused_name.clone(), RecordType::A, ttl, &addresses),
            ),
            (
                "an SOA set",
                set(
                    refused_name.clone(),
                    RecordType::SOA,
                    ttl,
                    &strings(&["ns1.example.net. hostmaster.example.net. 1 3600 600 86400 60"]),
                ),
            ),
        ] {
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            let outcome = client.set_rrset(&zone, &refused, Expect::Any).await;
            eprintln!(
                "live: {TEST}: refuse {what}: {:?}, sent {}",
                outcome.as_ref().map_err(Error::kind),
                requests.sent(mark)
            );
            findings.note(
                matches!(&outcome, Err(e) if matches!(
                    e.kind(),
                    ErrorKind::InvalidInput | ErrorKind::UnsupportedRecordType
                )) && !requests.wrote(mark),
                format!("{what} was not refused before a write: {outcome:?}"),
            );
        }
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client
            .add_txt_value(&zone, &refused_name, &long, None)
            .await;
        eprintln!(
            "live: {TEST}: refuse a TXT value over 1024 characters through add_txt_value: \
                 {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        findings.note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
                && !requests.wrote(mark),
            "add_txt_value did not refuse a value over 1024 characters before a write".to_owned(),
        );

        // 8. TXT value operations. Four values one by one at a name of their own.
        {
            let values = &txt_values[1..5];
            let data: Vec<RecordData> = values.iter().map(|v| v.to_data().unwrap()).collect();
            let mut added_all = true;
            for (index, value) in values.iter().enumerate() {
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
                    || client.add_txt_value(&zone, &value_name, value, None),
                )
                .await;
                common::live::stop_if_rate_refused(TEST);
                let again = client.add_txt_value(&zone, &value_name, value, None).await;
                eprintln!(
                    "live: {TEST}: add value {index} at {value_name}: {added:?}, again \
                         {again:?}"
                );
                let ok = matches!(&added, Ok(outcome) if *outcome == expected)
                    && matches!(again, Ok(AddOutcome::AlreadyPresent));
                added_all &= findings.note(
                    ok,
                    format!("add value {index} at {value_name}: {added:?}, {again:?}"),
                );
                if !ok {
                    break;
                }
                findings
                    .served(
                        &zone,
                        &value_name,
                        RecordType::TXT,
                        data[..=index].to_vec(),
                        &format!("after the add of value {index}"),
                    )
                    .await;
            }
            let read = client.get_rrset(&zone, &value_name, RecordType::TXT).await;
            eprintln!("live: {TEST}: the values at {value_name} read {read:?}");
            findings.note(
                !added_all
                    || matches!(&read, Ok(Some(read)) if read.records().len() == data.len()
                            && data.iter().all(|d| read.contains(d))),
                format!("the values at {value_name} do not read back as added"),
            );
            if added_all {
                for (index, value) in values.iter().enumerate() {
                    let expected = if index + 1 == values.len() {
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
                    eprintln!("live: {TEST}: remove value {index} at {value_name}: {removed:?}");
                    if !findings.note(
                        matches!(&removed, Ok(outcome) if *outcome == expected),
                        format!("remove value {index} at {value_name}: {removed:?}"),
                    ) {
                        break;
                    }
                    findings
                        .served(
                            &zone,
                            &value_name,
                            RecordType::TXT,
                            data[index + 1..].to_vec(),
                            &format!("after the removal of value {index}"),
                        )
                        .await;
                }
            }
        }
        // A value joins the set the record level wrote, and leaves it.
        if let Some(txt_now) = position(&written, &txt_name, RecordType::TXT)
            .and_then(|at| written.get(at))
            .cloned()
        {
            let joined = txt(&format!("zw-live-{tag}-joined"));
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
            findings.note(
                matches!(added, Ok(AddOutcome::Appended)),
                format!("a value added to the TXT set: {added:?}"),
            );
            let mut with_joined = txt_now.records().to_vec();
            with_joined.push(joined.to_data().unwrap());
            let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
            eprintln!("live: {TEST}: with the value {txt_name} TXT reads {read:?}");
            let ok = matches!(&read, Ok(Some(read))
                    if read.records().len() == with_joined.len()
                        && with_joined.iter().all(|r| read.contains(r))
                        && read.ttl() == txt_now.ttl());
            findings.note(
                ok,
                "the TXT set does not hold its values and the added one, with its TTL".to_owned(),
            );
            if ok {
                findings
                    .served(
                        &zone,
                        &txt_name,
                        RecordType::TXT,
                        with_joined,
                        "with the added value",
                    )
                    .await;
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
            findings.note(
                matches!(removed, Ok(RemoveOutcome::Removed)),
                format!("the value removed from the TXT set: {removed:?}"),
            );
            let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
            let ok = matches!(&read, Ok(Some(read)) if read == &txt_now);
            findings.note(ok, format!("after the removal the TXT set reads {read:?}"));
            if ok {
                findings
                    .served(
                        &zone,
                        &txt_name,
                        RecordType::TXT,
                        txt_now.records().to_vec(),
                        "after the value left",
                    )
                    .await;
            }
        }
        // Two clients of different contexts add the same value to a fresh name at once.
        {
            let value = txt(&format!("zw-live-{tag}-race"));
            let mark = requests.mark();
            let (a, b) = tokio::join!(
                client.add_txt_value(&zone, &race_name, &value, None),
                other.add_txt_value(&zone, &race_name, &value, None),
            );
            eprintln!(
                "live: {TEST}: two clients add the same value at {race_name} at once: {a:?} \
                     and {b:?}, sent {}",
                requests.sent(mark)
            );
            findings.note(
                matches!(
                    (&a, &b),
                    (Ok(AddOutcome::Created), Ok(AddOutcome::AlreadyPresent))
                        | (Ok(AddOutcome::AlreadyPresent), Ok(AddOutcome::Created))
                ),
                format!("two adds of the same value at once: {a:?} and {b:?}"),
            );
            let data = vec![value.to_data().unwrap()];
            let read = client.get_rrset(&zone, &race_name, RecordType::TXT).await;
            eprintln!("live: {TEST}: {race_name} TXT reads {read:?}");
            let ok = matches!(&read, Ok(Some(read)) if read.records() == data.as_slice());
            findings.note(ok, format!("{race_name} TXT reads {read:?}"));
            if ok {
                findings
                    .served(&zone, &race_name, RecordType::TXT, data, "after the race")
                    .await;
            }
            let removed = common::live::settle_value(
                TEST,
                "removal",
                &client,
                &zone,
                &race_name,
                &value,
                false,
                RemoveOutcome::RrsetDeleted,
                || client.remove_txt_value(&zone, &race_name, &value),
            )
            .await;
            findings.note(
                matches!(removed, Ok(RemoveOutcome::RrsetDeleted)),
                format!("the value removed from {race_name}: {removed:?}"),
            );
            findings
                .served(
                    &zone,
                    &race_name,
                    RecordType::TXT,
                    Vec::new(),
                    "after its removal",
                )
                .await;
        }

        // 8a. The TXT strings kept (`TESTING_PROVIDERS.md`, section 6, item 12), at a name of
        // their own, deleted by the step.
        for finding in common::live::kept_txt(
            TEST,
            &client,
            &zone,
            &common::live::kept_txt_name(&base),
            &common::live::kept_txt_forms(255)
                .into_iter()
                .chain([
                    CharacterStrings::new(["a", "", "b"]).unwrap(),
                    CharacterStrings::new(["a".repeat(255)]).unwrap(),
                ])
                .collect::<Vec<_>>(),
            (TTL, RAISED_TTL),
            findings.dns,
            || requests.mark(),
            |mark| requests.wrote(mark),
        )
        .await
        {
            findings.note(false, finding);
        }

        // 9. Deletes, and a read at once after each.
        for set in &written {
            let (name, rtype) = (set.name(), set.rtype());
            let mark = requests.mark();
            if name == &txt_name && rtype == RecordType::TXT {
                // Two clients that do not share a lock: both read the set, both delete it,
                // and the strict call refuses the slower one, whose new read finds it gone.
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
                findings.note(
                    done(&a)
                        && done(&b)
                        && (matches!(a, Ok(DeleteOutcome::Deleted))
                            || matches!(b, Ok(DeleteOutcome::Deleted))),
                    format!("two deletes of {name} {rtype} at once: {a:?} and {b:?}"),
                );
            } else {
                // Whatever TTL the steps above left: an expectation without one.
                let expected = set.clone().with_ttl(None);
                let outcome = common::live::settle_delete(
                    TEST,
                    "delete",
                    &client,
                    &zone,
                    name,
                    rtype,
                    DeleteOutcome::Deleted,
                    || client.delete_rrset(&zone, name, rtype, Expect::Matches(&expected)),
                )
                .await;
                eprintln!(
                    "live: {TEST}: delete {name} {rtype}: {outcome:?}, sent {}",
                    requests.sent(mark)
                );
                findings.note(
                    matches!(outcome, Ok(DeleteOutcome::Deleted)),
                    format!("delete {name} {rtype}: {outcome:?}"),
                );
            }
            let read = client.get_rrset(&zone, name, rtype).await;
            findings.note(
                matches!(read, Ok(None)),
                format!("a read at once after the delete of {name} {rtype}: {read:?}"),
            );
        }
        eprintln!(
            "live: {TEST}: a read at once after each delete found nothing, unless noted above"
        );
        for set in &written {
            findings
                .served(
                    &zone,
                    set.name(),
                    set.rtype(),
                    Vec::new(),
                    "after its delete",
                )
                .await;
        }
        eprintln!(
            "live: {TEST}: {} requests so far, {} of them to the Operation API",
            requests.total(start),
            requests.count(start, "operation")
        );

        // 11. The experiment: only what the API answers can fail the test here.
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
                findings.note(
                    matches!(outcome, Ok(SetOutcome::Created)),
                    format!("experiment: create {} A: {outcome:?}", set.name()),
                );
            }
            eprintln!("live: {TEST}: experiment: {name} A, asked for before it existed");
            let wait = Duration::from_secs(300);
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
            eprintln!(
                "live: {TEST}: experiment: {name} A, never asked for, next to the name that was"
            );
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
                findings.note(
                    matches!(outcome, Ok(DeleteOutcome::Deleted)),
                    format!("experiment: delete {} A: {outcome:?}", set.name()),
                );
            }
        }
        eprintln!(
            "live: {TEST}: {} requests in the run",
            requests.total(start)
        );
        findings.failed
    }
}

/// Exercises what the client assumes and the provider's documentation does not show (design
/// section 13.4, item 17, and the observations in `src/providers/yandex_cloud/`), in the zone
/// `ZONEWRIGHT_LIVE_YANDEX_CLOUD_ZONE` under one generated label
/// `<ZONEWRIGHT_LIVE_YANDEX_CLOUD_PREFIX>-<16 hex digits>`; it writes nothing at the zone itself.
/// Every step prints what it met (`live: assumptions: ...`), a step that does not meet what the
/// client assumes is noted and the run goes on, and the test fails at its end with the list:
/// one run shows everything.
///
/// Every set that will change is written with the TTL 0, the smallest the API takes
/// (`live_yandex_cloud_probes`, 2026-12-06), so that no name server may serve a changed or
/// deleted set from a cache; the changes of the TTL alone raise it to 60.
///
/// 1. The zone itself, read only: the SOA and the NS rrset as the client reads them, and the NS
///    rrset at the name servers. Nothing below the label is asked for at the name servers
///    before it exists.
/// 2. One rrset or more of every type the capabilities say the client writes (A, AAAA, ANAME,
///    CAA, CNAME, HTTPS, MX, NS, PTR, SRV, SVCB, TLSA, TXT), each created with `Expect::Absent`,
///    read back equal and canonical with `get_rrset` with the TTL it was written with, and
///    `Unchanged` without a write when set again:
///    - names: the label itself (CAA), names below it, a wildcard, `_svc._tcp` and `_443._tcp`;
///    - sets of two members or more for every type that takes several values (A, AAAA, CAA,
///      HTTPS, MX, NS, PTR, SRV, SVCB, TLSA, TXT);
///    - host targets (ANAME, CNAME, HTTPS, MX, NS, PTR, SRV, SVCB) outside the zone, inside it
///      and the zone itself, written absolute with the trailing dot;
///    - CAA with the tags of the record types page (`issue`, `issuewild`, `iodef`,
///      `contactemail`, `contactphone`) and one it does not list (`tbs`), with the flags 0 and
///      128, and a value with an escaped quote; HTTPS with `ech` and SVCB with a numbered key;
///    - TXT values with a quote, a backslash, text outside ASCII, `;` with spaces and more than
///      255 octets, and, in a set of their own, a space at the start and at the end and two
///      spaces in a row;
///    - the TTL: explicit on every set but one AAAA set, which gets the TTL of the client's
///      settings (printed). The client offers no provider default (`ProviderDefaultTtl::Absent`).
/// 3. `list_rrsets` holds every one of those sets with the same records and TTL, and nothing
///    else under the label; what it skipped is printed, with the number of listing requests.
/// 4. Every authoritative name server serves exactly each set (`common::live::dns`), the
///    wildcard asked by its own name. The NS sets are delegations and the ANAME sets no DNS
///    type: both are read through the API only, with a printed line; the A answer at the ANAME
///    whose target is inside the zone is observed (printed, cannot fail).
/// 5. Replacements that keep the TTL, one for every writable type: an A and an AAAA set that
///    keep one member and lose another, an ANAME and a CNAME target, a CAA value, an HTTPS set
///    that loses a member and changes a port, an MX priority alone, NS and PTR sets that change a
///    member, an SRV port alone, an SVCB priority, a TLSA member, and a TXT set in which one
///    value changes. Each is read back and asked at the name servers.
/// 6. A change of the TTL alone, to 60, on a set of every writable type: the values stay, and
///    the name servers serve the same set.
/// 7. What the client refuses before any write: a CAA value with a backslash (served without
///    it, observed on 2026-12-07), an HTTPS `alpn` and an SVCB numbered key whose values need
///    quotes (a form not observed), a TXT value whose text is over 1024 characters (through `set_rrset` and `add_txt_value`), an A set of
///    101 records, and SOA, which is read only. Each must be `InvalidInput` or
///    `UnsupportedRecordType` with no `updateRecordSets` in the request log.
/// 8. TXT value operations: four of the TXT values added one by one with `add_txt_value` at a
///    name of their own, each step asked at the name servers, read back, and removed one by one
///    down to the deletion of the set; a value joins the set the record level wrote and leaves
///    it, the other values staying; two clients of different contexts add the same value to a
///    fresh name at once (one creates the set, the other finds the value: the strict call
///    refuses its stale create).
///    Then the TXT strings kept (section 6, item 12; `common::live::kept_txt`) at `txt-kept`
///    below the label: a set of the kept reading with a DNS-SD attribute list of two strings,
///    three one-octet strings, a string of 255 octets followed by another, the forms the probe of
///    2026-12-09 saw taken (`"a" "" "b"` and one string of 255 octets), read back string
///    for string, `Unchanged` on a repeat, listed in the kept reading and served string for
///    string; its TTL changed in the joined reading with every record's strings kept; a change
///    of the cuts alone written, read back and served; deleted.
/// 9. Deletes: the TXT set by two clients of different contexts at once (one of them may find
///    the set gone, which the client confirms by a read), every other set by one with
///    `Expect::Matches`; a read at once afterwards finds nothing, and then no name server serves
///    any of them.
/// 10. The comments of the client that say "not observed", "not asked", "not seen" or
///     "inference": PTR, ANAME and SVCB are written, read and listed here; the forms the client
///     never sends (targets without the trailing dot, `@` in a value) are read by
///     `live_yandex_cloud_foreign_forms` after the probe `foreign make`.
///
/// The number of requests to the Operation API in the run is printed: the client asks it only
/// for an operation the answer to a write does not state as done, which no write of 2026-12-06
/// was.
///
/// Not applicable: the name servers' answer for an NS set below the zone (a referral, not the
/// set) and for an ANAME (not a DNS type; the A answer is observed).
///
/// Not covered, because a single ordinary account cannot show it or the client never sends it:
/// a listing of more than one page (the page size is 1000 and the account's quota of record
/// sets is 1000), a rate-limit answer (none seen), an expired token (it lives 12 hours), an
/// operation that is not done when the write is answered (none seen), and forms the client never
/// sends (shown by the probes and `live_yandex_cloud_foreign_forms`).
///
/// 11. Last, an experiment that only prints and cannot fail the test, under a second generated
///     label of its own: the name servers are asked for an A set at `asked-first` before it
///     exists; then it and a wildcard next to it are created, and each is waited for at the name
///     servers for up to 300 s, with the time every server took printed (`live: assumptions:
///     experiment: ...`). It shows how long the servers keep a negative answer.
///
/// About 400 requests and 75 questions to the name servers. On 2026-12-06 a new set was served
/// at once and a removed one after about 6 s, so the run should take about 5 minutes, and the
/// experiment up to 10 minutes more. Everything it created is deleted afterwards by name and
/// type, also when a step failed; it touches nothing else.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_yandex_cloud_assumptions() {
    const TEST: &str = "assumptions";
    let id = ProviderId::YandexCloud;
    let (client, zone) = common::live::client(id);
    // A second client with a context, and so with name locks, of its own.
    let (other, _) = common::live::client(id);
    let prefix = common::live::env("ZONEWRIGHT_LIVE_YANDEX_CLOUD_PREFIX");
    let plan = Plan::new(&zone, &prefix);
    let created = plan.created.clone();
    common::live::announce(
        TEST,
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
    );
    let body = tokio::spawn(assumptions_steps(
        plan,
        Clients {
            client: client.clone(),
            other,
        },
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

/// The twin of `live_yandex_cloud_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2):
/// the same items against the mock, without the name servers, in a zone with the record sets
/// the provider creates with one (the NS and SOA sets, in the form the live API listed them on
/// 2026-12-07). Every item holds, and after the cleanup no record set is left under the labels.
#[tokio::test]
async fn yandex_cloud_assumptions_steps_hold_against_the_mock() {
    let mock = YandexCloudMock::start(Seed::standard()).await;
    let control = mock.control();
    control.insert_rrset(
        ZONE,
        "example.org.",
        "NS",
        "3600",
        &["ns1.yandexcloud.net.", "ns2.yandexcloud.net."],
    );
    control.insert_rrset(
        ZONE,
        "example.org.",
        "SOA",
        "3600",
        &["ns1.yandexcloud.net. mx.cloud.yandex.net. 1 10800 900 604800 900"],
    );
    let settings = json!({
        "folder_id": "b1gtestfolder000001",
        "dns_url": mock.dns_url(),
        "iam_url": mock.iam_url(),
        "operation_url": mock.operation_url(),
        "operation_poll_ms": 250,
    })
    .to_string();
    let credentials =
        json!({"authorized_key": Seed::standard().authorized_key(&test_key().private_pem)})
            .to_string();
    let ctx = context();
    let other_ctx = context();
    let build = |ctx: &Context| {
        Arc::new(
            AnyProvider::from_json(
                ProviderId::YandexCloud,
                &settings,
                &SecretString::from(credentials.clone()),
                ctx,
            )
            .unwrap(),
        )
    };
    let client = build(&ctx);
    let plan = Plan::new(&zone(), "zwlive");
    let failed = assumptions_steps(
        plan.clone(),
        Clients {
            client: client.clone(),
            other: build(&other_ctx),
        },
        Requests::Mock(mock.log().clone()),
        false,
    )
    .await;
    assert!(failed.is_empty(), "{failed:#?}");
    for (name, rtype) in &plan.created {
        client
            .delete_rrset(&zone(), name, *rtype, Expect::Any)
            .await
            .unwrap();
    }
    let labels = plan.labels();
    let left: Vec<_> = control
        .rrsets()
        .into_iter()
        .filter(|r| labels.iter().any(|label| dn(&r.name).is_within(label)))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

/// How the client reads record sets another writer stored in forms the client never sends
/// (`TESTING_PROVIDERS.md`, a standard step the client's own writes cannot show): targets
/// without the trailing dot, `@` inside a value, and a CAA value with an escaped quote. The
/// sets are written by plain requests with the operator's probe script (kept outside the
/// repository, `TESTING_PROVIDERS.md` section 7), which prints the label to set in `ZONEWRIGHT_LIVE_YANDEX_CLOUD_FOREIGN` and also asks the
/// zone's name servers what they serve for each form; the script removes them afterwards.
/// This test writes nothing: it reads each set with `get_rrset`, lists the zone, prints what the
/// client made of every value (`live: foreign: ...`), and records as failed a form the client
/// does not read as the name servers serve it (observed on 2026-12-07: every target without the
/// dot absolute, `@` as an SRV or SVCB target the root), and a form the API refuses that is
/// found written.
///
/// About 20 requests, no name-server question, a few seconds.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
// The output of a live run is its record.
#[allow(clippy::print_stderr)]
async fn live_yandex_cloud_foreign_forms() {
    const TEST: &str = "foreign";
    let (client, zone) = common::live::client(ProviderId::YandexCloud);
    let label_text = common::live::env("ZONEWRIGHT_LIVE_YANDEX_CLOUD_FOREIGN");
    let label = zone.prepend(&label_text).unwrap();
    let at = |what: &str| label.prepend(what).unwrap();
    let z = zone.to_string();
    // Label, type, the reading the client states (None: the API refuses the form, so the set
    // is absent). Observed on 2026-12-07 (`foreign make`, both name servers): every target
    // without the dot is served absolute, `@` as an SRV or SVCB target as the root; `@` as MX,
    // NS, PTR or ANAME data is refused.
    let host_abs = format!("{}.", at("ff-host").without_dot());
    let host_rel = format!("ff-host.{label_text}.");
    let cases: Vec<(&str, RecordType, Option<String>)> = vec![
        (
            "ff-cname",
            RecordType::CNAME,
            Some("target.example.net.".into()),
        ),
        ("ff-mx", RecordType::MX, Some("10 mx.example.net.".into())),
        ("ff-mx-at", RecordType::MX, None),
        (
            "ff-srv",
            RecordType::SRV,
            Some("10 20 5060 sip.example.net.".into()),
        ),
        ("ff-srv-at", RecordType::SRV, Some("10 20 5060 .".into())),
        (
            "ff-https",
            RecordType::HTTPS,
            Some("1 svc.example.net. alpn=h2".into()),
        ),
        (
            "ff-svcb",
            RecordType::SVCB,
            Some("1 svc.example.net. alpn=h2".into()),
        ),
        ("ff-svcb-at", RecordType::SVCB, Some("1 . alpn=h2".into())),
        ("ff-ns", RecordType::NS, Some("ns.example.net.".into())),
        ("ff-ns-dot", RecordType::NS, Some("ns.example.net.".into())),
        ("ff-ns-at", RecordType::NS, None),
        ("ff-ptr", RecordType::PTR, Some("ptr.example.net.".into())),
        ("ff-ptr-at", RecordType::PTR, None),
        ("ff-aname-abs", RecordType::ANAME, Some(host_abs)),
        ("ff-aname-rel", RecordType::ANAME, Some(host_rel)),
        ("ff-aname-at", RecordType::ANAME, None),
        (
            "ff-caa",
            RecordType::CAA,
            Some("0 issue \"ca.example.net; account=\\\"x\\\"\"".into()),
        ),
    ];
    let mut failed = Vec::new();
    for (what, rtype, expected) in &cases {
        let name = at(what);
        let read = client.get_rrset(&zone, &name, *rtype).await;
        let shown = match &read {
            Ok(Some(set)) => set
                .records()
                .iter()
                .map(|r| format!("{:?} canonical={}", r.as_str(), r.is_canonical()))
                .collect::<Vec<_>>()
                .join(", "),
            other => format!("{other:?}"),
        };
        eprintln!("live: {TEST}: {name} {rtype} reads [{shown}] (zone {z})");
        let ok = match expected {
            Some(expected) => {
                let want = rd(*rtype, expected);
                matches!(&read, Ok(Some(set)) if set.records() == std::slice::from_ref(&want))
            }
            None => matches!(&read, Ok(None)),
        };
        if !ok {
            eprintln!("live: {TEST}: FAILED: {name} {rtype} does not read as {expected:?}");
            failed.push(format!("{name} {rtype}: {read:?}"));
        }
    }
    let listing = client.list_rrsets(&zone).await.unwrap();
    for set in listing.rrsets.iter().filter(|s| s.name().is_within(&label)) {
        eprintln!(
            "live: {TEST}: listed {} {} {:?}",
            set.name(),
            set.rtype(),
            set.records()
        );
    }
    for skipped in &listing.skipped {
        eprintln!(
            "live: {TEST}: the listing skipped {} {}: {:?}",
            skipped.name, skipped.type_name, skipped.reason
        );
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// The client configured by `zone_ids` instead of `folder_id` (`TESTING_PROVIDERS.md`, a setting
/// the run can set itself): the settings of `ZONEWRIGHT_LIVE_YANDEX_CLOUD_SETTINGS` with
/// `folder_id` removed and `zone_ids` mapping the test zone to `ZONEWRIGHT_LIVE_YANDEX_CLOUD_ZONE_ID`
/// (an identifier, not a secret: the operator's probe script prints it). The
/// connection check finds the zone, a TXT value is added and removed, and an A set under the test
/// prefix is created, read, listed and deleted, each asked at the name servers. A zone missing from
/// `zone_ids` is then `ZoneNotFound` without a folder to look it up in.
///
/// About 20 requests and 4 questions to the name servers; under a minute. Whatever it wrote is
/// deleted afterwards, also when it failed.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
// The output of a live run is its record.
#[allow(clippy::print_stderr)]
async fn live_yandex_cloud_zone_ids() {
    const TEST: &str = "zone_ids";
    common::live::log();
    let zone = dn(&common::live::env("ZONEWRIGHT_LIVE_YANDEX_CLOUD_ZONE"));
    let zone_id = common::live::env("ZONEWRIGHT_LIVE_YANDEX_CLOUD_ZONE_ID");
    let prefix = common::live::env("ZONEWRIGHT_LIVE_YANDEX_CLOUD_PREFIX");
    let mut settings: Value =
        serde_json::from_str(&common::live::env("ZONEWRIGHT_LIVE_YANDEX_CLOUD_SETTINGS")).unwrap();
    let object = settings.as_object_mut().unwrap();
    object.remove("folder_id");
    object.insert("zone_ids".into(), json!({ zone.to_string(): zone_id }));
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = Arc::new(
        AnyProvider::from_json(
            ProviderId::YandexCloud,
            &settings.to_string(),
            &SecretString::from(common::live::env(
                "ZONEWRIGHT_LIVE_YANDEX_CLOUD_CREDENTIALS",
            )),
            &ctx,
        )
        .unwrap(),
    );
    let tag = format!("{:016x}", common::live::random_u64());
    let base = zone.prepend(&format!("{prefix}-{tag}")).unwrap();
    let value_name = base.prepend("txt").unwrap();
    let a_name = base.prepend("a").unwrap();
    common::live::announce(TEST, &[&value_name, &a_name]);
    let value = txt(&format!("zw-live-{tag}"));
    let a_set = RrSet::new(
        a_name.clone(),
        RecordType::A,
        Some(RrsetTtl::from_secs(0).unwrap()),
        [rd(RecordType::A, "192.0.2.1")],
    )
    .unwrap();
    let body = tokio::spawn({
        let (client, zone, value_name, a_name, value, a_set) = (
            client.clone(),
            zone.clone(),
            value_name.clone(),
            a_name.clone(),
            value.clone(),
            a_set.clone(),
        );
        async move {
            let report = client.check([&zone]).await.unwrap();
            eprintln!("live: {TEST}: check: {report:?}");
            assert!(
                report.credentials_verified && report.zones[0].found,
                "{report:?}"
            );
            common::live::stop_if_rate_refused(TEST);
            assert_eq!(
                client
                    .add_txt_value(&zone, &value_name, &value, None)
                    .await
                    .unwrap(),
                AddOutcome::Created
            );
            let data = vec![value.to_data().unwrap()];
            common::live::dns(
                ProviderId::YandexCloud,
                &zone,
                &value_name,
                RecordType::TXT,
                Dns::Exact(data),
            )
            .await;
            common::live::stop_if_rate_refused(TEST);
            assert_eq!(
                client
                    .remove_txt_value(&zone, &value_name, &value)
                    .await
                    .unwrap(),
                RemoveOutcome::RrsetDeleted
            );
            common::live::dns(
                ProviderId::YandexCloud,
                &zone,
                &value_name,
                RecordType::TXT,
                Dns::Exact(vec![]),
            )
            .await;
            common::live::stop_if_rate_refused(TEST);
            assert_eq!(
                client
                    .set_rrset(&zone, &a_set, Expect::Absent)
                    .await
                    .unwrap(),
                SetOutcome::Created
            );
            assert_eq!(
                client
                    .get_rrset(&zone, &a_name, RecordType::A)
                    .await
                    .unwrap(),
                Some(a_set.clone())
            );
            let listing = client.list_rrsets(&zone).await.unwrap();
            assert!(listing.rrsets.contains(&a_set));
            common::live::dns(
                ProviderId::YandexCloud,
                &zone,
                &a_name,
                RecordType::A,
                Dns::Exact(a_set.records().to_vec()),
            )
            .await;
            common::live::stop_if_rate_refused(TEST);
            assert_eq!(
                client
                    .delete_rrset(&zone, &a_name, RecordType::A, Expect::Matches(&a_set))
                    .await
                    .unwrap(),
                DeleteOutcome::Deleted
            );
            common::live::dns(
                ProviderId::YandexCloud,
                &zone,
                &a_name,
                RecordType::A,
                Dns::Exact(vec![]),
            )
            .await;
            // A zone the settings do not name, without a folder to look it up in.
            let other = dn(&format!("zw-live-{tag}.invalid"));
            let report = client.check([&other]).await.unwrap();
            eprintln!("live: {TEST}: a zone not in zone_ids: {report:?}");
            assert!(!report.zones[0].found, "{report:?}");
        }
    });
    let outcome = common::live::body_ended(TEST, &[&value_name, &a_name], body.await);
    let mut left = Vec::new();
    if common::live::cleanup_may_send(&mut left, &format!("{value_name} TXT"))
        && let Err(e) = client.remove_txt_value(&zone, &value_name, &value).await
    {
        common::live::note(&e);
        left.push(format!("{value_name} TXT: {e}"));
    }
    if common::live::cleanup_may_send(&mut left, &format!("{a_name} A"))
        && let Err(e) = client
            .delete_rrset(&zone, &a_name, RecordType::A, Expect::Any)
            .await
    {
        common::live::note(&e);
        left.push(format!("{a_name} A: {e}"));
    }
    common::live::report_cleanup(TEST, &left);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

// ---- Link to the DNS mock ----------------------------------------------------------------------

#[cfg(feature = "inspector")]
mod dns_link {
    use zonewright::{Expect, Provider, RecordType};
    use zonewright_mock::changes::ChangeSource;
    use zonewright_mock::dns::{DnsMock, Role};
    use zonewright_mock::link::{LinkOptions, link};

    use super::{NAME, REC, ZONE, add, rrset, setup, zone};
    use crate::common::link::{ask, is_absent, rd, txt, txt_round_trip, values};

    /// A value written through the client is served over DNS; the provider's other spellings of
    /// names and TXT data are served in one form.
    #[tokio::test]
    async fn yandex_cloud_txt_value_is_served_over_dns() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = txt_round_trip(&mock, &client, &dns).await;

        let control = mock.control();
        control.insert_rrset(
            ZONE,
            "alias.example.org",
            "CNAME",
            "300",
            &["target.example.net"],
        );
        control.insert_rrset(
            ZONE,
            "example.org.",
            "MX",
            "300",
            &["10 mx.example.org", "20 mx2.example.net"],
        );
        control.insert_rrset(ZONE, "plain.example.org", "TXT", "300", &["plain"]);
        control.insert_rrset(ZONE, "split.example.org", "TXT", "300", &["\"a b\" \"c\""]);
        control.insert_rrset(
            ZONE,
            "web.example.org",
            "ANAME",
            "300",
            &["site.example.net"],
        );
        link.settled().await;
        assert_eq!(link.skipped(), 0);
        assert_eq!(
            values(ask(dns.addr(), "alias.example.org", RecordType::CNAME).await),
            [rd(RecordType::CNAME, "target.example.net.")]
        );
        assert_eq!(
            values(ask(dns.addr(), "example.org", RecordType::MX).await),
            [
                rd(RecordType::MX, "10 mx.example.org."),
                rd(RecordType::MX, "20 mx2.example.net.")
            ]
        );
        assert_eq!(
            values(ask(dns.addr(), "plain.example.org", RecordType::TXT).await),
            [txt("plain")]
        );
        assert_eq!(
            values(ask(dns.addr(), "split.example.org", RecordType::TXT).await),
            [rd(RecordType::TXT, "\"a b\" \"c\"")]
        );
        // An ANAME is answered with the addresses of its target, which the mock does not have.
        assert!(
            !mock
                .published()
                .rrsets
                .iter()
                .any(|c| c.name == "web.example.org")
        );
        // The private zone of the same name is not published a second time.
        assert_eq!(mock.published().zones, ["example.org"]);
    }

    /// What a reader gets as a canonical value is what DNS serves. Every form of TXT data and
    /// of a name inside a CNAME or MX value that the probe of 2026-12-06 sent to the live API
    /// is sent to the mock the same way (a plain `updateRecordSets`, as a foreign writer), and
    /// the mock serves it as the live name servers were seen to. The client then reads either
    /// exactly the served value, or non-canonical data (the unquoted forms with `;` or
    /// parentheses, of which only a fragment is served).
    #[tokio::test]
    async fn yandex_cloud_a_canonical_read_is_what_dns_serves() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        let a300 = "a".repeat(300);
        let split = format!("\"{}\" \"{}\"", "a".repeat(255), "a".repeat(45));
        // Label, type, the data sent, what the name servers served, canonical when read.
        let cases: Vec<(&str, RecordType, String, String, bool)> = vec![
            (
                "t-bare",
                RecordType::TXT,
                "hello".into(),
                "\"hello\"".into(),
                true,
            ),
            (
                "t-bare-space",
                RecordType::TXT,
                "two words".into(),
                "\"two\" \"words\"".into(),
                true,
            ),
            (
                "t-bare-semi",
                RecordType::TXT,
                "a;b".into(),
                "\"a\"".into(),
                false,
            ),
            (
                "t-bare-spf",
                RecordType::TXT,
                "v=spf1 include:_spf.example.net ~all".into(),
                "\"v=spf1\" \"include:_spf.example.net\" \"~all\"".into(),
                true,
            ),
            (
                "t-bare-dkim",
                RecordType::TXT,
                "v=DKIM1; k=rsa; p=abc".into(),
                "\"v=DKIM1\"".into(),
                false,
            ),
            (
                "t-bare-paren",
                RecordType::TXT,
                "(paren)".into(),
                "\"paren\"".into(),
                false,
            ),
            (
                "t-quoted-space",
                RecordType::TXT,
                "\"two words\"".into(),
                "\"two words\"".into(),
                true,
            ),
            (
                "t-quoted-semi",
                RecordType::TXT,
                "\"a;b\"".into(),
                "\"a;b\"".into(),
                true,
            ),
            (
                "t-two",
                RecordType::TXT,
                "\"a\" \"b\"".into(),
                "\"a\" \"b\"".into(),
                true,
            ),
            (
                "t-inner-quote",
                RecordType::TXT,
                "\"in\\\"ner\"".into(),
                "\"in\\\"ner\"".into(),
                true,
            ),
            (
                "t-backslash",
                RecordType::TXT,
                "\"back\\\\slash\"".into(),
                "\"back\\\\slash\"".into(),
                true,
            ),
            (
                "t-decimal",
                RecordType::TXT,
                "\"caf\\195\\169\"".into(),
                "\"caf\\195\\169\"".into(),
                true,
            ),
            (
                "t-empty",
                RecordType::TXT,
                "\"\"".into(),
                "\"\"".into(),
                true,
            ),
            (
                "t-glued",
                RecordType::TXT,
                "\"a\"\"b\"".into(),
                "\"a\" \"b\"".into(),
                true,
            ),
            (
                "t-esc-bare",
                RecordType::TXT,
                "back\\\\slash".into(),
                "\"back\\\\slash\"".into(),
                true,
            ),
            (
                "t-long-bare",
                RecordType::TXT,
                a300.clone(),
                split.clone(),
                true,
            ),
            (
                "t-long-one",
                RecordType::TXT,
                format!("\"{a300}\""),
                split.clone(),
                true,
            ),
            (
                "t-long-split",
                RecordType::TXT,
                split.clone(),
                split.clone(),
                true,
            ),
            // The standard probe of 2026-12-07 (`forms`): spaces inside quotes are kept, and
            // unquoted spaces separate strings, a leading one included.
            (
                "t-bare-lead",
                RecordType::TXT,
                " lead".into(),
                "\"lead\"".into(),
                true,
            ),
            (
                "t-bare-two-spaces",
                RecordType::TXT,
                "two  spaces".into(),
                "\"two\" \"spaces\"".into(),
                true,
            ),
            (
                "t-quoted-lead-trail",
                RecordType::TXT,
                "\" lead and trail \"".into(),
                "\" lead and trail \"".into(),
                true,
            ),
            (
                "t-quoted-two-spaces",
                RecordType::TXT,
                "\"two  spaces\"".into(),
                "\"two  spaces\"".into(),
                true,
            ),
            (
                "t-quoted-spaces-only",
                RecordType::TXT,
                "\"  \"".into(),
                "\"  \"".into(),
                true,
            ),
            (
                "t-quoted-wrapped",
                RecordType::TXT,
                "\"\\\"wrapped\\\"\"".into(),
                "\"\\\"wrapped\\\"\"".into(),
                true,
            ),
            (
                "c-dot",
                RecordType::CNAME,
                "target.example.net.".into(),
                "target.example.net.".into(),
                true,
            ),
            (
                "c-nodot",
                RecordType::CNAME,
                "target.example.net".into(),
                "target.example.net.".into(),
                true,
            ),
            (
                "c-rel",
                RecordType::CNAME,
                "www".into(),
                "www.".into(),
                true,
            ),
            (
                "m-dot",
                RecordType::MX,
                "10 mx.example.net.".into(),
                "10 mx.example.net.".into(),
                true,
            ),
            (
                "m-nodot",
                RecordType::MX,
                "10 mx.example.net".into(),
                "10 mx.example.net.".into(),
                true,
            ),
        ];
        for (label, rtype, sent, _, _) in &cases {
            let body = serde_json::json!({"additions": [{
                "name": format!("{label}.probe.example.org."),
                "type": rtype.to_string(),
                "ttl": "60",
                "data": [sent],
            }]});
            let (status, answer) = mock.control().update_record_sets(ZONE, &body).await;
            assert_eq!(status, 200, "{label}: {answer}");
        }
        link.settled().await;
        assert_eq!(link.skipped(), 0);
        for (label, rtype, sent, served, canonical) in &cases {
            let name = format!("{label}.probe.example.org");
            let answered = values(ask(dns.addr(), &name, *rtype).await);
            assert_eq!(answered, [rd(*rtype, served)], "{label}: served");
            let read = client
                .get_rrset(&zone(), &crate::common::dn(&name), *rtype)
                .await
                .unwrap()
                .unwrap();
            if *canonical {
                assert_eq!(read.records(), answered, "{label}: read");
            } else {
                assert!(!read.records()[0].is_canonical(), "{label}");
                assert_eq!(read.records()[0].as_str(), sent, "{label}");
                assert_ne!(read.records(), answered, "{label}");
            }
        }

        // Values the client writes, with a quote, a backslash, a semicolon and text outside
        // ASCII, at both levels: served as written. And a TLSA set.
        let bytes = "say \"hi\"; back\\slash caf\u{e9}".as_bytes();
        let value = zonewright::Txt::new(bytes).unwrap();
        client
            .add_txt_value(&zone(), &crate::common::dn(NAME), &value, None)
            .await
            .unwrap();
        let set = zonewright::RrSet::new(
            crate::common::dn(REC),
            RecordType::TXT,
            None,
            [value.to_data().unwrap()],
        )
        .unwrap();
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap();
        let tlsa = rrset(
            "_25._tcp.example.org",
            RecordType::TLSA,
            Some(300),
            &["3 1 1 0000000000000000000000000000000000000000000000000000000000000000"],
        );
        client
            .set_rrset(&zone(), &tlsa, Expect::Absent)
            .await
            .unwrap();
        link.settled().await;
        // The link converts no TLSA data, so that set is the one it skips.
        assert_eq!(link.skipped(), 1);
        for name in [NAME, REC] {
            assert_eq!(
                values(ask(dns.addr(), name, RecordType::TXT).await),
                [value.to_data().unwrap()],
                "{name}"
            );
        }
        // The TLSA set is published as stored, which is what the live name servers were seen to
        // serve on 2026-12-06.
        let published = mock.published();
        let served = published
            .rrsets
            .iter()
            .find(|c| c.name == "_25._tcp.example.org" && c.rtype == "TLSA")
            .and_then(|c| c.rrset.as_ref())
            .expect("the TLSA set is published");
        assert_eq!(served.values, [tlsa.records()[0].as_str()]);
    }

    /// CNAME and MX data written through the client are served with names fully qualified.
    #[tokio::test]
    async fn yandex_cloud_names_in_values_are_served_fully_qualified() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        for set in [
            rrset(REC, RecordType::CNAME, Some(300), &["target.example.net."]),
            rrset(
                "mail.example.org",
                RecordType::MX,
                Some(300),
                &["10 mx.example.org."],
            ),
        ] {
            client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
        }
        link.settled().await;
        assert_eq!(link.skipped(), 0);
        for (name, rtype, text) in [
            (REC, RecordType::CNAME, "target.example.net."),
            ("mail.example.org", RecordType::MX, "10 mx.example.org."),
        ] {
            assert_eq!(
                values(ask(dns.addr(), name, rtype).await),
                [rd(rtype, text)],
                "{name} {rtype}"
            );
        }
    }

    /// `reset` returns the mock to its seed: the record is gone from the mock and from DNS, the
    /// request log is empty, and the client works again.
    #[tokio::test]
    async fn yandex_cloud_reset_returns_the_mock_to_its_seed() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        add(&client, "before-reset").await.unwrap();
        link.settled().await;
        assert_eq!(
            values(ask(dns.addr(), NAME, RecordType::TXT).await),
            [txt("before-reset")]
        );
        mock.control().reset();
        link.settled().await;
        assert!(mock.control().rrsets().is_empty());
        assert!(mock.log().is_empty());
        assert_eq!(mock.control().tokens_issued(), 0);
        let answer = ask(dns.addr(), NAME, RecordType::TXT).await;
        assert!(is_absent(&answer), "{answer:?}");
        add(&client, "after-reset").await.unwrap();
        link.settled().await;
        assert_eq!(
            values(ask(dns.addr(), NAME, RecordType::TXT).await),
            [txt("after-reset")]
        );
    }
}
