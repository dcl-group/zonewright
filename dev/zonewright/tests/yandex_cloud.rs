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
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome,
    SkipReason, Ttl, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::axum;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::echo::{DEFAULT_ISSUED_TOKEN, Echo, EchoServer, Echoed, Render};
use zonewright_mock::yandex_cloud::{
    ListingNames, Seed, SeedZone, StrictFailure, YandexCloudMock, ec_private_key_pem,
    other_test_key, test_key,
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

/// Names inside values. Observed against the live API on 2026-12-06: a CNAME target, an MX
/// exchange, an SRV target and an HTTPS target without the trailing dot are listed as sent and
/// served by the name servers as absolute names (SVCB, which shares the form of HTTPS, is read
/// the same way). Such a value therefore reads as the canonical absolute name, the value the
/// mock publishes and the inspector sees: `Expect::Matches` with the absolute reading holds, a
/// `set_rrset` of it is `Unchanged` and leaves the provider's text alone, the relative reading
/// fails the expectation, and a write that adds another value sends the provider's text back
/// verbatim.
///
/// For the other types (NS, whose served form was not seen, and ANAME here) the dotless form
/// was not observed, and `@` for none (as a CNAME value the API refuses it): the record types page never says what they mean (its ANAME section shows dotless names
/// that are absolute; its master-file sentence is in the TXT section). Such a value is
/// non-canonical data, whether it looks relative or absolute: it equals neither the absolute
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
        ("SRV", "0 5 443 @", None, "0 5 443 example.org."),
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
    let observed = |rtype: &str| matches!(rtype, "CNAME" | "MX" | "SRV" | "HTTPS" | "SVCB");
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
            rtype == RecordType::HTTPS || format!("{published:?}").contains(absolute),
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
        // Undecided: a comment or a group outside quotes, a quoted string and an unquoted one
        // with nothing between them, an unterminated quote.
        ("a;b", None, "a;b"),
        ("a(b)", None, "a(b)"),
        (r#""a"b"#, None, "ab"),
        (r#"a"b""#, None, "ab"),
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

    // A value too long for one data element of 1024 characters is refused before any request,
    // at both levels: 255 octets outside ASCII are 1020 characters in the `\DDD` form, 257 are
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
/// `Protocol`, and nothing is written over it.
#[tokio::test]
async fn yandex_cloud_record_set_answer_of_another_name_or_type_is_protocol() {
    for body in [
        r#"{"name":"other.example.org.","type":"A","ttl":"600","data":["192.0.2.1"]}"#,
        r#"{"name":"rec.example.org.","type":"AAAA","ttl":"600","data":["2001:db8::1"]}"#,
        r#"{"name":"other","type":"A","ttl":"600","data":["192.0.2.1"]}"#,
        r#"{"type":"A","ttl":"600","data":["192.0.2.1"]}"#,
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

/// SOA is read-only and the apex NS set belongs to the provider: writes are refused before any
/// request; reading them works, and a delegation below the apex is ordinary data.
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

/// Values whose form neither a source nor an observation establishes are not sent (an escape
/// outside TXT, a data element over 1024 characters, a CAA tag or an SVCB parameter the record
/// types page does not name); one the set already holds is written back exactly as the API
/// returned it. Non-canonical data can be written back, never introduced. (TXT with escapes is
/// sent: `yandex_cloud_txt_values_of_any_bytes`.)
#[tokio::test]
async fn yandex_cloud_escapes_and_non_canonical_data() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let too_long = Txt::new("x".repeat(1020)).unwrap().to_data().unwrap();
    for (rtype, text) in [
        (RecordType::TXT, too_long.as_str()),
        (RecordType::CAA, "0 issue \"a\\\\b\""),
        (RecordType::CAA, "0 issuemail \"ca.example.net\""),
        (RecordType::HTTPS, "1 . ech=AAAA"),
        (RecordType::SVCB, "1 . key65000=x"),
        (RecordType::HTTPS, "1 . alpn=\"a b\""),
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

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------

/// The connection check and the listings; writes nothing (`common::live::read_only`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_yandex_cloud_read_only() {
    common::live::read_only(ProviderId::YandexCloud).await;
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
    let body = {
        let (client, zone, name, values) =
            (client.clone(), zone.clone(), name.clone(), values.clone());
        tokio::spawn(async move {
            let report = client.check([&zone]).await.unwrap();
            assert!(report.zones[0].found, "{report:?}");
            let [a, b] = &values;
            assert_eq!(
                client.add_txt_value(&zone, &name, a, None).await.unwrap(),
                AddOutcome::Created
            );
            assert_eq!(
                client.add_txt_value(&zone, &name, b, None).await.unwrap(),
                AddOutcome::Appended
            );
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
                client.remove_txt_value(&zone, &name, a).await.unwrap(),
                RemoveOutcome::Removed
            );
            assert_eq!(
                client.remove_txt_value(&zone, &name, a).await.unwrap(),
                RemoveOutcome::NotPresent
            );
            assert_eq!(
                client.remove_txt_value(&zone, &name, b).await.unwrap(),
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
        })
    };
    let mut outcome = body.await;

    if outcome.is_ok() {
        // Two clients on separate contexts add to a fresh name at once: both read "no set", and
        // the strict call refuses the second create. Neither value may be lost.
        let other_ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
        let second = build(&other_ctx);
        let (a, b) = tokio::join!(
            client.add_txt_value(&zone, &probe, &probe_values[0], None),
            second.add_txt_value(&zone, &probe, &probe_values[1], None),
        );
        eprintln!("strict-call probe: {a:?} / {b:?}");
        let probe_body = tokio::spawn({
            let (client, zone, probe, probe_values) = (
                client.clone(),
                zone.clone(),
                probe.clone(),
                probe_values.clone(),
            );
            async move {
                for result in [&a, &b] {
                    if let Err(e) = result {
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
                    assert_eq!(
                        client
                            .add_txt_value(&zone, &probe, value, None)
                            .await
                            .unwrap(),
                        AddOutcome::AlreadyPresent
                    );
                }
            }
        });
        outcome = probe_body.await;
    }

    // Cleanup: exactly the values this test added, with the value operations.
    let mut cleanup = Vec::new();
    for value in &values {
        if let Err(e) = client.remove_txt_value(&zone, &name, value).await {
            cleanup.push(format!("{e}"));
        }
    }
    for value in &probe_values {
        if let Err(e) = client.remove_txt_value(&zone, &probe, value).await {
            cleanup.push(format!("{e}"));
        }
    }
    common::live::report_cleanup("add_and_remove", &cleanup);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}

/// A record-level round trip on names the test generates (`_zw-live-<random>-rr` and
/// `-cn` below the zone the maintainer names): A with a TTL, TXT with spaces, a `;` and more
/// than 255 characters, HTTPS with an unquoted `alpn`, and a CNAME whose target lies in the zone
/// (written absolute with the trailing dot; the run of 2026-12-06 read it back as written).
/// Created with `Expect::Absent`,
/// read back, `Unchanged` when written again, listed, replaced under `Expect::Matches`; the
/// sets are deleted afterwards, also when the body failed, and only while they hold nothing but
/// what the test wrote.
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
    let outcome: Result<(), tokio::task::JoinError>;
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
        Some(RrsetTtl::from_secs(120).unwrap()),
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
                for set in [&a_set, &txt_set, &https_set] {
                    assert_eq!(
                        client.set_rrset(&zone, set, Expect::Absent).await.unwrap(),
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
                    assert_eq!(
                        client.set_rrset(&zone, set, Expect::Any).await.unwrap(),
                        SetOutcome::Unchanged
                    );
                }
                let listing = client.list_rrsets(&zone).await.unwrap();
                assert!(listing.rrsets.contains(&a_set));
                // What the API accepted is what the name servers serve.
                common::live::dns(
                    ProviderId::YandexCloud,
                    &zone,
                    &records,
                    RecordType::A,
                    Dns::Exact(a_set.records().to_vec()),
                )
                .await;
                eprintln!("record-level probe: skipped {:?}", listing.skipped);
                assert_eq!(
                    client
                        .set_rrset(&zone, &a_next, Expect::Matches(&a_set))
                        .await
                        .unwrap(),
                    SetOutcome::Replaced
                );
                let e = client
                    .set_rrset(&zone, &a_set, Expect::Matches(&a_set))
                    .await
                    .unwrap_err();
                assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
                let e = client
                    .set_rrset(&zone, &a_set, Expect::Absent)
                    .await
                    .unwrap_err();
                assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
                assert_eq!(
                    client
                        .set_rrset(&zone, &cname_set, Expect::Absent)
                        .await
                        .unwrap(),
                    SetOutcome::Created
                );
                let read = client
                    .get_rrset(&zone, &cname_name, RecordType::CNAME)
                    .await
                    .unwrap()
                    .unwrap();
                eprintln!("record-level probe: CNAME read back as {read:?}");
                assert!(read.same_records(&cname_set), "{read:?}");
                assert_eq!(
                    client
                        .set_rrset(&zone, &cname_set, Expect::Any)
                        .await
                        .unwrap(),
                    SetOutcome::Unchanged
                );
            }
        });
        outcome = record_body.await;
    }

    let mut cleanup = Vec::new();
    // The record-level sets: deleted only while they hold nothing but what the test wrote.
    for (rtype, ours) in [
        (RecordType::A, [a_set.records(), a_next.records()].concat()),
        (RecordType::TXT, txt_set.records().to_vec()),
        (RecordType::HTTPS, https_set.records().to_vec()),
    ] {
        match client.get_rrset(&zone, &records, rtype).await {
            Ok(Some(current)) => {
                if current.records().iter().all(|r| ours.contains(r)) {
                    if let Err(e) = client
                        .delete_rrset(&zone, &records, rtype, Expect::Matches(&current))
                        .await
                    {
                        cleanup.push(format!("{e}"));
                    }
                } else {
                    cleanup.push(format!("{rtype} at the test's name holds foreign records"));
                }
            }
            Ok(None) => {}
            Err(e) => cleanup.push(format!("{e}")),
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
    match client
        .get_rrset(&zone, &cname_name, RecordType::CNAME)
        .await
    {
        Ok(Some(current)) if current.records().iter().all(our_cname) => {
            if let Err(e) = client
                .delete_rrset(
                    &zone,
                    &cname_name,
                    RecordType::CNAME,
                    Expect::Matches(&current),
                )
                .await
            {
                cleanup.push(format!("{e}"));
            }
        }
        Ok(Some(_)) => cleanup.push("the CNAME at the test's name holds foreign data".into()),
        Ok(None) => {}
        Err(e) => cleanup.push(format!("{e}")),
    }
    common::live::report_cleanup("record_round_trip", &cleanup);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}

/// What this client assumes about the API beyond the round trips above, on names the test
/// generates below the zone the maintainer names (`_zw-live-<random>-as`, `-av` and `-tl`):
///
/// - TXT values with a quote, a backslash, text outside ASCII and a semicolon with spaces,
///   written through `set_rrset` (one set of four values) and through `add_txt_value` (the same
///   four, one by one, at another name), each read back as the same value, and each set checked
///   at the zone's name servers; `remove_txt_value` then removes them one by one, down to the
///   deletion of the set, which the name servers are asked about too;
/// - a TLSA record set: created, read back, `Unchanged` when written again, and checked at the
///   name servers.
///
/// Passed against the live API on 2026-12-06: every step above, each set as written at both
/// name servers, and no request to the Operation API.
///
/// A CNAME whose target a foreign writer stored without the trailing dot cannot be produced
/// through the public API, which writes names with the dot; that reading is left to the probe.
///
/// Everything is removed afterwards, also when the body failed: the values with the value
/// operations, the sets only while they hold nothing but what the test wrote.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_yandex_cloud_assumptions() {
    common::live::log();
    let (client, zone) = common::live::client(ProviderId::YandexCloud);
    let tag = random_u64();
    let set_name = zone.prepend(&format!("_zw-live-{tag:016x}-as")).unwrap();
    let value_name = zone.prepend(&format!("_zw-live-{tag:016x}-av")).unwrap();
    let tlsa_name = zone.prepend(&format!("_zw-live-{tag:016x}-tl")).unwrap();
    let values: Vec<Txt> = [
        format!("zw-live {tag:016x} says \"hi\""),
        format!("zw-live-{tag:016x}-back\\slash"),
        format!("zw-live-{tag:016x}-caf\u{e9}-\u{44e}\u{43d}\u{438}"),
        format!("v=zw-live{tag:016x}; k=rsa; p=abc"),
    ]
    .into_iter()
    .map(|text| Txt::new(text.into_bytes()).unwrap())
    .collect();
    let data: Vec<RecordData> = values.iter().map(|v| v.to_data().unwrap()).collect();
    let txt_set = RrSet::new(set_name.clone(), RecordType::TXT, None, data.clone()).unwrap();
    let tlsa_set = RrSet::new(
        tlsa_name.clone(),
        RecordType::TLSA,
        Some(RrsetTtl::from_secs(120).unwrap()),
        [
            rd(
                RecordType::TLSA,
                "3 1 1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            ),
            rd(RecordType::TLSA, &format!("2 0 1 {tag:016x}")),
        ],
    )
    .unwrap();

    common::live::announce("assumptions", &[&set_name, &value_name, &tlsa_name]);
    let body = tokio::spawn({
        let (client, zone) = (client.clone(), zone.clone());
        let (set_name, value_name, tlsa_name) =
            (set_name.clone(), value_name.clone(), tlsa_name.clone());
        let (values, data) = (values.clone(), data.clone());
        let (txt_set, tlsa_set) = (txt_set.clone(), tlsa_set.clone());
        async move {
            // Record level: the four values in one set.
            assert_eq!(
                client
                    .set_rrset(&zone, &txt_set, Expect::Absent)
                    .await
                    .unwrap(),
                SetOutcome::Created
            );
            let read = client
                .get_rrset(&zone, &set_name, RecordType::TXT)
                .await
                .unwrap()
                .unwrap();
            eprintln!("assumptions probe: TXT set read back as {read:?}");
            assert!(read.same_records(&txt_set), "{read:?}");
            assert_eq!(
                client
                    .set_rrset(&zone, &txt_set, Expect::Any)
                    .await
                    .unwrap(),
                SetOutcome::Unchanged
            );
            common::live::dns(
                ProviderId::YandexCloud,
                &zone,
                &set_name,
                RecordType::TXT,
                Dns::Exact(data.clone()),
            )
            .await;

            // Value operations: the same four values, one by one.
            for (index, value) in values.iter().enumerate() {
                let expected = if index == 0 {
                    AddOutcome::Created
                } else {
                    AddOutcome::Appended
                };
                assert_eq!(
                    client
                        .add_txt_value(&zone, &value_name, value, None)
                        .await
                        .unwrap(),
                    expected,
                    "value {index}"
                );
                assert_eq!(
                    client
                        .add_txt_value(&zone, &value_name, value, None)
                        .await
                        .unwrap(),
                    AddOutcome::AlreadyPresent,
                    "value {index}"
                );
                common::live::dns(
                    ProviderId::YandexCloud,
                    &zone,
                    &value_name,
                    RecordType::TXT,
                    Dns::Exact(data[..=index].to_vec()),
                )
                .await;
            }
            let read = client
                .get_rrset(&zone, &value_name, RecordType::TXT)
                .await
                .unwrap()
                .unwrap();
            eprintln!("assumptions probe: added values read back as {read:?}");
            assert_eq!(read.records().len(), data.len(), "{read:?}");
            assert!(data.iter().all(|d| read.records().contains(d)), "{read:?}");
            for (index, value) in values.iter().enumerate() {
                let last = index + 1 == values.len();
                assert_eq!(
                    client
                        .remove_txt_value(&zone, &value_name, value)
                        .await
                        .unwrap(),
                    if last {
                        RemoveOutcome::RrsetDeleted
                    } else {
                        RemoveOutcome::Removed
                    },
                    "value {index}"
                );
                common::live::dns(
                    ProviderId::YandexCloud,
                    &zone,
                    &value_name,
                    RecordType::TXT,
                    Dns::Exact(data[index + 1..].to_vec()),
                )
                .await;
            }

            // TLSA.
            assert_eq!(
                client
                    .set_rrset(&zone, &tlsa_set, Expect::Absent)
                    .await
                    .unwrap(),
                SetOutcome::Created
            );
            let read = client
                .get_rrset(&zone, &tlsa_name, RecordType::TLSA)
                .await
                .unwrap()
                .unwrap();
            eprintln!("assumptions probe: TLSA read back as {read:?}");
            assert_eq!(read, tlsa_set);
            assert_eq!(
                client
                    .set_rrset(&zone, &tlsa_set, Expect::Any)
                    .await
                    .unwrap(),
                SetOutcome::Unchanged
            );
            common::live::dns(
                ProviderId::YandexCloud,
                &zone,
                &tlsa_name,
                RecordType::TLSA,
                Dns::Exact(tlsa_set.records().to_vec()),
            )
            .await;
        }
    });
    let outcome = body.await;

    // Cleanup: the values this test added, with the value operations; then the two sets, only
    // while they hold nothing but what the test wrote.
    let mut cleanup = Vec::new();
    for value in &values {
        if let Err(e) = client.remove_txt_value(&zone, &value_name, value).await {
            cleanup.push(format!("{e}"));
        }
    }
    for (name, set) in [(&set_name, &txt_set), (&tlsa_name, &tlsa_set)] {
        match client.get_rrset(&zone, name, set.rtype()).await {
            Ok(Some(current)) => {
                if current.records().iter().all(|r| set.records().contains(r)) {
                    if let Err(e) = client
                        .delete_rrset(&zone, name, set.rtype(), Expect::Matches(&current))
                        .await
                    {
                        cleanup.push(format!("{e}"));
                    }
                } else {
                    cleanup.push(format!(
                        "{} at the test's name holds foreign records",
                        set.rtype()
                    ));
                }
            }
            Ok(None) => {}
            Err(e) => cleanup.push(format!("{e}")),
        }
    }
    common::live::report_cleanup("assumptions", &cleanup);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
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
            &["10 mx.example.org", "20 @"],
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
                rd(RecordType::MX, "20 example.org.")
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
