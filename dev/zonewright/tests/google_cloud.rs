//! Tests of the Google Cloud DNS client (`google_cloud`) against its mock.
#![cfg(feature = "google_cloud")]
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
use zonewright::providers::google_cloud::{
    GoogleCloud, GoogleCloudConfig, GoogleCloudCredentials, ServiceAccountKey,
};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    OperationPart, Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl,
    SetOutcome, SkipReason, Soa, SoaField, SoaFields, TargetName, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::axum;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::echo::{DEFAULT_ISSUED_TOKEN, Echo, EchoServer, Echoed, Render};
use zonewright_mock::google_cloud::{
    AdditionOfExisting, GoogleCloudMock, Seed, SeedZone, other_test_key, test_key,
};

use common::echo::{CANARY_KEY, CANARY_USER, LogCapture, REDACTED, assert_clean, dialects};
use common::live::Dns;
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The zone most tests write to (`ZONE`) and the owner name (`NAME`).
const ZONE: &str = "example.org";
const NAME: &str = "_acme-challenge.example.org";

/// Fault patterns of the mock's paths.
const ZONES: &str = "/dns/v1/projects/*/managedZones";
const ZONE_GET: &str = "/dns/v1/projects/*/managedZones/*";
const RRSETS: &str = "/dns/v1/projects/*/managedZones/*/rrsets";
const CHANGES: &str = "/dns/v1/projects/*/managedZones/*/changes";
const CHANGE_GET: &str = "/dns/v1/projects/*/managedZones/*/changes/*";
const TOKEN: &str = "/token";

fn zone() -> DomainName {
    dn(ZONE)
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// Settings for `mock`, project lookup, the shortest polling interval.
fn settings(mock: &GoogleCloudMock) -> GoogleCloudConfig {
    let mut config = GoogleCloudConfig::new("zw-test-project".into());
    config.dns_url = mock.dns_url();
    config.token_url = mock.token_url();
    config.change_poll_ms = 250;
    config
}

/// Credentials from the key file `key`.
fn credentials_from(key: Value) -> GoogleCloudCredentials {
    serde_json::from_value(json!({ "service_account_key": key })).unwrap()
}

/// The standard seed's credentials with `private_pem`.
fn credentials(private_pem: &str) -> GoogleCloudCredentials {
    credentials_from(Seed::standard().key_file(private_pem))
}

fn client_with(mock: &GoogleCloudMock, ctx: &Context) -> GoogleCloud {
    GoogleCloud::new(settings(mock), credentials(&test_key().private_pem), ctx).unwrap()
}

async fn setup() -> (GoogleCloudMock, GoogleCloud) {
    setup_with(Seed::standard()).await
}

async fn setup_with(seed: Seed) -> (GoogleCloudMock, GoogleCloud) {
    let mock = GoogleCloudMock::start(seed).await;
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

/// Number of changes the mock received.
fn writes(mock: &GoogleCloudMock) -> usize {
    mock.log().count(Some("POST"), CHANGES)
}

/// Number of `managedZones.list` requests.
fn lookups(mock: &GoogleCloudMock) -> usize {
    mock.log().count(Some("GET"), ZONES)
}

/// The body of the last change.
fn last_change(mock: &GoogleCloudMock) -> Value {
    mock.log()
        .matching(Some("POST"), CHANGES)
        .pop()
        .unwrap()
        .body_json()
        .unwrap()
}

/// The TXT rrdatas at `NAME`.
fn data(mock: &GoogleCloudMock) -> Vec<String> {
    mock.control().txt(ZONE, NAME)
}

/// The rrsets other than the apex NS and SOA every zone has.
fn user_rrsets(mock: &GoogleCloudMock) -> Vec<zonewright_mock::google_cloud::Rrset> {
    mock.control()
        .rrsets()
        .into_iter()
        .filter(|r| !(r.name == "example.org." && matches!(r.rtype.as_str(), "NS" | "SOA")))
        .collect()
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

/// The rrdatas of the rrset `name` / `rtype` at the mock, in order.
fn stored(mock: &GoogleCloudMock, name: &str, rtype: &str) -> Vec<String> {
    mock.control()
        .rrset(ZONE, name, rtype)
        .map(|r| r.rrdatas)
        .unwrap_or_default()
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

assert_not_impl!(GoogleCloud: std::fmt::Display, serde::Serialize);
assert_not_impl!(GoogleCloudCredentials: std::fmt::Display, serde::Serialize);
assert_not_impl!(ServiceAccountKey: std::fmt::Display, serde::Serialize);

/// The key file of the echo tests: canary identifiers and a generated private key.
fn canary_key() -> Value {
    let mut key = Seed::standard().key_file(&test_key().private_pem);
    key["client_email"] = json!(CANARY_USER);
    key["private_key_id"] = json!(CANARY_KEY);
    key
}

fn echo_client(echo: &EchoServer, token_url: &str, ctx: &Context) -> GoogleCloud {
    let mut config = GoogleCloudConfig::new("zw-test-project".into());
    config.dns_url = echo.url("/dns/v1");
    config.token_url = token_url.to_owned();
    config.change_poll_ms = 250;
    GoogleCloud::new(config, credentials_from(canary_key()), ctx).unwrap()
}

/// `check` and a write against an echo that quotes every request back, for every dialect: no
/// canary, no issued token and no JWT in any error, `ZoneCheck::detail` or `Debug`, and the
/// write's error shows the redaction. Passes per dialect: the API echoes (the issued token in
/// `Authorization`); the token endpoint echoes (the signed JWT in the form body); and the reads
/// answer like the API so that the change (an addition, or a deletion and an addition) and the
/// look at a pending change reach the echo.
#[tokio::test]
async fn google_cloud_secret_echo() {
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

            let label = format!("{} {:?} {status} token", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status).token_path("/no-token-endpoint"));
            let client = echo_client(&echo, &echo.url(TOKEN), &ctx);
            echo_round(&label, &client, &secrets, false).await;
            let token_requests = echo.log().matching(Some("POST"), TOKEN);
            assert!(
                !token_requests.is_empty(),
                "{label}: the token endpoint was not reached"
            );
            assert!(token_requests[0].body_str().contains("eyJ"), "{label}");
        }
        for status in [400, 403, 404, 409, 412, 500] {
            for existing in [false, true] {
                // A look answered 5xx is retried with back-off; the 4xx looks cover the path.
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
                        "/dns/v1/projects",
                        reads_then(dialect.render.clone(), existing, poll),
                    ));
                    let client = echo_client(&echo, &echo.token_url(), &ctx);
                    echo_round(&label, &client, &secrets, status < 500).await;
                    assert_eq!(
                        echo.log().count(Some("POST"), CHANGES),
                        2,
                        "{label}: the changes did not reach the echo"
                    );
                    if poll {
                        assert!(
                            echo.log().count(Some("GET"), CHANGE_GET) > 0,
                            "{label}: the change was not looked at"
                        );
                    }
                }
            }
        }
    }

    // The key ID and the e-mail travel only inside the signed JWT (the `kid` of its header, the
    // `iss` of its claims), base64url-encoded. A token endpoint that quotes the decoded JWT back
    // in its error puts them in plain text: they are redacted too.
    for status in [400, 401] {
        let label = format!("{status} token decoded jwt");
        echo.reset(
            Echo::new(status)
                .token_path("/no-token-endpoint")
                .render_under(TOKEN, decoded_jwt(status)),
        );
        let client = echo_client(&echo, &echo.url(TOKEN), &ctx);
        let mut texts = Vec::new();
        match client.check(&[zone()]).await {
            Ok(report) => panic!("{label}: check passed without a token: {report:?}"),
            Err(e) => texts.push(format!("{e} | {e:?}")),
        }
        match add(&client, "v1").await {
            Ok(outcome) => panic!("{label}: the echo accepted a write: {outcome:?}"),
            Err(e) => texts.push(format!("{e} | {e:?}")),
        }
        assert!(
            echo.log().count(Some("POST"), TOKEN) >= 2,
            "{label}: the token endpoint was not reached"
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

/// A renderer for the token path that decodes the JWT of the form body and answers `status`
/// with its header and claims, in plain text, as the error description.
fn decoded_jwt(status: u16) -> Render {
    Arc::new(move |e: &Echoed| {
        let assertion = e
            .body
            .split('&')
            .find_map(|pair| pair.strip_prefix("assertion="))
            .unwrap();
        let parts: Vec<Value> = assertion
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
                "error": "invalid_grant",
                "error_description": format!("cannot accept the JWT of key {kid} for {iss}"),
            })),
        )
            .into_response()
    })
}

/// A renderer that answers the reads like the API (one public managed zone; no rrset, or a TXT
/// rrset with a foreign value) and every other request, the rrset listing of the whole zone
/// included, with `errors`; with `poll`, the change is accepted as pending, and the look at it
/// then meets the echo.
fn reads_then(errors: Render, existing: bool, poll: bool) -> Render {
    Arc::new(move |e: &Echoed| {
        let ok = |body: Value| (StatusCode::OK, axum::Json(body)).into_response();
        if e.method == Method::POST {
            return if poll {
                ok(json!({"kind": "dns#change", "id": "17", "status": "pending"}))
            } else {
                errors(e)
            };
        }
        if e.path.ends_with("/managedZones") {
            return ok(json!({"managedZones": [{
                "id": "1000000000000000001",
                "name": "example-org",
                "dnsName": "example.org.",
                "visibility": "public"
            }]}));
        }
        if e.path.ends_with("/rrsets") {
            let filtered = e.query.as_deref().is_some_and(|q| q.contains("name="));
            if !filtered {
                return errors(e);
            }
            return if existing {
                ok(json!({"rrsets": [{
                    "kind": "dns#resourceRecordSet",
                    "name": "_acme-challenge.example.org.",
                    "type": "TXT",
                    "ttl": 60,
                    "rrdatas": ["\"foreign\""]
                }]}))
            } else {
                ok(json!({}))
            };
        }
        errors(e)
    })
}

async fn echo_round(label: &str, client: &GoogleCloud, secrets: &[&str], list: bool) {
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
    let write = match add(client, "v1").await {
        Ok(outcome) => panic!("{label}: the echo accepted a write: {outcome:?}"),
        Err(e) => format!("{e} | {e:?}"),
    };
    assert!(
        write.contains(REDACTED),
        "{label}: the echo did not reach the error: {write}"
    );
    texts.push(write);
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

/// A `TRACE` capture over a success, a renewed token, repeated 401s, a 500 and a key the token
/// endpoint refuses: the transport's events are there, and no canary, issued token or JWT is.
#[tokio::test(flavor = "current_thread")]
async fn google_cloud_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.client_email = CANARY_USER.into();
    seed.private_key_id = CANARY_KEY.into();
    let mock = GoogleCloudMock::start(seed).await;
    let client =
        GoogleCloud::new(settings(&mock), credentials_from(canary_key()), &context()).unwrap();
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
        .push(Fault::on("GET", RRSETS).always().status(401));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?}"));
    mock.faults().clear();

    mock.faults().push(Fault::on("POST", CHANGES).status(500));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    let mut key = canary_key();
    key["private_key"] = json!(other_test_key().private_pem);
    let wrong = GoogleCloud::new(settings(&mock), credentials_from(key), &context()).unwrap();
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
        assert_clean("google_cloud logs and errors", text, &secrets);
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request, token requests included.
#[tokio::test]
async fn google_cloud_name_outside_zone_sends_nothing() {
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
async fn google_cloud_add_is_idempotent() {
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
    assert_eq!(data(&mock), ["\"AAA\"", "\"BBB\""]);
    // The public managed zone was used, not the private one of the same name listed before it.
    let sets = user_rrsets(&mock);
    assert_eq!(sets.len(), 1);
    assert_eq!(sets[0].zone_id, mock.control().zone_id(ZONE));
    assert_eq!(mock.control().tokens_issued(), 1, "the token is cached");
}

/// Removing an absent value next to a foreign one writes nothing; adding and removing our value
/// leaves the foreign value (in its own spelling), the TTL and the members the model does not
/// carry as they were. The change repeats the rrset exactly as it was read. A single foreign
/// value is never a reason to delete the rrset.
#[tokio::test]
async fn google_cloud_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(ZONE, NAME, "TXT", 600, &["foreign"]);
    let original = control.rrset(ZONE, NAME, "TXT").unwrap();

    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 0);
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    let during = control.rrset(ZONE, NAME, "TXT").unwrap();
    assert_eq!(during.ttl, Some(600));
    assert_eq!(during.rrdatas, ["foreign", "\"ours\""]);
    let body = last_change(&mock);
    let read = json!({
        "kind": "dns#resourceRecordSet",
        "name": "_acme-challenge.example.org.",
        "type": "TXT",
        "ttl": 600,
        "rrdatas": ["foreign"]
    });
    assert_eq!(body["deletions"], json!([read]));
    assert_eq!(
        body["additions"],
        json!([{
            "kind": "dns#resourceRecordSet",
            "name": "_acme-challenge.example.org.",
            "type": "TXT",
            "ttl": 600,
            "rrdatas": ["foreign", "\"ours\""]
        }])
    );
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.rrset(ZONE, NAME, "TXT").unwrap(), original);

    // A single foreign value: nothing is deleted.
    let other = "_acme-challenge.www.example.org";
    control.insert_rrset(ZONE, other, "TXT", 60, &["\"foreign\""]);
    let before = writes(&mock);
    assert_eq!(
        client
            .remove_txt_value(&zone(), &dn(other), &txt("ours"))
            .await
            .unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), before);
    assert_eq!(control.txt(ZONE, other), ["\"foreign\""]);
    // The foreign value is ours by value when its text is ours: both spellings read alike.
    assert_eq!(
        client
            .add_txt_value(&zone(), &dn(other), &txt("foreign"), None)
            .await
            .unwrap(),
        AddOutcome::AlreadyPresent
    );
}

/// The last value is removed with a deletion of the rrset and no addition.
#[tokio::test]
async fn google_cloud_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(user_rrsets(&mock).is_empty());
    let body = last_change(&mock);
    assert_eq!(body["deletions"].as_array().unwrap().len(), 1);
    assert_eq!(body["additions"], json!([]));
}

#[tokio::test]
async fn google_cloud_remove_is_idempotent() {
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
    assert!(user_rrsets(&mock).is_empty());
}

/// Two clients sharing a `Context` add to one name at once, the first change delayed: both
/// values end up in the rrset, and neither change was refused.
#[tokio::test]
async fn google_cloud_concurrent_adds_are_serialized() {
    let mock = GoogleCloudMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, &ctx);
    let b = client_with(&mock, &ctx);
    mock.faults()
        .push(Fault::on("POST", CHANGES).delay(Duration::from_millis(300)));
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
    assert_eq!(values, ["\"AAA\"", "\"BBB\""]);
    assert_eq!(writes(&mock), 2);
}

/// A foreign change between the read and the change is not lost, whatever status the provider
/// answers the failed deletion match, or the addition of an rrset created meanwhile, with: the
/// change is refused, the client reads again and repeats the operation once; a second refusal is
/// a retryable `Conflict` with nothing written. A `404` also makes the client look the zone up
/// again before the new read.
#[tokio::test]
async fn google_cloud_concurrent_change_is_conflict() {
    for status in [412u16, 400, 409, 404] {
        let (mock, client) = setup().await;
        mock.control().set_precondition_status(status);
        mock.control()
            .set_addition_of_existing(AdditionOfExisting::Refuse(status));
        add(&client, "AAA").await.unwrap();

        // One foreign change: the repeat succeeds and keeps it.
        let hook = mock.control().clone();
        mock.faults().push(Fault::on("POST", CHANGES).run(move || {
            hook.append_txt(ZONE, NAME, "foreign1");
        }));
        let looked_up = lookups(&mock);
        assert_eq!(
            add(&client, "BBB").await.unwrap(),
            AddOutcome::Appended,
            "{status}"
        );
        assert_eq!(
            lookups(&mock),
            looked_up + usize::from(status == 404),
            "{status}: the zone is looked up again after a 404 only"
        );
        assert_eq!(data(&mock), ["\"AAA\"", "foreign1", "\"BBB\""], "{status}");

        // A foreign change before each of the two changes: `Conflict`, nothing of ours written.
        let hook = mock.control().clone();
        let n = Arc::new(std::sync::atomic::AtomicU32::new(0));
        mock.faults()
            .push(Fault::on("POST", CHANGES).times(2).run(move || {
                let i = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                hook.append_txt(ZONE, NAME, &format!("foreign-r{i}"));
            }));
        let before = writes(&mock);
        let e = add(&client, "CCC").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Conflict, "{status} {e:?}");
        assert!(e.is_retryable());
        assert_eq!(writes(&mock), before + 2, "{status}");
        assert_eq!(
            data(&mock),
            ["\"AAA\"", "foreign1", "\"BBB\"", "foreign-r0", "foreign-r1"],
            "{status}"
        );

        // A removal meets a foreign change: the foreign value survives, ours goes.
        let hook = mock.control().clone();
        mock.faults().push(Fault::on("POST", CHANGES).run(move || {
            hook.append_txt(ZONE, NAME, "foreign2");
        }));
        assert_eq!(
            remove(&client, "AAA").await.unwrap(),
            RemoveOutcome::Removed,
            "{status}"
        );
        assert_eq!(
            data(&mock),
            [
                "foreign1",
                "\"BBB\"",
                "foreign-r0",
                "foreign-r1",
                "foreign2"
            ],
            "{status}"
        );

        // Values merely reordered by someone else: the exact match fails, the repeat succeeds.
        let hook = mock.control().clone();
        mock.faults().push(Fault::on("POST", CHANGES).run(move || {
            hook.edit_rrset(ZONE, NAME, "TXT", |set| set.rrdatas.reverse());
        }));
        assert_eq!(
            add(&client, "DDD").await.unwrap(),
            AddOutcome::Appended,
            "{status}"
        );

        // An rrset created by someone else between the read and our addition.
        let other = "_acme-challenge.www.example.org";
        let hook = mock.control().clone();
        mock.faults().push(Fault::on("POST", CHANGES).run(move || {
            hook.append_txt(ZONE, other, "foreign3");
        }));
        assert_eq!(
            client
                .add_txt_value(&zone(), &dn(other), &txt("EEE"), None)
                .await
                .unwrap(),
            AddOutcome::Appended,
            "{status}"
        );
        assert_eq!(mock.control().txt(ZONE, other), ["foreign3", "\"EEE\""]);

        // The last value is about to be deleted when someone adds another: it survives.
        let lone = "_acme-challenge.lone.example.org";
        client
            .add_txt_value(&zone(), &dn(lone), &txt("FFF"), None)
            .await
            .unwrap();
        let hook = mock.control().clone();
        mock.faults().push(Fault::on("POST", CHANGES).run(move || {
            hook.append_txt(ZONE, lone, "foreign4");
        }));
        assert_eq!(
            client
                .remove_txt_value(&zone(), &dn(lone), &txt("FFF"))
                .await
                .unwrap(),
            RemoveOutcome::Removed,
            "{status}"
        );
        assert_eq!(mock.control().txt(ZONE, lone), ["foreign4"]);
    }
}

/// The other reading of the undocumented answer to an addition of an rrset that exists: the
/// service applies it as a replacement. An rrset another writer creates between the client's
/// read and its addition is then replaced, and the client reports `Created`: the other writer's
/// value is lost and nothing reports it. No client code can detect it, since the API offers no
/// other condition on the absence of an rrset; the guarantee for a new rrset rests on the
/// refusal (`src/providers/google_cloud/rrset.rs`, "A new rrset"), which the ignored test
/// `live_google_cloud_change_semantics` settles. An rrset that exists at the read stays
/// protected by the deletion match under either reading.
#[tokio::test]
async fn google_cloud_addition_of_an_existing_rrset_under_the_other_reading() {
    let (mock, client) = setup().await;
    mock.control()
        .set_addition_of_existing(AdditionOfExisting::Replace);
    let other = "_acme-challenge.www.example.org";
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", CHANGES).run(move || {
        hook.append_txt(ZONE, other, "foreign");
    }));
    assert_eq!(
        client
            .add_txt_value(&zone(), &dn(other), &txt("ours"), None)
            .await
            .unwrap(),
        AddOutcome::Created
    );
    assert_eq!(
        mock.control().txt(ZONE, other),
        ["\"ours\""],
        "the foreign value is gone"
    );

    // An rrset that existed at the read: the deletion match keeps the foreign value.
    add(&client, "AAA").await.unwrap();
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", CHANGES).run(move || {
        hook.append_txt(ZONE, NAME, "foreign");
    }));
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    assert_eq!(data(&mock), ["\"AAA\"", "foreign", "\"BBB\""]);
}

/// A refusal is decided by the new read, not by its body: a body without a reason and a body
/// that is not JSON still end in a repeat that keeps the foreign value, and with the refusal
/// returned as it is when nothing changed.
#[tokio::test]
async fn google_cloud_conflict_is_decided_by_the_read() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    for (status, body) in [
        (
            412u16,
            r#"{"error":{"code":412,"message":"Precondition not met"}}"#,
        ),
        (400, "<html>bad request</html>"),
        (409, ""),
    ] {
        let hook = mock.control().clone();
        let value = format!("foreign-{status}");
        mock.faults().push(
            Fault::on("POST", CHANGES)
                .run(move || hook.append_txt(ZONE, NAME, &value))
                .respond(status, body),
        );
        let ours = format!("ours-{status}");
        assert_eq!(
            add(&client, &ours).await.unwrap(),
            AddOutcome::Appended,
            "{status}"
        );
        let held = data(&mock);
        assert!(held.contains(&format!("foreign-{status}")), "{held:?}");
        assert!(held.contains(&format!("\"{ours}\"")), "{held:?}");
        // Nothing changed: the refusal is the error, with no code where the body has none.
        mock.faults()
            .push(Fault::on("POST", CHANGES).respond(status, body));
        let e = add(&client, "never").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{status}: {e:?}");
        assert_eq!(e.provider_code(), None, "{status}");
    }
}

/// A resource quota (`quotaExceeded`) answered with 413 or 429 is a permanent refusal: `Rejected`
/// with the status and the reason, not waited out, not repeated; a 413 or 429 with another reason
/// stays a rate limit.
#[tokio::test]
async fn google_cloud_resource_quota_is_a_refusal() {
    let (mock, client) = setup().await;
    let quota = |status: u16| {
        format!(
            r#"{{"error":{{"code":{status},"message":"Quota exceeded for quota metric 'rrsets per zone'","errors":[{{"domain":"global","reason":"quotaExceeded"}}]}}}}"#
        )
    };
    for status in [413u16, 429] {
        mock.faults()
            .push(Fault::on("POST", CHANGES).respond(status, quota(status)));
        let before = writes(&mock);
        let e = add(&client, "AAA").await.unwrap_err();
        match &e {
            Error::Rejected {
                status: got, code, ..
            } => {
                assert_eq!(*got, Some(status));
                assert_eq!(code.as_ref().map(|c| c.as_str()), Some("quotaExceeded"));
            }
            other => panic!("{status}: {other:?}"),
        }
        assert!(!e.is_retryable());
        assert_eq!(writes(&mock), before + 1, "{status}");
        // On a read: refused at once, not repeated.
        mock.faults()
            .push(Fault::on("GET", RRSETS).respond(status, quota(status)));
        let reads = mock.log().count(Some("GET"), RRSETS);
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{status}: {e:?}");
        assert_eq!(mock.log().count(Some("GET"), RRSETS), reads + 1, "{status}");
    }
    // Another reason: a rate limit, written once.
    for status in [413u16, 429] {
        mock.faults().push(Fault::on("POST", CHANGES).respond(
            status,
            r#"{"error":{"code":429,"message":"slow down","errors":[{"reason":"rateLimitExceeded"}]}}"#,
        ));
        let before = writes(&mock);
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::RateLimited, "{status}: {e:?}");
        assert_eq!(writes(&mock), before + 1, "{status}");
    }
    assert!(data(&mock).is_empty());
}

/// More ways a change can fail, each sent once: a 503, a dropped connection, an answer slower
/// than the request timeout, the removal of one of several values, and a change the provider
/// applied whose answer was lost (a 502 after the change). The repeat converges every time.
#[tokio::test]
async fn google_cloud_more_writes_are_sent_once() {
    let mock = GoogleCloudMock::start(Seed::standard()).await;
    let mut options = zonewright::ContextOptions::default();
    options.loopback_only = true;
    options.request_timeout = Duration::from_millis(700);
    let ctx = Context::new(options).unwrap();
    let client = client_with(&mock, &ctx);

    // 503 on a create, a dropped connection on an update.
    mock.faults().push(Fault::on("POST", CHANGES).status(503));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(writes(&mock), 1);
    assert!(data(&mock).is_empty());
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    mock.faults()
        .push(Fault::on("POST", CHANGES).drop_connection());
    let before = writes(&mock);
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(writes(&mock), before + 1);
    assert_eq!(data(&mock), ["\"AAA\""]);
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);

    // The removal of one of two values (a deletion and an addition) answered 502.
    mock.faults().push(Fault::on("POST", CHANGES).status(502));
    let before = writes(&mock);
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(writes(&mock), before + 1);
    assert_eq!(data(&mock), ["\"AAA\"", "\"BBB\""]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );

    // Applied, answer lost: the change takes effect, the client gets a 502.
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("POST", CHANGES)
            .run(move || hook.append_txt(ZONE, NAME, "\"CCC\""))
            .status(502),
    );
    let before = writes(&mock);
    let e = add(&client, "CCC").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(
        add(&client, "CCC").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(writes(&mock), before + 1, "the repeat writes nothing");

    // An answer slower than the request timeout: sent once, the outcome unknown; whether the
    // mock applied it after the client gave up, the repeat converges.
    mock.faults()
        .push(Fault::on("POST", CHANGES).delay(Duration::from_millis(1200)));
    let before = writes(&mock);
    let e = add(&client, "DDD").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(writes(&mock), before + 1);
    tokio::time::sleep(Duration::from_millis(700)).await;
    let outcome = add(&client, "DDD").await.unwrap();
    assert!(
        matches!(outcome, AddOutcome::AlreadyPresent | AddOutcome::Appended),
        "{outcome:?}"
    );
    let held = data(&mock);
    assert_eq!(
        held.iter().filter(|v| *v == "\"DDD\"").count(),
        1,
        "{held:?}"
    );
}

/// The managed zone is deleted and created again under a new ID while the client has the old
/// one cached. A read answered 404 looks the zone up again and repeats the read: a removal
/// never reports `NotPresent` for a value that is there. A change that meets the stale ID is
/// refused, the new read finds the zone under its new ID, and the operation runs once more.
#[tokio::test]
async fn google_cloud_stale_zone_id() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for value in ["v1", "v2"] {
        add(&client, value).await.unwrap();
    }
    assert_eq!(lookups(&mock), 1);

    control.recreate_zone(ZONE);
    assert_eq!(remove(&client, "v1").await.unwrap(), RemoveOutcome::Removed);
    assert_eq!(lookups(&mock), 2);
    control.recreate_zone(ZONE);
    assert_eq!(add(&client, "v3").await.unwrap(), AddOutcome::Appended);
    assert_eq!(data(&mock), ["\"v2\"", "\"v3\""]);

    // The zone is recreated between the read and the change.
    let hook = control.clone();
    mock.faults().push(Fault::on("POST", CHANGES).run(move || {
        hook.recreate_zone(ZONE);
    }));
    assert_eq!(add(&client, "v4").await.unwrap(), AddOutcome::Appended);
    assert_eq!(data(&mock), ["\"v2\"", "\"v3\"", "\"v4\""]);
    let hook = control.clone();
    mock.faults().push(Fault::on("POST", CHANGES).run(move || {
        hook.recreate_zone(ZONE);
    }));
    assert_eq!(remove(&client, "v4").await.unwrap(), RemoveOutcome::Removed);
    assert_eq!(data(&mock), ["\"v2\"", "\"v3\""]);
    // The zone is addressed by its ID, which changed each time.
    let paths: Vec<String> = mock
        .log()
        .matching(Some("POST"), CHANGES)
        .into_iter()
        .map(|r| r.path)
        .collect();
    assert!(
        paths.iter().all(|p| !p.contains("example-org")),
        "{paths:?}"
    );
}

/// Every operation is offered; a record type outside the record-level list (types the supported
/// record types page lists without a form a source shows, and others) is
/// `UnsupportedRecordType` for get, set and delete, before any request.
#[tokio::test]
async fn google_cloud_unsupported_operations_send_nothing() {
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
        (RecordType::PTR, rd(RecordType::PTR, "host.example.net.")),
        (RecordType::HTTPS, rd(RecordType::HTTPS, "1 . alpn=\"h2\"")),
        (RecordType::SSHFP, rd(RecordType::SSHFP, "1 1 abcd")),
        (
            RecordType::DNAME,
            rd(RecordType::DNAME, "target.example.net."),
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

/// Every change is sent exactly once, whatever happens: a 502, a 429, a 413 (the quota page's
/// status) and a 401 each end the operation, which a repeat starts again with a read.
#[tokio::test]
async fn google_cloud_writes_are_sent_once() {
    let (mock, client) = setup().await;
    for status in [502u16, 429, 413, 401] {
        for step in ["create", "update", "delete"] {
            if step != "create" {
                add(&client, "AAA").await.unwrap();
            }
            let fault = Fault::on("POST", CHANGES);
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
                429 | 413 => ErrorKind::RateLimited,
                _ => ErrorKind::Transient,
            };
            assert_eq!(e.kind(), expected, "{status} {step}: {e:?}");
            assert_eq!(writes(&mock), before + 1, "{status} {step}");
            assert_eq!(data(&mock), state, "{status} {step}");
            match step {
                "create" => assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created),
                "update" => {
                    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
                    remove(&client, "BBB").await.unwrap();
                }
                _ => {}
            }
            remove(&client, "AAA").await.unwrap();
            assert!(user_rrsets(&mock).is_empty(), "{status} {step}");
        }
    }
}

// ---- Changes and rrsets ------------------------------------------------------------------------

/// The first value creates the rrset: the name absolute with the trailing dot, the configured
/// TTL as a number, the value quoted; no deletion. The read lists the rrsets of one name and
/// type.
#[tokio::test]
async fn google_cloud_add_creates_rrset() {
    let (mock, client) = setup().await;
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        last_change(&mock),
        json!({
            "additions": [{
                "name": "_acme-challenge.example.org.",
                "type": "TXT",
                "ttl": 120,
                "rrdatas": ["\"AAA\""]
            }],
            "deletions": []
        })
    );
    let read = mock.log().matching(Some("GET"), RRSETS).pop().unwrap();
    assert_eq!(
        read.query.as_deref(),
        Some("name=_acme-challenge.example.org.&type=TXT")
    );
    let lookup = mock.log().matching(Some("GET"), ZONES).pop().unwrap();
    assert_eq!(lookup.query.as_deref(), Some("dnsName=example.org."));

    // A TTL given by the caller is used for a new rrset only.
    let other = dn("_acme-challenge.www.example.org");
    client
        .add_txt_value(
            &zone(),
            &other,
            &txt("BBB"),
            Some(RrsetTtl::from_secs(300).unwrap()),
        )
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
    assert_eq!(set.ttl, Some(300));

    // A value that is not plain is refused before any request.
    let requests = mock.log().len();
    let e = add(&client, "two words").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(mock.log().len(), requests);

    // The zone apex is its DNS name.
    client
        .add_txt_value(&zone(), &zone(), &txt("apex"), None)
        .await
        .unwrap();
    assert_eq!(last_change(&mock)["additions"][0]["name"], "example.org.");
    assert_eq!(mock.control().txt(ZONE, ZONE), ["\"apex\""]);
}

/// A refusal carries the `reason` of the error body; the kinds do not change.
#[tokio::test]
async fn google_cloud_refusal_carries_the_provider_code() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", CHANGES).respond(
        400,
        r#"{"error":{"code":400,"message":"Invalid value for 'entity.change.additions[0].rrdata[0]'","status":"INVALID_ARGUMENT","errors":[{"domain":"global","reason":"invalidValue","message":"m"}]}}"#,
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("invalidValue"));
    assert!(e.to_string().contains("entity.change.additions"), "{e}");
    // The mock's own refusal: a CNAME at the apex.
    let cname = rrset(ZONE, RecordType::CNAME, None, &["target.example.net."]);
    let e = client
        .set_rrset(&zone(), &cname, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(
        e.provider_code().map(|c| c.as_str()),
        Some("recordTypeDisallowedAtZoneApex")
    );
    mock.faults().push(
        Fault::on("POST", CHANGES).respond(400, r#"{"error":{"code":400,"message":"invalid"}}"#),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code(), None);
}

/// A reason that echoes the key ID or the service account's e-mail is not carried, and neither
/// appears in the error. A code holds letters, digits and `_ - . :` only, so the identifiers
/// here are of that form.
#[tokio::test]
async fn google_cloud_provider_code_never_carries_a_credential() {
    let mut seed = Seed::standard();
    seed.private_key_id = "keyid5566778899aabb".into();
    seed.client_email = "zw-sa.code-test".into();
    let mock = GoogleCloudMock::start(seed.clone()).await;
    let client = GoogleCloud::new(
        settings(&mock),
        credentials_from(seed.key_file(&test_key().private_pem)),
        &context(),
    )
    .unwrap();
    for secret in [&seed.private_key_id, &seed.client_email] {
        let body = format!(
            r#"{{"error":{{"code":400,"message":"refused","errors":[{{"reason":"{secret}"}}]}}}}"#
        );
        mock.faults()
            .push(Fault::on("POST", CHANGES).respond(400, body));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
        assert_eq!(e.provider_code(), None, "{secret}");
        let text = format!("{e} | {e:?}");
        assert!(!text.contains(secret.as_str()), "{text}");
    }
}

/// A pending change is looked at until it is done; a change done at once is not looked at; a
/// look that fails with a server error is followed by another; a look that is refused, and a
/// status the client does not know, are `Transient`, and a repeat converges.
#[tokio::test]
async fn google_cloud_changes_are_polled() {
    let (mock, client) = setup().await;
    mock.control().set_change_polls(3);
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), CHANGE_GET), 3);
    let change = mock.log().matching(Some("POST"), CHANGES).pop().unwrap();
    let look = mock.log().matching(Some("GET"), CHANGE_GET).pop().unwrap();
    assert!(
        look.path.starts_with(&format!("{}/", change.path)),
        "the change is looked at below its zone: {}",
        look.path
    );
    mock.control().set_change_polls(0);
    add(&client, "BBB").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), CHANGE_GET), 3, "done at once");

    // One look fails with all its attempts (three answers 500): the polling goes on, and the
    // next look finds the change done.
    mock.control().set_change_polls(1);
    let looks = mock.log().count(Some("GET"), CHANGE_GET);
    mock.faults()
        .push(Fault::on("GET", CHANGE_GET).times(3).status(500));
    assert_eq!(add(&client, "CCC").await.unwrap(), AddOutcome::Appended);
    assert_eq!(mock.log().count(Some("GET"), CHANGE_GET), looks + 4);

    // A look that fails in a way another look cannot cure ends the polling at once.
    let looks = mock.log().count(Some("GET"), CHANGE_GET);
    mock.faults().push(Fault::on("GET", CHANGE_GET).status(403));
    let e = add(&client, "EEE").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), CHANGE_GET), looks + 1);
    // The change was accepted; its outcome is unknown to the client. A repeat converges.
    assert_eq!(
        add(&client, "EEE").await.unwrap(),
        AddOutcome::AlreadyPresent
    );

    for answer in [
        r#"{"kind":"dns#change","id":"9","status":"failed"}"#,
        r#"{"kind":"dns#change","id":"9"}"#,
        r#"{"kind":"dns#change","status":"pending"}"#,
        "not json",
    ] {
        mock.faults()
            .push(Fault::on("POST", CHANGES).respond(200, answer));
        let e = add(&client, "DDD").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient, "{answer}: {e:?}");
    }
}

/// A change that stays pending keeps the add waiting through look after look, and the change is
/// sent once. That the looks are bounded, and that the add then ends with `Transient`, is the
/// unit test `a_change_that_stays_pending_is_transient_after_the_last_look` in
/// `src/providers/google_cloud/api.rs` with a lowered bound.
#[tokio::test]
async fn google_cloud_pending_change_keeps_being_polled() {
    let (mock, client) = setup().await;
    mock.control().set_change_polls(u32::MAX);
    let polled = async {
        let deadline = Instant::now() + Duration::from_secs(10);
        while mock.log().count(Some("GET"), CHANGE_GET) < 3 {
            assert!(Instant::now() < deadline, "the client stopped polling");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        outcome = add(&client, "AAA") => {
            panic!("the add ended while its change was pending: {outcome:?}")
        }
        () = polled => {}
    }
    assert_eq!(writes(&mock), 1);
}

/// An rrset with a routing policy, or with DNSSEC signatures, is not plain records: the TXT
/// value operations and `get_rrset` fail with `Rejected` after the read and write nothing; the
/// listing reports it as skipped.
#[tokio::test]
async fn google_cloud_sets_that_are_not_plain_are_refused() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(ZONE, NAME, "TXT", 60, &["\"foreign\""]);
    control.edit_rrset(ZONE, NAME, "TXT", |set| {
        set.routing_policy = Some(json!({"geo": {"items": []}}));
        set.rrdatas.clear();
    });
    control.insert_rrset(ZONE, REC, "A", 60, &["192.0.2.1"]);
    control.edit_rrset(ZONE, REC, "A", |set| {
        set.signature_rrdatas =
            vec!["A 13 3 60 20260101000000 20250101000000 1 example.org. AA==".into()];
    });
    for e in [
        add(&client, "AAA").await.unwrap_err(),
        remove(&client, "AAA").await.unwrap_err(),
        client
            .get_rrset(&zone(), &dn(REC), RecordType::A)
            .await
            .unwrap_err(),
        client
            .set_rrset(
                &zone(),
                &rrset(REC, RecordType::A, None, &["192.0.2.2"]),
                Expect::Any,
            )
            .await
            .unwrap_err(),
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap_err(),
    ] {
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
        assert_eq!(e.provider_code(), None);
    }
    assert_eq!(writes(&mock), 0);
    let listing = client.list_rrsets(&zone()).await.unwrap();
    let mut skipped: Vec<(String, String, SkipReason)> = listing
        .skipped
        .iter()
        .map(|s| (s.name.to_string(), s.type_name.clone(), s.reason))
        .collect();
    skipped.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    assert_eq!(
        skipped,
        [
            (
                "_acme-challenge.example.org.".to_owned(),
                "TXT".to_owned(),
                SkipReason::NotPlainRecords
            ),
            (
                "rec.example.org.".to_owned(),
                "A".to_owned(),
                SkipReason::NotPlainRecords
            ),
        ]
    );
}

/// The TXT dialect: quoted character-strings are joined, an unquoted string is read as itself,
/// and data the rule cannot decode is a foreign value written back unchanged.
#[tokio::test]
async fn google_cloud_txt_dialect() {
    let (mock, client) = setup().await;
    mock.control().insert_rrset(
        ZONE,
        NAME,
        "TXT",
        60,
        &["\"ab\" \"c\"", "plain", "\"open", "two words"],
    );
    for value in ["abc", "plain"] {
        assert_eq!(
            add(&client, value).await.unwrap(),
            AddOutcome::AlreadyPresent,
            "{value}"
        );
    }
    assert_eq!(
        remove(&client, "abc").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(data(&mock), ["plain", "\"open", "two words"]);
    assert_eq!(
        remove(&client, "two").await.unwrap(),
        RemoveOutcome::NotPresent
    );
}

/// Quoted strings with nothing between them, in the provider's answer: read as the strings
/// joined, as up to 0.2.3, at both levels. `RecordData::parse` refuses the same text, but its
/// rule is for text an application passes in.
#[tokio::test]
async fn google_cloud_reads_quoted_strings_with_nothing_between_them() {
    let (mock, client) = setup().await;
    let glued = "\"ab\"\"c\"";
    assert!(RecordData::parse(RecordType::TXT, glued).is_err());
    mock.control().insert_rrset(ZONE, NAME, "TXT", 60, &[glued]);
    let read = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, rrset(NAME, RecordType::TXT, Some(60), &["\"abc\""]));
    assert_eq!(
        add(&client, "abc").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(writes(&mock), 0);
}

/// Only a public managed zone is used: a zone held as a private zone only is not found, with a
/// detail; two public zones of one name are `Config`, and `check` says why.
#[tokio::test]
async fn google_cloud_zone_selection() {
    let mut seed = Seed::standard();
    seed.zones = vec![SeedZone {
        name: "example-org-private".into(),
        dns_name: "example.org.".into(),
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

    mock.control().insert_zone("example-org-a", ZONE, true);
    mock.control().insert_zone("example-org-b", ZONE, true);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(!report.zones[0].found);
    assert!(
        report.zones[0]
            .detail
            .as_ref()
            .unwrap()
            .as_str()
            .contains("managed_zones"),
        "{report:?}"
    );
    let e = add(&client, "A").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
    assert_eq!(writes(&mock), 0);

    // A lookup answered with a zone of another name is not taken.
    mock.faults().push(Fault::on("GET", ZONES).respond(
        200,
        r#"{"managedZones":[{"id":"5","name":"other","dnsName":"example.net.","visibility":"public"}]}"#,
    ));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

/// A name that a second public managed zone now carries loses the address cached for it when
/// `list_zones` sees both: the operation after it is `Config` and writes nothing, where it would
/// have gone on with the address cached before (design section 3.8).
#[tokio::test]
async fn google_cloud_list_zones_forgets_a_name_that_became_ambiguous() {
    let (mock, client) = setup().await;
    assert_eq!(client.list_zones().await.unwrap().len(), 1);
    mock.control().insert_zone("example-org-b", ZONE, true);
    let zones = client.list_zones().await.unwrap();
    assert_eq!(zones.len(), 1);
    assert_eq!(zones[0].name, zone());
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// A name whose configured managed zone the lookup refuses (a zone of another name, a private
/// one, a missing one) is not cached by `list_zones` from the project's own public zone of
/// that name: the operation after the listing fails as the one before it did and writes
/// nothing (design section 3.8).
#[tokio::test]
async fn google_cloud_list_zones_caches_no_stand_in_for_a_refused_configured_zone() {
    let mock = GoogleCloudMock::start(Seed::standard()).await;
    for configured in ["example-net", "example-org-private", "missing-zone"] {
        let mut config = settings(&mock);
        config.managed_zones = Some(
            [(ZONE.to_owned(), configured.to_owned())]
                .into_iter()
                .collect(),
        );
        let client =
            GoogleCloud::new(config, credentials(&test_key().private_pem), &context()).unwrap();
        let before = add(&client, "AAA").await.unwrap_err().kind();
        let listed = client.list_zones().await.unwrap();
        assert!(listed.iter().all(|z| z.name != zone()), "{configured}");
        let after = add(&client, "AAA").await.unwrap_err();
        assert_eq!(after.kind(), before, "{configured}: {after:?}");
        assert_eq!(writes(&mock), 0, "{configured}");
    }
}

/// A managed zone that the listing holds twice, under one identifier, is one zone and not a
/// name that two zones carry: the operations work, `check` finds the zone, and `list_zones`
/// lists the name once and caches its address.
#[tokio::test]
async fn google_cloud_a_zone_listed_twice_is_one_zone() {
    let (mock, client) = setup().await;
    let id = mock.control().zone_id(ZONE);
    let entry = serde_json::json!({
        "kind": "dns#managedZone", "id": id, "name": "example-org",
        "dnsName": "example.org.", "visibility": "public",
    });
    let body = serde_json::json!({"managedZones": [entry.clone(), entry]});
    mock.faults().push(
        Fault::on("GET", ZONES)
            .always()
            .respond(200, body.to_string()),
    );
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found, "{:?}", report.zones[0]);
    assert!(report.zones[0].detail.is_none());

    // A new client, so that nothing is cached: the listing caches the address, and the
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

/// Managed zones configured by name or ID are used after they were verified against the zone's
/// DNS name, without a project-wide lookup; one of another name is `Config`; a private one is
/// not found.
#[tokio::test]
async fn google_cloud_configured_managed_zones() {
    let mock = GoogleCloudMock::start(Seed::standard()).await;
    let id = mock.control().zone_id(ZONE);
    for configured in ["example-org".to_owned(), id.clone()] {
        let mut config = settings(&mock);
        config.managed_zones = Some(
            [(ZONE.to_owned(), configured.clone())]
                .into_iter()
                .collect(),
        );
        let client = GoogleCloud::new(
            config.clone(),
            credentials(&test_key().private_pem),
            &context(),
        )
        .unwrap();
        mock.control().reset();
        assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
        assert_eq!(lookups(&mock), 0);
        let gets: Vec<String> = mock
            .log()
            .matching(Some("GET"), ZONE_GET)
            .into_iter()
            .map(|r| r.path)
            .collect();
        assert_eq!(gets.len(), 1, "{gets:?}");
        assert!(gets[0].ends_with(&format!("/{configured}")), "{gets:?}");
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
    }

    // From stored configuration, `managed_zones` as an object or as its JSON text.
    for managed in [
        json!({ ZONE: "example-org" }),
        json!(json!({ ZONE: "example-org" }).to_string()),
    ] {
        let settings = json!({
            "project_id": "zw-test-project",
            "managed_zones": managed,
            "dns_url": mock.dns_url(),
            "token_url": mock.token_url(),
        });
        let creds =
            json!({"service_account_key": Seed::standard().key_file(&test_key().private_pem)});
        let any = AnyProvider::from_json(
            ProviderId::GoogleCloud,
            &settings.to_string(),
            &SecretString::from(creds.to_string()),
            &context(),
        )
        .unwrap();
        assert!(any.check(&[zone()]).await.unwrap().zones[0].found);
    }

    // A managed zone of another name, a private one, and one that does not exist.
    mock.control()
        .insert_zone("example-net", "example.net", true);
    for (configured, kind) in [
        ("example-net", Some(ErrorKind::Config)),
        ("example-org-private", None),
        ("missing-zone", None),
    ] {
        let mut config = settings(&mock);
        config.managed_zones = Some(
            [(ZONE.to_owned(), configured.to_owned())]
                .into_iter()
                .collect(),
        );
        let client =
            GoogleCloud::new(config, credentials(&test_key().private_pem), &context()).unwrap();
        let e = add(&client, "BBB").await.unwrap_err();
        assert_eq!(
            e.kind(),
            kind.unwrap_or(ErrorKind::ZoneNotFound),
            "{configured}: {e:?}"
        );
        if kind.is_none() {
            let report = client.check(&[zone()]).await.unwrap();
            assert!(!report.zones[0].found, "{configured}");
            assert!(report.zones[0].detail.is_some(), "{configured}");
        }
    }
}

#[tokio::test]
async fn google_cloud_check_reports_zones() {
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
    // `check` looks zones up afresh every time.
    client.check(&[zone()]).await.unwrap();
    assert_eq!(lookups(&mock), 3);
}

/// `list_zones` returns the public managed zones of the project, all pages, once each, sorted;
/// the IDs are cached. A listing that cannot be read whole is an error.
#[tokio::test]
async fn google_cloud_list_zones_public_all_pages() {
    let mut seed = Seed::standard();
    seed.zones.push(SeedZone {
        name: "private-example".into(),
        dns_name: "private.example.".into(),
        public: false,
    });
    seed.zones.push(SeedZone {
        name: "example-net".into(),
        dns_name: "example.net.".into(),
        public: true,
    });
    let (mock, client) = setup_with(seed).await;
    mock.control().set_zone_page_size(1);
    let zones: Vec<DomainName> = client
        .list_zones()
        .await
        .unwrap()
        .into_iter()
        .map(|z| z.name)
        .collect();
    assert_eq!(zones, [dn("example.net"), zone()]);
    assert_eq!(lookups(&mock), 4);
    let queries: Vec<String> = mock
        .log()
        .matching(Some("GET"), ZONES)
        .into_iter()
        .map(|r| r.query.unwrap_or_default())
        .collect();
    assert_eq!(queries, ["", "pageToken=1", "pageToken=2", "pageToken=3"]);
    add(&client, "AAA").await.unwrap();
    assert_eq!(lookups(&mock), 4, "the zone was cached");

    mock.faults().push(
        Fault::on("GET", ZONES)
            .skip(1)
            .respond(200, r#"{"managedZones":[{"id":"#),
    );
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults().push(
        Fault::on("GET", ZONES)
            .always()
            .respond(200, r#"{"managedZones":[],"nextPageToken":"same"}"#),
    );
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults().clear();
    mock.faults()
        .push(Fault::on("GET", ZONES).respond(200, "{}"));
    assert!(client.list_zones().await.unwrap().is_empty());
}

#[tokio::test]
async fn google_cloud_zone_not_found() {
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

// ---- Authentication ----------------------------------------------------------------------------

fn decode_part(part: &str) -> Value {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// The token request: a form with the grant type and the assertion. The JWT: `alg` RS256, `typ`
/// and `kid` in the header; `iss`, `scope`, `aud` (the token URL), `iat` and `exp` one hour later
/// in the claims; the mock verified its signature. The API gets the access token as a bearer
/// token, and the token request carries none.
#[tokio::test]
async fn google_cloud_jwt_and_token_request_shape() {
    let (mock, client) = setup().await;
    client.check(&[zone()]).await.unwrap();
    let request = mock.log().matching(Some("POST"), TOKEN).pop().unwrap();
    assert_eq!(
        request.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    let body = request.body_str().into_owned();
    let pairs: Vec<&str> = body.split('&').collect();
    assert_eq!(pairs.len(), 2, "{body}");
    assert_eq!(
        pairs[0],
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"
    );
    let jwt = pairs[1].strip_prefix("assertion=").unwrap();
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(
        decode_part(parts[0]),
        json!({"alg": "RS256", "typ": "JWT", "kid": "0123456789abcdef0123456789abcdef01234567"})
    );
    let claims = decode_part(parts[1]);
    assert_eq!(
        claims["iss"],
        "zw-test@zw-test-project.iam.gserviceaccount.test"
    );
    assert_eq!(
        claims["scope"],
        "https://www.googleapis.com/auth/ndev.clouddns.readwrite"
    );
    assert_eq!(claims["aud"], mock.token_url());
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

    // A key file without `private_key_id` gives a JWT without `kid`.
    let mut key = Seed::standard().key_file(&test_key().private_pem);
    key.as_object_mut().unwrap().remove("private_key_id");
    let client = GoogleCloud::new(settings(&mock), credentials_from(key), &context()).unwrap();
    client.check(&[]).await.unwrap();
    let request = mock.log().matching(Some("POST"), TOKEN).pop().unwrap();
    let body = request.body_str().into_owned();
    let jwt = body.split("assertion=").nth(1).unwrap();
    assert_eq!(
        decode_part(jwt.split('.').next().unwrap()),
        json!({"alg": "RS256", "typ": "JWT"})
    );
}

#[tokio::test]
async fn google_cloud_token_is_cached() {
    let (mock, client) = setup().await;
    for i in 0..5 {
        add(&client, &format!("V{i}")).await.unwrap();
    }
    assert_eq!(mock.control().tokens_issued(), 1);
}

/// A token whose stated lifetime is already over, which is what a host clock that runs ahead
/// makes of any token, is not fetched again for every request: it is kept for the floor of the
/// token cache (design section 5.7), and the requests of two operations share it.
#[tokio::test]
async fn google_cloud_token_stated_expired_is_not_fetched_for_every_request() {
    let (mock, client) = setup().await;
    mock.control().set_token_ttl(0);
    add(&client, "A1").await.unwrap();
    add(&client, "A2").await.unwrap();
    assert!(mock.log().count(None, "/dns/**") >= 4);
    assert_eq!(mock.control().tokens_issued(), 1);
}

/// A revoked token is answered 401; the client signs a new JWT, obtains a new token and repeats
/// the read.
#[tokio::test]
async fn google_cloud_rejected_token_is_renewed() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    mock.control().revoke_tokens();
    add(&client, "BBB").await.unwrap();
    assert_eq!(mock.control().tokens_issued(), 2);
}

/// A 401 for a freshly obtained token is `Auth`, and nothing is written.
#[tokio::test]
async fn google_cloud_repeated_401_is_auth() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", RRSETS).times(5).status(401));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// A key the token endpoint does not accept (another key pair, another service account) is
/// `Auth`, and the DNS API is never contacted. A 400 of the token endpoint is
/// `Auth` with its description.
#[tokio::test]
async fn google_cloud_wrong_key_is_auth() {
    let mock = GoogleCloudMock::start(Seed::standard()).await;
    let seed = Seed::standard();
    let wrong = [seed.key_file(&other_test_key().private_pem), {
        let mut k = seed.key_file(&test_key().private_pem);
        k["client_email"] = json!("other@zw-test-project.iam.gserviceaccount.test");
        k
    }];
    for key in wrong {
        let client = GoogleCloud::new(settings(&mock), credentials_from(key), &context()).unwrap();
        let e = client.check(&[zone()]).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    }
    assert_eq!(mock.log().count(None, "/dns/**"), 0);

    let client = client_with(&mock, &context());
    mock.faults().push(Fault::on("POST", TOKEN).respond(
        400,
        r#"{"error":"invalid_grant","error_description":"Invalid JWT Signature."}"#,
    ));
    let e = client.check(&[]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert!(e.to_string().contains("Invalid JWT Signature."), "{e}");
    mock.faults()
        .push(Fault::on("POST", TOKEN).respond(200, r#"{"token_type":"Bearer"}"#));
    let e = client.check(&[]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

// ---- Transport ---------------------------------------------------------------------------------

/// A short `Retry-After` on a read is waited out, and so is a 413, the quota page's status; a
/// long wait is `RateLimited` with the wait.
#[tokio::test]
async fn google_cloud_rate_limit() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", RRSETS).rate_limited("1"));
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 2);
    mock.faults().push(Fault::on("GET", RRSETS).status(413));
    add(&client, "BBB").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 4);
    mock.faults()
        .push(Fault::on("GET", RRSETS).rate_limited("120"));
    let e = add(&client, "CCC").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), Some(Duration::from_secs(120)));
}

/// A 5xx on a read is retried; three in a row are `Transient`, which is retryable.
#[tokio::test]
async fn google_cloud_server_errors_are_retried_then_transient() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("GET", RRSETS).status(500));
    add(&client, "AAA").await.unwrap();
    mock.faults()
        .push(Fault::on("GET", RRSETS).times(3).status(503));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 5);
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn google_cloud_from_json_builds_the_client() {
    let mock = GoogleCloudMock::start(Seed::standard()).await;
    let settings = json!({
        "project_id": "zw-test-project",
        "dns_url": mock.dns_url(),
        "token_url": mock.token_url(),
    });
    let key = Seed::standard().key_file(&test_key().private_pem);
    // The key file as an object and as its JSON text (a form field); unknown keys are ignored.
    for key in [key.clone(), json!(key.to_string())] {
        let creds = json!({"service_account_key": key, "other": 1});
        let client = AnyProvider::from_json(
            ProviderId::GoogleCloud,
            &settings.to_string(),
            &SecretString::from(creds.to_string()),
            &context(),
        )
        .unwrap();
        assert_eq!(client.id(), ProviderId::GoogleCloud);
        assert!(client.check(&[zone()]).await.unwrap().zones[0].found);
    }
    // The key file's own `token_uri` is not used: the setting is.
    let token_requests = mock.log().count(Some("POST"), TOKEN);
    assert_eq!(token_requests, 2);
}

/// Configuration errors are `Config`, name the key and never repeat a value; malformed key
/// material is a fixed text.
#[test]
fn google_cloud_config_errors_name_no_value() {
    let ctx = context();
    let canary = "cfg-canary-91d2";
    let base = || {
        json!({
            "project_id": "zw-test-project",
            "dns_url": "http://127.0.0.1:1/dns/v1",
            "token_url": "http://127.0.0.1:1/token",
        })
    };
    let with = |key: &str, value: Value| {
        let mut settings = base();
        settings[key] = value;
        settings
    };
    let key = |field: &str, value: Value| {
        let mut key = Seed::standard().key_file(&test_key().private_pem);
        key[field] = value;
        json!({"service_account_key": key}).to_string()
    };
    let good = key("private_key_id", json!("0123456789abcdef"));
    let truncated: String = test_key().private_pem.chars().take(400).collect();
    let ec = {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .unwrap();
        zonewright_mock::google_cloud::pem("PRIVATE KEY", pkcs8.as_ref())
    };
    let cases = [
        (
            {
                let mut s = base();
                s.as_object_mut().unwrap().remove("project_id");
                s
            },
            good.clone(),
            "settings",
        ),
        (with(canary, json!(canary)), good.clone(), "settings"),
        (
            with("project_id", json!(format!("{canary}/x"))),
            good.clone(),
            "project_id",
        ),
        (with("project_id", json!("")), good.clone(), "project_id"),
        (
            with(
                "managed_zones",
                json!({ format!("{canary} not a name"): "zone-a" }),
            ),
            good.clone(),
            "managed_zones",
        ),
        (
            with(
                "managed_zones",
                json!({ "example.org": format!("{canary}/x") }),
            ),
            good.clone(),
            "managed_zones",
        ),
        (with("ttl", json!(0)), good.clone(), "ttl"),
        (
            with("change_poll_ms", json!(10)),
            good.clone(),
            "change_poll_ms",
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
                "token_url",
                json!(format!("https://oauth.example.org/?{canary}")),
            ),
            good.clone(),
            "token_url",
        ),
        (
            base(),
            json!({"service_account_key": canary}).to_string(),
            "service_account_key",
        ),
        (
            base(),
            json!({"secret": canary}).to_string(),
            "service_account_key",
        ),
        (
            base(),
            key("type", json!("authorized_user")),
            "service_account_key",
        ),
        (
            base(),
            key("client_email", json!("")),
            "service_account_key.client_email",
        ),
        (
            base(),
            key(
                "private_key",
                json!(format!(
                    "{canary}\n-----BEGIN PRIVATE KEY-----\n{canary}\n-----END PRIVATE KEY-----\n"
                )),
            ),
            "service_account_key.private_key",
        ),
        (
            base(),
            key("private_key", json!(ec)),
            "service_account_key.private_key",
        ),
        (
            base(),
            key("private_key", json!(truncated)),
            "service_account_key.private_key",
        ),
    ];
    for (settings, credentials, key) in cases {
        let e = AnyProvider::from_json(
            ProviderId::GoogleCloud,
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
    AnyProvider::from_json(
        ProviderId::GoogleCloud,
        &base().to_string(),
        &SecretString::from(good),
        &ctx,
    )
    .unwrap();
}

/// Every key of the metadata is a key of the settings or of the credentials, and the other way
/// round; the metadata's defaults are those of the settings type.
#[test]
fn google_cloud_config_keys_match_metadata() {
    let meta = ProviderId::GoogleCloud.meta();
    let settings = serde_json::to_value(GoogleCloudConfig::new("p".into())).unwrap();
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
    assert_eq!(secret, ["service_account_key"]);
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
    assert_eq!(caps.preconditions, zonewright::Preconditions::Atomic);
    assert_eq!(
        meta.default_propagation_timeout,
        Some(Duration::from_secs(180))
    );
}

// ---- Record level ------------------------------------------------------------------------------

/// Every writable type in the record-level list goes through set, get and list with canonical
/// equality (a wildcard, the apex, a long TXT value and multi-value sets among them), is
/// written as its canonical text with the name absolute, is `Unchanged` on a repeat without a
/// change, and is deleted under an exact expectation.
#[tokio::test]
async fn google_cloud_record_round_trips() {
    let (mock, client) = setup().await;
    let long = Txt::new("k".repeat(300)).unwrap().to_data().unwrap();
    let cases: Vec<(&str, RecordType, Vec<String>)> = vec![
        (
            REC,
            RecordType::A,
            vec!["192.0.2.1".into(), "192.0.2.2".into()],
        ),
        (REC, RecordType::AAAA, vec!["2001:db8::1".into()]),
        (
            "*.wild.example.org",
            RecordType::A,
            vec!["192.0.2.3".into()],
        ),
        (
            ZONE,
            RecordType::MX,
            vec!["10 mx1.example.org.".into(), "20 mx2.example.net.".into()],
        ),
        (
            ZONE,
            RecordType::CAA,
            vec![
                "0 issue \"letsencrypt.org\"".into(),
                "0 iodef \"mailto:a@example.org\"".into(),
            ],
        ),
        (
            "alias.example.org",
            RecordType::CNAME,
            vec!["target.example.net.".into()],
        ),
        (
            "sub.example.org",
            RecordType::NS,
            vec!["ns1.example.net.".into(), "ns2.example.net.".into()],
        ),
        (
            "_sip._tcp.example.org",
            RecordType::SRV,
            vec!["10 60 5060 sip.example.org.".into()],
        ),
        (
            "_25._tcp.example.org",
            RecordType::TLSA,
            vec!["3 1 1 0a1b2c".into()],
        ),
        (
            "txt.example.org",
            RecordType::TXT,
            vec!["\"v=spf1 -all\"".into(), long.as_str().to_owned()],
        ),
    ];
    for (owner, rtype, texts) in &cases {
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        let set = rrset(owner, *rtype, Some(300), &texts);
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{owner} {rtype}"
        );
        let addition = &last_change(&mock)["additions"][0];
        assert_eq!(addition["name"], dn(owner).as_str(), "{owner} {rtype}");
        assert_eq!(addition["ttl"], 300);
        let sent: Vec<&str> = addition["rrdatas"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let canonical: Vec<String> = set
            .records()
            .iter()
            .map(|r| r.as_str().to_owned())
            .collect();
        assert_eq!(sent, canonical, "{owner} {rtype}");
        let read = client
            .get_rrset(&zone(), &dn(owner), *rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, set, "{owner} {rtype}");
        let before = writes(&mock);
        assert_eq!(
            client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged,
            "{owner} {rtype}"
        );
        assert_eq!(writes(&mock), before);
    }
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
    for (owner, rtype, texts) in &cases {
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        let set = rrset(owner, *rtype, Some(300), &texts);
        assert!(listing.rrsets.contains(&set), "{owner} {rtype}");
    }
    // The apex NS and SOA of the zone are listed too.
    assert!(
        listing
            .rrsets
            .iter()
            .any(|s| s.name() == &zone() && s.rtype() == RecordType::SOA)
    );
    for (owner, rtype, texts) in &cases {
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        let set = rrset(owner, *rtype, Some(300), &texts);
        assert_eq!(
            client
                .delete_rrset(&zone(), &dn(owner), *rtype, Expect::Matches(&set))
                .await
                .unwrap(),
            DeleteOutcome::Deleted,
            "{owner} {rtype}"
        );
    }
    assert!(user_rrsets(&mock).is_empty());
}

/// A value the client cannot send is refused after the read and before any change: escapes,
/// and TXT over 1000 characters. A value the rrset holds already is written back as read, so a
/// foreign value of that kind does not block a change next to it.
#[tokio::test]
async fn google_cloud_escapes_and_long_txt_are_not_sent() {
    let (mock, client) = setup().await;
    for set in [
        RrSet::new(
            dn(REC),
            RecordType::TXT,
            None,
            [Txt::new("say \"hi\"").unwrap().to_data().unwrap()],
        )
        .unwrap(),
        RrSet::new(
            dn(REC),
            RecordType::TXT,
            None,
            [Txt::new("x".repeat(1000)).unwrap().to_data().unwrap()],
        )
        .unwrap(),
        rrset(REC, RecordType::CAA, None, &["0 issue \"a\\\\b\""]),
    ] {
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);
    mock.control()
        .insert_rrset(ZONE, REC, "TXT", 60, &["\"say \\\"hi\\\"\""]);
    let held = client
        .get_rrset(&zone(), &dn(REC), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    let mut records: Vec<RecordData> = held.records().to_vec();
    records.push(Txt::new("next").unwrap().to_data().unwrap());
    let next = RrSet::new(dn(REC), RecordType::TXT, None, records).unwrap();
    assert_eq!(
        client.set_rrset(&zone(), &next, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        stored(&mock, REC, "TXT"),
        ["\"say \\\"hi\\\"\"", "\"next\""]
    );
}

#[tokio::test]
async fn google_cloud_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(ZONE, REC, "A", 600, &["192.0.2.1"]);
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

/// `Expect::Any` replaces the data; the change repeats the rrset exactly as read in its
/// deletion and keeps every other member in its addition, the TTL unless one is requested; a
/// new rrset gets the configured TTL.
#[tokio::test]
async fn google_cloud_set_replaces_and_keeps_the_rest() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(ZONE, REC, "A", 600, &["192.0.2.1", "192.0.2.2"]);
    let wanted = rrset(REC, RecordType::A, None, &["192.0.2.2", "192.0.2.9"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let body = last_change(&mock);
    let read = json!({
        "kind": "dns#resourceRecordSet",
        "name": "rec.example.org.",
        "type": "A",
        "ttl": 600,
        "rrdatas": ["192.0.2.1", "192.0.2.2"]
    });
    assert_eq!(body["deletions"], json!([read]));
    assert_eq!(
        body["additions"],
        json!([{
            "kind": "dns#resourceRecordSet",
            "name": "rec.example.org.",
            "type": "A",
            "ttl": 600,
            "rrdatas": ["192.0.2.2", "192.0.2.9"]
        }])
    );
    assert_eq!(control.rrset(ZONE, REC, "A").unwrap().ttl, Some(600));

    // A requested TTL is applied.
    let retuned = rrset(REC, RecordType::A, Some(120), &["192.0.2.2", "192.0.2.9"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &retuned, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(last_change(&mock)["additions"][0]["ttl"], json!(120));

    // A new rrset without a TTL gets the configured one.
    let fresh = rrset("fresh.example.org", RecordType::A, None, &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &fresh, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    assert_eq!(
        last_change(&mock),
        json!({
            "additions": [{"name": "fresh.example.org.", "type": "A", "ttl": 120, "rrdatas": ["192.0.2.1"]}],
            "deletions": []
        })
    );

    // A member the client does not know is written back unchanged: the answer is served by a
    // fault, so the mock's own schema check refuses the change, and the request shows it.
    mock.faults().push(Fault::on("GET", RRSETS).respond(
        200,
        r#"{"rrsets":[{"kind":"dns#resourceRecordSet","name":"rec.example.org.","type":"A","ttl":120,"rrdatas":["192.0.2.2","192.0.2.9"],"healthCheck":"x"}]}"#,
    ));
    let before = writes(&mock);
    // The change with the unknown member is refused; the new read finds the rrset as the mock
    // holds it (without the member), so the layer runs once more and replaces it.
    assert_eq!(
        client
            .set_rrset(
                &zone(),
                &rrset(REC, RecordType::A, None, &["192.0.2.7"]),
                Expect::Any,
            )
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(writes(&mock), before + 2);
    let body = mock.log().matching(Some("POST"), CHANGES)[before]
        .body_json()
        .unwrap();
    assert_eq!(body["additions"][0]["healthCheck"], "x");
    assert_eq!(body["deletions"][0]["healthCheck"], "x");
}

/// `delete_rrset` with each expectation: a deletion only, `NotPresent` without a change, and
/// `Absent` refused before any request.
#[tokio::test]
async fn google_cloud_delete_rrset_expectations() {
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
        last_change(&mock),
        json!({
            "additions": [],
            "deletions": [{
                "kind": "dns#resourceRecordSet",
                "name": "rec.example.org.", "type": "A", "ttl": 300, "rrdatas": ["192.0.2.1"]
            }]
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
}

/// SOA is read-only and the apex NS rrset belongs to the provider: writes are refused before any
/// request; reading them works, and a delegation below the apex is ordinary data.
#[tokio::test]
async fn google_cloud_protected_sets_send_nothing() {
    let (mock, client) = setup().await;
    let soa = client
        .get_rrset(&zone(), &zone(), RecordType::SOA)
        .await
        .unwrap()
        .unwrap();
    let apex_ns = rrset(ZONE, RecordType::NS, None, &["ns.example.com."]);
    let requests = mock.log().len();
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
        // `Unsupported` since 0.5 (design section 3.4), `InvalidInput` before.
        (
            client
                .set_rrset(&zone(), &apex_ns, Expect::Any)
                .await
                .unwrap_err(),
            ErrorKind::Unsupported,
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
    assert_eq!(mock.log().len(), requests);
    let read = client
        .get_rrset(&zone(), &zone(), RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records().len(), 4);
}

/// The listing: every rrset of every type, all pages; what the model cannot hold is skipped
/// with a reason, and one `WARN` event per listing says how many.
#[tokio::test(flavor = "current_thread")]
async fn google_cloud_listing_reports_skipped_sets() {
    let (capture, _guard) = LogCapture::install();
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_rrset_page_size(2);
    control.insert_rrset(ZONE, REC, "A", 600, &["192.0.2.1"]);
    control.insert_rrset(ZONE, REC, "TXT", 600, &["\"v=spf1 -all\""]);
    control.insert_rrset(ZONE, "odd.example.org", "A", 600, &["not-an-address"]);
    control.insert_rrset(ZONE, "mx.example.org", "MX", 600, &["10 mail"]);
    control.insert_rrset(ZONE, "w.example.org", "WIZARD", 600, &["magic"]);
    control.insert_rrset(ZONE, "ptr.example.org", "PTR", 600, &["host.example.net."]);
    let long_label = format!("{}.example.org", "x".repeat(64));
    control.insert_rrset(ZONE, &long_label, "A", 600, &["192.0.2.1"]);
    control.insert_rrset(
        ZONE,
        "c.example.org",
        "CNAME",
        600,
        &["a.example.net.", "b.example.net."],
    );
    control.insert_rrset(ZONE, "geo.example.org", "A", 600, &[]);
    control.edit_rrset(ZONE, "geo.example.org", "A", |set| {
        set.routing_policy = Some(json!({"wrr": {"items": []}}));
    });

    let listing = client.list_rrsets(&zone()).await.unwrap();
    let sets: Vec<(String, RecordType)> = listing
        .rrsets
        .iter()
        .map(|s| (s.name().to_string(), s.rtype()))
        .collect();
    assert_eq!(
        sets,
        [
            ("example.org.".to_owned(), RecordType::NS),
            ("example.org.".to_owned(), RecordType::SOA),
            ("mx.example.org.".to_owned(), RecordType::MX),
            ("odd.example.org.".to_owned(), RecordType::A),
            ("ptr.example.org.".to_owned(), RecordType::PTR),
            ("rec.example.org.".to_owned(), RecordType::A),
            ("rec.example.org.".to_owned(), RecordType::TXT),
        ]
    );
    let odd = &listing.rrsets[3];
    assert!(!odd.records()[0].is_canonical());
    // A name inside a value without the trailing dot is not guessed.
    assert!(!listing.rrsets[2].records()[0].is_canonical());
    // A type outside `record_types` is listed, canonical where it parses.
    assert!(listing.rrsets[4].records()[0].is_canonical());
    let mut skipped: Vec<(String, String, SkipReason)> = listing
        .skipped
        .iter()
        .map(|s| (s.name.to_string(), s.type_name.clone(), s.reason))
        .collect();
    skipped.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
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
                "geo.example.org.".to_owned(),
                "A".to_owned(),
                SkipReason::NotPlainRecords
            ),
            (
                "w.example.org.".to_owned(),
                "WIZARD".to_owned(),
                SkipReason::UnknownType
            ),
        ]
    );
    let warnings: Vec<_> = capture
        .entries()
        .into_iter()
        .filter(|e| e.target == "zonewright::rrsets" && e.level == tracing::Level::WARN)
        .collect();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(warnings[0].field("skipped"), Some("4"));
    assert_eq!(warnings[0].field("provider"), Some("google_cloud"));
    let lists = mock.log().matching(Some("GET"), RRSETS);
    assert_eq!(lists.len(), 6, "every page of 11 rrsets");
    assert_eq!(lists[0].query, None, "no page size is sent");
}

/// A listing that cannot be read whole is an error, never a shorter result; an empty page with
/// a token is followed; a page without `rrsets` is empty.
#[tokio::test]
async fn google_cloud_listing_pages_oddly() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", RRSETS).respond(200, r#"{"rrsets":[],"nextPageToken":"0"}"#));
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets.len(), 2, "the apex NS and SOA");
    mock.faults().push(
        Fault::on("GET", RRSETS)
            .always()
            .respond(200, r#"{"nextPageToken":"same"}"#),
    );
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults().clear();
    mock.faults()
        .push(Fault::on("GET", RRSETS).respond(200, r#"{"rrsets":[{"name":"#));
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults().push(
        Fault::on("GET", RRSETS).respond(200, r#"{"kind":"dns#resourceRecordSetsListResponse"}"#),
    );
    assert!(client.list_rrsets(&zone()).await.unwrap().rrsets.is_empty());
    // A read of one name and type answered with another name, or with two rrsets.
    for body in [
        r#"{"rrsets":[{"name":"other.example.org.","type":"A","ttl":60,"rrdatas":["192.0.2.1"]}]}"#,
        r#"{"rrsets":[{"name":"rec.example.org.","type":"A","ttl":60,"rrdatas":["192.0.2.1"]},{"name":"rec.example.org.","type":"A","ttl":60,"rrdatas":["192.0.2.2"]}]}"#,
    ] {
        mock.faults()
            .push(Fault::on("GET", RRSETS).respond(200, body));
        let e = client
            .get_rrset(&zone(), &dn(REC), RecordType::A)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
    }
}

#[tokio::test]
async fn google_cloud_record_concurrent_change_is_conflict() {
    for status in [412u16, 400, 409, 404] {
        let (mock, client) = setup().await;
        let control = mock.control();
        control.set_precondition_status(status);
        control.set_addition_of_existing(AdditionOfExisting::Refuse(status));
        control.insert_rrset(ZONE, REC, "A", 60, &["192.0.2.1"]);
        let foreign_change = |data: &'static [&'static str]| {
            let hook = control.clone();
            Fault::on("POST", CHANGES).run(move || hook.insert_rrset(ZONE, REC, "A", 60, data))
        };

        // `Any`: refused once, read again, replaced.
        mock.faults().push(foreign_change(&["198.51.100.1"]));
        let wanted = rrset(REC, RecordType::A, None, &["192.0.2.9"]);
        let before = writes(&mock);
        assert_eq!(
            client
                .set_rrset(&zone(), &wanted, Expect::Any)
                .await
                .unwrap(),
            SetOutcome::Replaced,
            "{status}"
        );
        assert_eq!(writes(&mock), before + 2, "{status}");
        assert_eq!(stored(&mock, REC, "A"), ["192.0.2.9"], "{status}");
        assert_eq!(
            last_change(&mock)["deletions"][0]["rrdatas"],
            json!(["198.51.100.1"]),
            "{status}: the re-run is conditional on the new state"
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
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{status}: {e:?}");
        assert_eq!(stored(&mock, REC, "A"), ["198.51.100.2"], "{status}");

        // Two changes in a row: `Conflict`, nothing of ours written.
        let hook = control.clone();
        let n = Arc::new(std::sync::atomic::AtomicU32::new(0));
        mock.faults()
            .push(Fault::on("POST", CHANGES).times(2).run(move || {
                let i = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                hook.insert_rrset(
                    ZONE,
                    REC,
                    "A",
                    60,
                    &[["198.51.100.3", "198.51.100.4"][i as usize]],
                );
            }));
        let before = writes(&mock);
        let e = client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Conflict, "{status}: {e:?}");
        assert_eq!(writes(&mock), before + 2, "{status}");
        assert_eq!(stored(&mock, REC, "A"), ["198.51.100.4"], "{status}");

        // `Absent`, and the rrset is created by someone else after the read.
        let other = "other.example.org";
        let hook = control.clone();
        mock.faults().push(Fault::on("POST", CHANGES).run(move || {
            hook.insert_rrset(ZONE, other, "A", 60, &["198.51.100.5"]);
        }));
        let e = client
            .set_rrset(
                &zone(),
                &rrset(other, RecordType::A, None, &["192.0.2.1"]),
                Expect::Absent,
            )
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{status}: {e:?}");
        assert_eq!(stored(&mock, other, "A"), ["198.51.100.5"], "{status}");

        // A delete under `Matches` meets a change: the changed rrset stays.
        let seen = client
            .get_rrset(&zone(), &dn(other), RecordType::A)
            .await
            .unwrap()
            .unwrap();
        let hook = control.clone();
        mock.faults().push(Fault::on("POST", CHANGES).run(move || {
            hook.insert_rrset(ZONE, other, "A", 60, &["198.51.100.6"]);
        }));
        let e = client
            .delete_rrset(&zone(), &dn(other), RecordType::A, Expect::Matches(&seen))
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{status}: {e:?}");
        assert_eq!(stored(&mock, other, "A"), ["198.51.100.6"], "{status}");

        // A delete whose rrset someone else deleted first is done.
        let hook = control.clone();
        mock.faults().push(Fault::on("POST", CHANGES).run(move || {
            hook.delete_rrset(ZONE, other, "A");
        }));
        assert_eq!(
            client
                .delete_rrset(&zone(), &dn(other), RecordType::A, Expect::Any)
                .await
                .unwrap(),
            DeleteOutcome::Deleted,
            "{status}"
        );
    }
}

/// Every record-level change is sent exactly once: a 502, a 429, a 413 and a 401 each end the
/// operation with nothing changed, and the repeat converges.
#[tokio::test]
async fn google_cloud_record_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let a = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    let b = rrset(REC, RecordType::A, None, &["192.0.2.2"]);
    for status in [502u16, 429, 413, 401] {
        for step in ["create", "replace", "delete"] {
            if step != "create" {
                client.set_rrset(&zone(), &a, Expect::Any).await.unwrap();
            }
            let fault = Fault::on("POST", CHANGES);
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
                429 | 413 => ErrorKind::RateLimited,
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
            assert!(user_rrsets(&mock).is_empty(), "{status} {step}");
        }
    }
}

/// The zone is recreated under a new ID: the read and the listing look it up again, and a
/// change that meets the stale ID runs once more.
#[tokio::test]
async fn google_cloud_record_stale_zone_id() {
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
    assert!(listing.rrsets.contains(&a));
    let hook = control.clone();
    mock.faults().push(Fault::on("POST", CHANGES).run(move || {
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

// ---- SOA (design section 3.10) -----------------------------------------------------------------

/// The SOA rrdata Cloud DNS gives a new zone in the mock.
const SEED_SOA: &str =
    "ns-cloud-a1.googledomains.test. cloud-dns-hostmaster.google.test. 1 21600 3600 259200 300";

/// The SOA fields of [`SEED_SOA`] with its TTL, 21600.
fn seed_soa() -> SoaFields {
    let data = RecordData::parse(RecordType::SOA, SEED_SOA).unwrap();
    SoaFields::of(
        &Soa::from_data(&data).unwrap(),
        Some(RrsetTtl::from_secs(21_600).unwrap()),
    )
}

/// The SOA rrset the mock holds for the zone: its TTL and its rrdatas.
fn mock_soa(mock: &GoogleCloudMock) -> (Option<i64>, Vec<String>) {
    let set = mock.control().rrset(ZONE, ZONE, "SOA").unwrap();
    (set.ttl, set.rrdatas)
}

/// `get_soa` reports the seven fields and the TTL of the SOA rrset with a read of that rrset;
/// a zone without one, or with one the client cannot read, is `Protocol`.
#[tokio::test]
async fn google_cloud_get_soa() {
    let (mock, client) = setup().await;
    assert_eq!(client.get_soa(&zone()).await.unwrap(), seed_soa());
    let reads = mock.log().matching(Some("GET"), RRSETS);
    assert_eq!(reads.len(), 1);
    let query = reads[0].query.clone().unwrap_or_default();
    assert!(query.contains("type=SOA"), "{query}");
    assert_eq!(writes(&mock), 0);

    mock.control()
        .insert_rrset(ZONE, ZONE, "SOA", 21_600, &["not an soa"]);
    let e = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.control().delete_rrset(ZONE, ZONE, "SOA");
    let e = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// Each offered field is changed by one change that deletes the SOA rrset as read and adds the
/// new one; the other fields and the serial as read are written back; a repeat is `Unchanged`
/// without a write; a change of the rrset by another writer after the read is run again.
#[tokio::test]
async fn google_cloud_update_soa_fields() {
    let (mock, client) = setup().await;
    let caps = ProviderId::GoogleCloud.meta().capabilities;
    let updates = [
        (
            SoaField::Rname,
            SoaFields {
                rname: Some(TargetName::parse("dns-admin.example.org.").unwrap()),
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
                refresh: Some(7200),
                ..SoaFields::default()
            },
        ),
        (
            SoaField::Retry,
            SoaFields {
                retry: Some(600),
                ..SoaFields::default()
            },
        ),
        (
            SoaField::Expire,
            SoaFields {
                expire: Some(604_800),
                ..SoaFields::default()
            },
        ),
        (
            SoaField::Minimum,
            SoaFields {
                minimum: Some(60),
                ..SoaFields::default()
            },
        ),
        (
            SoaField::Ttl,
            SoaFields {
                ttl: Some(RrsetTtl::from_secs(300).unwrap()),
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
        let (old_ttl, old_rrdatas) = mock_soa(&mock);
        let before = writes(&mock);
        assert_eq!(
            client.update_soa(&zone(), update).await.unwrap(),
            SetOutcome::Replaced,
            "{field}"
        );
        assert_eq!(writes(&mock), before + 1, "{field}");
        let change = last_change(&mock);
        assert_eq!(
            change["deletions"][0]["rrdatas"],
            json!(old_rrdatas),
            "{field}"
        );
        assert_eq!(change["deletions"][0]["ttl"], json!(old_ttl), "{field}");
        let (new_ttl, new_rrdatas) = mock_soa(&mock);
        assert_eq!(
            change["additions"][0]["rrdatas"],
            json!(new_rrdatas),
            "{field}"
        );
        assert_eq!(change["additions"][0]["ttl"], json!(new_ttl), "{field}");
        assert_eq!(change["additions"][0]["type"], "SOA");
        assert_eq!(change["additions"][0]["name"], "example.org.");
        expected = SoaFields {
            mname: expected.mname,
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
            Some(300),
            vec![
                "ns-cloud-a1.googledomains.test. dns-admin.example.org. 2026120901 7200 600 \
                 604800 60"
                    .to_owned()
            ]
        )
    );
    // Another writer changes the SOA between the read and the write: the deletion no longer
    // matches, and the update runs once more from a fresh read.
    let control = mock.control().clone();
    mock.faults().push(Fault::on("POST", CHANGES).run(move || {
        control.edit_rrset(ZONE, ZONE, "SOA", |set| {
            set.rrdatas = vec![
                "ns-cloud-a1.googledomains.test. other.example.org. 2026120902 7200 600 604800 \
                 60"
                .to_owned(),
            ];
        });
    }));
    let retry = SoaFields {
        retry: Some(1200),
        ..SoaFields::default()
    };
    assert_eq!(
        client.update_soa(&zone(), &retry).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        mock_soa(&mock).1,
        ["ns-cloud-a1.googledomains.test. other.example.org. 2026120902 7200 1200 604800 60"]
    );
}

/// What `update_soa` refuses: MNAME (`Unsupported`, part `SoaField(Mname)`), an empty update,
/// the provider's default as the TTL and an RNAME that needs an escape before any request; a
/// serial that does not follow the one read after the read, with nothing written.
#[tokio::test]
async fn google_cloud_update_soa_refusals() {
    let (mock, client) = setup().await;
    let mname = SoaFields {
        mname: Some(TargetName::parse("ns.example.net.").unwrap()),
        ..SoaFields::default()
    };
    let e = client.update_soa(&zone(), &mname).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
    assert_eq!(
        e.unsupported_part(),
        Some(OperationPart::SoaField(SoaField::Mname))
    );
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
                rname: Some(TargetName::parse("first\\.last.example.org.").unwrap()),
                ..SoaFields::default()
            },
        ),
    ] {
        let e = client.update_soa(&zone(), &update).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{what}: {e:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
    let smaller = SoaFields {
        serial: Some(0),
        ..SoaFields::default()
    };
    let e = client.update_soa(&zone(), &smaller).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    let equal = SoaFields {
        serial: Some(1),
        ..SoaFields::default()
    };
    assert_eq!(
        client.update_soa(&zone(), &equal).await.unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), 0);
    assert_eq!(mock_soa(&mock).1, [SEED_SOA]);
}

/// A change the provider answers as done while the SOA keeps its old value is found by the
/// read after the write: `Rejected`, which may have been applied.
#[tokio::test]
async fn google_cloud_update_soa_read_back() {
    let (mock, client) = setup().await;
    mock.faults().push(
        Fault::on("POST", CHANGES).respond(
            200,
            json!({
                "kind": "dns#change",
                "id": "77",
                "status": "done",
                "startTime": "2026-01-01T00:00:00.000Z",
                "additions": [],
                "deletions": [],
            })
            .to_string(),
        ),
    );
    let update = SoaFields {
        minimum: Some(60),
        ..SoaFields::default()
    };
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(writes(&mock), 1);
    assert_eq!(mock_soa(&mock).1, [SEED_SOA]);
}

/// The steps of the apex test against the mock (`common::apex::twin`), and the restore of the
/// live test after a body that stopped half-way.
#[tokio::test]
async fn google_cloud_apex_steps_hold_against_the_mock() {
    let (mock, client) = setup().await;
    let log = mock.log().clone();
    common::apex::twin(&client, &zone(), move || log.len()).await;
}

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------
//
// The five live tests of `TESTING_PROVIDERS.md` (section 4). The probe of the change semantics
// themselves, which calls `changes.create` with conditions the public operations never send, is
// `live_google_cloud_change_semantics` in `src/providers/google_cloud/live.rs`.

/// The connection check and the listings; writes nothing (`common::live::read_only`).
///
/// Requests: the token, the managed zone lookup, the zone listing and the rrset listing, one per
/// page. No name-server question. Expected duration: a few seconds (an estimate: no run
/// exists). Leaves nothing behind. Not applicable: nothing. Not covered: a listing of more than
/// one page where the zone holds fewer rrsets than a page (probe P5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_google_cloud_read_only() {
    common::live::read_only(ProviderId::GoogleCloud).await;
}

/// The apex test in the throwaway zone the maintainer names in
/// `ZONEWRIGHT_LIVE_GOOGLE_CLOUD_APEX_ZONE` (`common::live::apex`): refused when it equals,
/// contains or lies within the zone of the series, or when the public DNS delegates it; the steps
/// of `common::apex::apex_steps`; everything they changed put back afterwards, also when the body
/// failed. The SOA fields RNAME, the serial, REFRESH, RETRY, EXPIRE, MINIMUM and the TTL, each one
/// change that deletes the SOA as read and adds the new one; the apex NS rrset is not written (NOT
/// APPLICABLE). No run exists: about 35 requests, under a few minutes (an estimate).
///
/// After a rate refusal nothing more is sent, the cleanup included (`TESTING_PROVIDERS.md`, section
/// 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_google_cloud_apex() {
    common::live::apex(ProviderId::GoogleCloud).await;
}

/// A zone the account does not hold, an AAAA and an NS set, and an A set with each bound of the
/// TTL the client accepts, 1 and 2147483647 (`common::live::probes`); the second checks the
/// assumption of `config.rs` that the API accepts every positive int32, whose lower end every set
/// of `live_google_cloud_assumptions` carries.
///
/// Writes `v6` AAAA, `sub` NS, `ttl-min` A and `ttl-max` A below `<prefix>-<16 hex digits>`, and
/// deletes them by name and type afterwards. Requests: about 20, each change polled until done.
/// No name-server question (section 4, rule 7). Expected duration: under a minute (an estimate:
/// no run exists). Leaves nothing behind. Not applicable: nothing. Not covered: a TTL the API
/// refuses that the client accepts, unless the run meets one (it is then printed, not failed).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_google_cloud_probes() {
    common::live::probes(ProviderId::GoogleCloud).await;
}

/// Two TXT values at one generated name `_zw-live-<16 hex digits>` below the zone the maintainer
/// names, through the value operations: `Created`, `Appended`, `AlreadyPresent`, then `Removed`,
/// `NotPresent` and `RrsetDeleted`. After the adds and after the removals every authoritative
/// name server is asked for the exact set (`common::live::dns`, `Dns::Exact`; two waits of up to
/// 180 s, the provider's `default_propagation_timeout`).
///
/// The values are plain (the client's TXT value operations take plain values only) and the set
/// gets the smallest TTL the client accepts, 1 (`TESTING_PROVIDERS.md`, section 5, item 8: the
/// set changes and is removed). Requests: about 15, each change polled until done.
/// Expected duration: under a minute when the servers serve a change within seconds, at most
/// about seven minutes (an estimate: no run exists). Leaves nothing behind: afterwards the two
/// values are removed with the value operations, also when the body failed. Not applicable:
/// nothing. Not covered: nothing.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_google_cloud_add_and_remove() {
    const TEST: &str = "add_and_remove";
    let (client, zone) = common::live::client(ProviderId::GoogleCloud);
    let tag = common::live::random_u64();
    let name = zone.prepend(&format!("_zw-live-{tag:016x}")).unwrap();
    let values = [
        txt(&format!("zw-live-{tag:016x}-a")),
        txt(&format!("zw-live-{tag:016x}-b")),
    ];
    common::live::announce(TEST, &[&name]);

    let body = {
        let (client, zone, name, values) =
            (client.clone(), zone.clone(), name.clone(), values.clone());
        tokio::spawn(async move {
            let report = client.check([&zone]).await.unwrap();
            assert!(report.credentials_verified, "{report:?}");
            assert!(report.zones[0].found, "{report:?}");
            // The smallest TTL the client accepts: the set changes and is removed
            // (`TESTING_PROVIDERS.md`, section 5, item 8).
            let ttl = common::live::smallest_ttl(ProviderId::GoogleCloud);
            // A write of unknown outcome is settled by a read (`common::live::settle`).
            let add = |index: usize, applied: AddOutcome| {
                let value = &values[index];
                common::live::settle_value(
                    TEST,
                    "add",
                    &client,
                    &zone,
                    &name,
                    value,
                    true,
                    applied,
                    || client.add_txt_value(&zone, &name, value, ttl),
                )
            };
            let remove = |index: usize, applied: RemoveOutcome| {
                let value = &values[index];
                common::live::settle_value(
                    TEST,
                    "removal",
                    &client,
                    &zone,
                    &name,
                    value,
                    false,
                    applied,
                    || client.remove_txt_value(&zone, &name, value),
                )
            };
            assert_eq!(
                add(0, AddOutcome::Created).await.unwrap(),
                AddOutcome::Created
            );
            assert_eq!(
                add(1, AddOutcome::Appended).await.unwrap(),
                AddOutcome::Appended
            );
            assert_eq!(
                add(1, AddOutcome::AlreadyPresent).await.unwrap(),
                AddOutcome::AlreadyPresent
            );
            // What the API accepted is what the zone's name servers serve.
            common::live::dns(
                ProviderId::GoogleCloud,
                &zone,
                &name,
                RecordType::TXT,
                Dns::Exact(values.iter().map(|v| v.to_data().unwrap()).collect()),
            )
            .await;
            assert_eq!(
                remove(0, RemoveOutcome::Removed).await.unwrap(),
                RemoveOutcome::Removed
            );
            assert_eq!(
                remove(0, RemoveOutcome::NotPresent).await.unwrap(),
                RemoveOutcome::NotPresent
            );
            assert_eq!(
                remove(1, RemoveOutcome::RrsetDeleted).await.unwrap(),
                RemoveOutcome::RrsetDeleted
            );
            common::live::dns(
                ProviderId::GoogleCloud,
                &zone,
                &name,
                RecordType::TXT,
                Dns::Exact(Vec::new()),
            )
            .await;
        })
    };
    let outcome = common::live::body_ended(TEST, &[&name], body.await);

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
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// A record-level round trip of one A set at one generated name `zw-live-<16 hex digits>` below
/// the zone the maintainer names: created with the TTL 1 (the smallest the client accepts) and
/// two addresses under `Expect::Absent`, read back equal with its TTL, found in the listing;
/// replaced under `Expect::Matches` by a set that keeps one address and loses the other (written
/// without a TTL, so it keeps 1); written again with no write request (`Unchanged`); its TTL alone
/// changed to 60, read back with the same addresses; deleted under `Expect::Matches`, and a read
/// at once afterwards finds nothing.
///
/// The name servers are asked for the exact set (`common::live::dns`, `Dns::Exact`) after the
/// create, after the replacement and the change of the TTL, and after the delete: three waits of
/// up to 180 s each. Requests: about 20, each change polled until done. Expected duration: under
/// a minute when the servers serve a change within seconds, at most about ten minutes (an
/// estimate: no run exists). Leaves nothing behind: afterwards the A set at the name, which
/// nothing but this test wrote, is deleted, also when the body failed. Not applicable: nothing.
/// Not covered: nothing.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
// The output of a live run is its record.
#[allow(clippy::print_stderr)]
async fn live_google_cloud_record_round_trip() {
    const TEST: &str = "record_round_trip";
    let (client, zone) = common::live::client(ProviderId::GoogleCloud);
    let tag = common::live::random_u64();
    let name = zone.prepend(&format!("zw-live-{tag:016x}")).unwrap();
    let set = |ttl: Option<u32>, texts: &[&str]| {
        RrSet::new(
            name.clone(),
            RecordType::A,
            ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
            texts.iter().map(|t| rd(RecordType::A, t)),
        )
        .unwrap()
    };
    let first = set(Some(PLAN_TTL), &["192.0.2.1", "192.0.2.2"]);
    let second = set(None, &["192.0.2.2", "192.0.2.3"]);
    // A replacement without a TTL keeps the set's (`records.rs`, `WholeSet::write`).
    let second_read = set(Some(PLAN_TTL), &["192.0.2.2", "192.0.2.3"]);
    let third = set(Some(PLAN_RAISED_TTL), &["192.0.2.2", "192.0.2.3"]);
    common::live::announce(TEST, &[&name]);

    let body = {
        let (client, zone, name) = (client.clone(), zone.clone(), name.clone());
        tokio::spawn(async move {
            let requests = Requests::Live;
            let served = |records: &[RecordData]| {
                common::live::dns(
                    ProviderId::GoogleCloud,
                    &zone,
                    &name,
                    RecordType::A,
                    Dns::Exact(records.to_vec()),
                )
            };
            // A write of unknown outcome is settled by a read (`common::live::settle`).
            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "create",
                    &client,
                    &zone,
                    &first,
                    SetOutcome::Created,
                    || client.set_rrset(&zone, &first, Expect::Absent),
                )
                .await
                .unwrap(),
                SetOutcome::Created
            );
            let read = client.get_rrset(&zone, &name, RecordType::A).await.unwrap();
            eprintln!("live: {TEST}: read back as {read:?}");
            assert_eq!(read.as_ref(), Some(&first));
            let listing = client.list_rrsets(&zone).await.unwrap();
            assert!(listing.rrsets.contains(&first), "not listed as written");
            served(first.records()).await;
            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "replacement",
                    &client,
                    &zone,
                    &second,
                    SetOutcome::Replaced,
                    || client.set_rrset(&zone, &second, Expect::Matches(&first)),
                )
                .await
                .unwrap(),
                SetOutcome::Replaced
            );
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                Some(second_read.clone())
            );
            let mark = requests.mark();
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
            eprintln!("live: {TEST}: the repeat sent {}", requests.sent(mark));
            assert!(!requests.wrote(mark), "the unchanged repeat wrote");
            assert_eq!(
                common::live::settle(
                    TEST,
                    "change of the TTL",
                    &client,
                    &zone,
                    &name,
                    RecordType::A,
                    |read: Option<&RrSet>| read == Some(&third),
                    SetOutcome::Replaced,
                    || client.set_rrset(&zone, &third, Expect::Any),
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
                    || client.delete_rrset(&zone, &name, RecordType::A, Expect::Matches(&third)),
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
    };
    let outcome = body.await;

    // Cleanup: the A set at the generated name, which nothing but this test wrote.
    let outcome = common::live::body_ended(TEST, &[&name], outcome);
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
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// What a request path calls, without the identifiers in it (project, managed zone, change):
/// `token`, `zones` (the managed zone listing), `zone` (one managed zone), `rrsets` (the rrset
/// listing), `changes` (`changes.create`, the only write) or `change` (`changes.get`, a look at
/// a pending change).
fn live_call(path: &str) -> String {
    let call = if path.ends_with("/token") {
        "token"
    } else if path.contains("/changes/") {
        "change"
    } else if path.ends_with("/changes") {
        "changes"
    } else if path.ends_with("/rrsets") {
        "rrsets"
    } else if path.contains("/managedZones/") {
        "zone"
    } else {
        "zones"
    };
    call.to_owned()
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
    /// `changes.create` (a `POST` alone is no write: the token request is a `POST` too).
    fn wrote(&self, mark: usize) -> bool {
        self.count(mark, "changes") > 0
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
            ProviderId::GoogleCloud,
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
    /// Name-server waits that may fail before the rest are not asked: each failed one waits for
    /// the whole propagation timeout (`TESTING_PROVIDERS.md`, section 5, item 10).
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
    /// server answers with a referral: printed as not applicable. After two failed waits the
    /// rest are printed as not asked.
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
                "live: assumptions: NOT APPLICABLE: the name servers' answer for {name} NS \
                 {when}: a delegation is answered with a referral; read through the API only"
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
            eprintln!(
                "live: dns: NOT ASKED for {name} {rtype} {when} (two waits of this test failed)"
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

/// The TTL every set of the assumptions that will change is written with: the smallest the
/// client accepts (`TtlSupport::PerRrset { min: 1, .. }`), see the documentation of
/// `live_google_cloud_assumptions`.
const PLAN_TTL: u32 = 1;
/// The TTL the changes of the TTL alone ask for.
const PLAN_RAISED_TTL: u32 = 60;
/// The client's `ttl` setting when the settings state none (`config.rs`, `DEFAULT_TTL`).
const SETTING_TTL_DEFAULT: u32 = 120;

/// The TTL a new rrset gets when the caller states none: the `ttl` of `settings`, or 120.
fn setting_ttl(settings: &str) -> RrsetTtl {
    let settings: Value = serde_json::from_str(settings).unwrap();
    let secs = settings.get("ttl").map_or(SETTING_TTL_DEFAULT, |ttl| {
        u32::try_from(ttl.as_u64().expect("a numeric ttl")).unwrap()
    });
    RrsetTtl::from_secs(secs).unwrap()
}

/// `settings` with the managed zone of `zone` configured as one that does not exist
/// (`zw-live-missing-<tag>`), for the check of the assumption of `api.rs` that
/// `managedZones.get` answers such a zone with 404.
fn with_missing_managed_zone(settings: &str, zone: &DomainName, tag: &str) -> String {
    let mut settings: Value = serde_json::from_str(settings).unwrap();
    settings["managed_zones"] = json!({ zone.as_str(): format!("zw-live-missing-{tag}") });
    settings.to_string()
}

/// A set of the assumptions.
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

/// What `live_google_cloud_assumptions` and its twin write, under one generated label
/// `<prefix>-<16 hex digits>` and a second one for the experiment.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    base: DomainName,
    tag: String,
    host: DomainName,
    txt_name: DomainName,
    /// The name of the value operations of item 8.
    value_name: DomainName,
    /// Two clients add the same value here at once (item 8).
    race_name: DomainName,
    /// Two clients add different values here at once (item 10).
    race_values_name: DomainName,
    /// Two clients create an A set here at once (item 10).
    race_set_name: DomainName,
    /// The refusals of item 7 below the label; nothing may be written here.
    refused_name: DomainName,
    /// A name outside the zone, for item 7.
    outside_name: DomainName,
    txt_values: Vec<Txt>,
    sets: Vec<RrSet>,
    experiment: [RrSet; 2],
    writable: Vec<RecordType>,
    /// The TTL the one set written without a TTL must get: the `ttl` of the client's settings.
    setting_ttl: RrsetTtl,
    /// Every name and type a run may write at, for the announcement and the cleanup; no
    /// refused input is in it.
    created: Vec<(DomainName, RecordType)>,
}

impl Plan {
    fn new(zone: &DomainName, prefix: &str, setting_ttl: RrsetTtl) -> Plan {
        let capabilities = ProviderId::GoogleCloud.meta().capabilities;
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
        // The experiment of item 11, under a label of its own.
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
        // The TXT classes the client writes (`records.rs`, `write_content`): plain; spaces and
        // `;` inside; exactly 255 octets; more than 255 (sent as several character-strings,
        // within the 1000 characters of the text sent).
        let exact = format!("zw-live-{tag}-");
        let txt_values = [
            txt(&format!("zw-live-{tag}-plain")),
            txt(&format!("v=zw-live{tag}; k=rsa; p=abc def")),
            txt(&format!("{exact}{}", "e".repeat(255 - exact.len()))),
            txt(&format!("zw-live-{tag}-{}", "y".repeat(300))),
        ];
        let txt_name = owner("txt");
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
            // The one set without a TTL: the TTL of the client's settings.
            set(
                owner("v6-default"),
                RecordType::AAAA,
                None,
                &strings(&["2001:db8::20"]),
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
                owner("caa-iodef"),
                RecordType::CAA,
                ttl,
                &strings(&[
                    "0 iodef \"mailto:security@example.net\"",
                    "0 issue \"ca2.example.net\"",
                ]),
            ),
            set(
                owner("caa-critical"),
                RecordType::CAA,
                ttl,
                &strings(&["128 issue \"ca.example.net\""]),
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
        let value_name = owner("txt-values");
        let race_name = owner("txt-race");
        let race_values_name = owner("txt-race-values");
        let race_set_name = owner("race-set");
        let mut created: Vec<(DomainName, RecordType)> =
            sets.iter().map(|s| (s.name().clone(), s.rtype())).collect();
        created.push((value_name.clone(), RecordType::TXT));
        created.push((race_name.clone(), RecordType::TXT));
        created.push((race_values_name.clone(), RecordType::TXT));
        created.push((race_set_name.clone(), RecordType::A));
        created.extend(experiment.iter().map(|s| (s.name().clone(), s.rtype())));
        Plan {
            refused_name: owner("refused"),
            outside_name: DomainName::parse(&format!("zw-live-{tag}.zw-live.invalid")).unwrap(),
            zone,
            base,
            tag,
            host,
            txt_name,
            value_name,
            race_name,
            race_values_name,
            race_set_name,
            txt_values: txt_values.to_vec(),
            sets,
            experiment,
            writable,
            setting_ttl,
            created,
        }
    }

    /// The labels the plan writes under: every name it writes is within one of them.
    fn labels(&self) -> Vec<DomainName> {
        let [first, _] = &self.experiment;
        vec![self.base.clone(), first.name().parent().unwrap()]
    }
}

/// The clients of a run: two of different contexts (so with name locks of their own), and one
/// whose settings configure the zone's managed zone as one that does not exist.
struct Clients {
    client: Arc<AnyProvider>,
    other: Arc<AnyProvider>,
    missing_zone: Arc<AnyProvider>,
}

/// The items of the assumptions (`TESTING_PROVIDERS.md`, section 6), run by
/// `live_google_cloud_assumptions` against the live API and by
/// `google_cloud_assumptions_steps_hold_against_the_mock` against the mock. Returns what did not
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
    let Clients {
        client,
        other,
        missing_zone,
    } = clients;
    let Plan {
        zone,
        base,
        tag,
        host,
        txt_name,
        value_name,
        race_name,
        race_values_name,
        race_set_name,
        refused_name,
        outside_name,
        txt_values,
        sets,
        experiment,
        writable,
        setting_ttl,
        created: _,
    } = plan;
    let start = requests.mark();
    let set = plan_set;
    let strings = plan_strings;
    let txt_set = plan_txt_set;
    let ttl = Some(TTL);
    let h = host.to_string();
    let propagation = ProviderId::GoogleCloud
        .meta()
        .default_propagation_timeout
        .unwrap_or(Duration::from_secs(300));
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
        // An observation (section 5, item 5): one round, printed, never a failing wait.
        eprintln!("live: {TEST}: the zone's NS rrset at the name servers, as the API lists it");
        observe(
            dns,
            &zone,
            &zone,
            RecordType::NS,
            apex_ns.records().to_vec(),
            Duration::from_secs(5),
        )
        .await;
    } else {
        findings.note(false, "the zone's NS rrset cannot be read".to_owned());
    }

    // 10, first part. A name nothing was written at reads as no rrset: the listing with the
    // name and type filter answers an empty list, not 404 (`api.rs`, `rrsets`).
    let mark = requests.mark();
    let fresh = client.get_rrset(&zone, &named("host"), RecordType::A).await;
    eprintln!(
        "live: {TEST}: a name nothing was written at reads {fresh:?}, sent {}",
        requests.sent(mark)
    );
    findings.note(
        matches!(fresh, Ok(None)),
        format!("a name nothing was written at reads {fresh:?}"),
    );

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
            common::live::not_asked(TEST, name, rtype, "its create failed");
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
        if let Ok(Some(read)) = &read {
            // A set written without a TTL gets the `ttl` of the client's settings
            // (`records.rs`, `WholeSet::write`).
            let asked = set.ttl().unwrap_or(setting_ttl);
            findings.note(
                read.ttl() == Some(asked),
                format!(
                    "{name} {rtype} written with TTL {:?} reads {:?}, expected {asked:?}",
                    set.ttl(),
                    read.ttl()
                ),
            );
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
        findings.note(
            matches!(repeat, Ok(SetOutcome::Unchanged)) && !requests.wrote(mark),
            format!("a repeat of {name} {rtype} is not unchanged: {repeat:?}"),
        );
    }
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a set with the provider's default TTL: the client offers \
         none (`ProviderDefaultTtl::Absent`; a new rrset without a TTL gets the `ttl` setting)"
    );

    // 3. The listing of the zone.
    let mark = requests.mark();
    let listing = client.list_rrsets(&zone).await;
    eprintln!(
        "live: {TEST}: the listing: {:?} in {} listing requests, sent {}",
        listing
            .as_ref()
            .map(|l| (l.rrsets.len(), l.skipped.len()))
            .map_err(ToString::to_string),
        requests.count(mark, "rrsets"),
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

    // 5. Replacements that keep the TTL, each read back and asked at the name servers. The
    // sets as they are now are in `written`; a replacement that held takes the place of its set.
    let position = |written: &[RrSet], name: &DomainName, rtype: RecordType| {
        written
            .iter()
            .position(|w| w.name() == name && w.rtype() == rtype)
    };
    let mut replaced_types = Vec::new();
    let mut changed_txt = txt_values.clone();
    changed_txt[0] = txt(&format!("zw-live-{tag}-plain-changed"));
    for (what, rtype, after) in [
        // One member kept, one lost.
        (
            "host",
            RecordType::A,
            vec![
                rd(RecordType::A, "192.0.2.2"),
                rd(RecordType::A, "192.0.2.3"),
            ],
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
            "",
            RecordType::CAA,
            vec![
                rd(RecordType::CAA, "0 issue \"ca.example.net\""),
                rd(RecordType::CAA, "0 issuewild \"ca2.example.net\""),
            ],
        ),
        // A target change: outside the zone to inside it.
        ("alias", RecordType::CNAME, vec![rd(RecordType::CNAME, &h)]),
        // A priority alone.
        (
            "mx",
            RecordType::MX,
            vec![
                rd(RecordType::MX, &format!("30 {h}")),
                rd(RecordType::MX, "20 mx.example.net."),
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
        // A port alone.
        (
            "_svc._tcp",
            RecordType::SRV,
            vec![
                rd(RecordType::SRV, &format!("10 20 5070 {h}")),
                rd(RecordType::SRV, "20 0 5061 sip.example.net."),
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
        // One TXT value changed.
        (
            "txt",
            RecordType::TXT,
            changed_txt.iter().map(|v| v.to_data().unwrap()).collect(),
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
            common::live::not_asked(TEST, &name, rtype, "its replacement failed");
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

    // 6. A change of the TTL alone, on one set of every writable type.
    let mut retuned_types = Vec::new();
    for (what, rtype) in [
        ("host", RecordType::A),
        ("v6", RecordType::AAAA),
        ("", RecordType::CAA),
        ("alias", RecordType::CNAME),
        ("mx", RecordType::MX),
        ("sub", RecordType::NS),
        ("_svc._tcp", RecordType::SRV),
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
            common::live::not_asked(TEST, &name, rtype, "a change of its TTL failed");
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
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a TTL change from the provider's default to a number and \
         back: the client offers no provider default (`ProviderDefaultTtl::Absent`)"
    );

    // 7. What the client refuses before any write. Each is `InvalidInput` or
    // `UnsupportedRecordType` with no `changes.create` since it began; reads are allowed (the
    // limits of `write_content` are checked after the operation's read).
    // A name outside the zone has an error kind of its own, `NameOutsideZone`, also sent nothing.
    let refused_kind = |outcome: &Result<SetOutcome, Error>| {
        // An apex NS write the provider does not offer is `Unsupported` since 0.5 (design section
        // 3.4).
        matches!(outcome, Err(e) if matches!(
            e.kind(),
            ErrorKind::InvalidInput
                | ErrorKind::UnsupportedRecordType
                | ErrorKind::NameOutsideZone
                | ErrorKind::Unsupported
        ))
    };
    let refused_txt = |text: &str| txt_set(refused_name.clone(), &[txt(text)]);
    let long = "x".repeat(1000);
    // The apex NS rrset belongs to the provider. The expectation is a set it cannot hold, so
    // that a client that did not refuse would stop at its read with `PreconditionFailed` and
    // write nothing at the apex either way (`TESTING_PROVIDERS.md`, section 10, rule 1).
    let not_the_apex_ns = set(
        zone.clone(),
        RecordType::NS,
        None,
        &strings(&["ns.zw-live.example.net."]),
    );
    let mut refusals: Vec<(&str, RrSet, Expect<'_>)> = vec![
        (
            "a name outside the zone",
            set(
                outside_name.clone(),
                RecordType::A,
                ttl,
                &strings(&["192.0.2.40"]),
            ),
            Expect::Any,
        ),
        (
            "a TTL below the smallest the client accepts (0)",
            set(
                refused_name.clone(),
                RecordType::A,
                Some(0),
                &strings(&["192.0.2.40"]),
            ),
            Expect::Any,
        ),
        (
            "the provider's default TTL, which the client does not offer",
            RrSet::new(
                refused_name.clone(),
                RecordType::A,
                Some(RrsetTtl::ProviderDefault),
                [rd(RecordType::A, "192.0.2.40")],
            )
            .unwrap(),
            Expect::Any,
        ),
        (
            "a TXT value with a double quote inside",
            refused_txt(&format!("zw-live-{tag} says \"hi\"")),
            Expect::Any,
        ),
        (
            "a TXT value wrapped in double quotes",
            refused_txt(&format!("\"zw-live-{tag}\"")),
            Expect::Any,
        ),
        (
            "a TXT value with a backslash",
            refused_txt(&format!("zw-live-{tag}-back\\slash")),
            Expect::Any,
        ),
        (
            "a TXT value with text outside ASCII",
            refused_txt(&format!("zw-live-{tag}-caf\u{e9}")),
            Expect::Any,
        ),
        (
            "a TXT value whose text is over 1000 characters",
            refused_txt(&long),
            Expect::Any,
        ),
        (
            "a CAA value with a backslash",
            set(
                refused_name.clone(),
                RecordType::CAA,
                ttl,
                &strings(&["0 issue \"ca\\\\example.net\""]),
            ),
            Expect::Any,
        ),
        (
            "an SOA set (read only)",
            set(
                refused_name.clone(),
                RecordType::SOA,
                ttl,
                &strings(&["ns1.example.net. hostmaster.example.net. 1 3600 600 86400 60"]),
            ),
            Expect::Any,
        ),
        (
            "a PTR set (a type the client does not write)",
            set(
                refused_name.clone(),
                RecordType::PTR,
                ttl,
                &strings(&["ptr.example.net."]),
            ),
            Expect::Any,
        ),
    ];
    // Inputs at the zone apex are sent to the mock only: a live run never sends a write at the
    // apex, even one the client refuses (`TESTING_PROVIDERS.md`, section 10, safety rule 1). The
    // twin checks the client's refusal of them.
    let apex_skipped = |what: &str| {
        eprintln!(
            "live: {TEST}: {what}: NOT SENT in the live run, an input at the zone apex \
             (safety rule 1); the twin checks its refusal against the mock"
        );
    };
    if common::live::is_live() {
        apex_skipped("the zone's own NS rrset");
    } else {
        refusals.push((
            "the zone's own NS rrset",
            not_the_apex_ns.clone(),
            Expect::Matches(&not_the_apex_ns),
        ));
    }
    for (what, refused, expect) in refusals {
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(&zone, &refused, expect).await;
        eprintln!(
            "live: {TEST}: refuse {what}: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        findings.note(
            refused_kind(&outcome) && !requests.wrote(mark),
            format!("{what} was not refused before a write: {outcome:?}"),
        );
    }
    // Deletes the client refuses: the zone's own NS rrset (under the same guard), and a delete
    // that expects no rrset.
    for (what, name, rtype, expect) in [
        (
            "a delete of the zone's own NS rrset",
            &zone,
            RecordType::NS,
            Expect::Matches(&not_the_apex_ns),
        ),
        (
            "a delete under `Expect::Absent`",
            &refused_name,
            RecordType::A,
            Expect::Absent,
        ),
        (
            "a delete of the SOA",
            &zone,
            RecordType::SOA,
            Expect::Matches(&not_the_apex_ns),
        ),
    ] {
        if common::live::is_live() && name == &zone {
            apex_skipped(what);
            continue;
        }
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.delete_rrset(&zone, name, rtype, expect).await;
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
    // The value operations take plain values only (`txt_plain_only`), with a TTL in the
    // client's range, in the zone.
    for (what, name, value, value_ttl) in [
        (
            "a name outside the zone",
            &outside_name,
            txt(&format!("zw-live-{tag}-outside")),
            None,
        ),
        (
            "a TTL below the smallest the client accepts (0)",
            &refused_name,
            txt(&format!("zw-live-{tag}-ttl")),
            Some(RrsetTtl::from_secs(0).unwrap()),
        ),
        (
            "the provider's default TTL",
            &refused_name,
            txt(&format!("zw-live-{tag}-default")),
            Some(RrsetTtl::ProviderDefault),
        ),
        (
            "a value with a space",
            &refused_name,
            txt(&format!("zw-live {tag}")),
            None,
        ),
        (
            "a value with a double quote inside",
            &refused_name,
            txt(&format!("zw-live-{tag}-say-\"hi\"")),
            None,
        ),
        (
            "a value wrapped in double quotes",
            &refused_name,
            txt(&format!("\"zw-live-{tag}\"")),
            None,
        ),
        (
            "a value with a backslash",
            &refused_name,
            txt(&format!("zw-live-{tag}-back\\slash")),
            None,
        ),
        (
            "a value with text outside ASCII",
            &refused_name,
            txt(&format!("zw-live-{tag}-caf\u{e9}")),
            None,
        ),
        (
            "a value of more than 255 octets",
            &refused_name,
            txt(&"x".repeat(256)),
            None,
        ),
    ] {
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.add_txt_value(&zone, name, &value, value_ttl).await;
        eprintln!(
            "live: {TEST}: refuse through add_txt_value {what}: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        findings.note(
            matches!(&outcome, Err(e) if matches!(
                e.kind(),
                ErrorKind::InvalidInput | ErrorKind::NameOutsideZone
            )) && !requests.wrote(mark),
            format!("add_txt_value did not refuse {what} before a write: {outcome:?}"),
        );
    }
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a TTL above the largest the client accepts: the client's \
         largest (2147483647) is the largest the record model can hold"
    );

    // 8. TXT value operations. Four plain values one by one at a name of their own.
    {
        let values: Vec<Txt> = (0..4)
            .map(|n| txt(&format!("zw-live-{tag}-v{n}")))
            .collect();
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
            let mark = requests.mark();
            let again = common::live::settle_value(
                TEST,
                "repeated add",
                &client,
                &zone,
                &value_name,
                value,
                true,
                AddOutcome::AlreadyPresent,
                || client.add_txt_value(&zone, &value_name, value, None),
            )
            .await;
            eprintln!(
                "live: {TEST}: add value {index} at {value_name}: {added:?}, again {again:?} \
                 (sent {})",
                requests.sent(mark)
            );
            let ok = matches!(&added, Ok(outcome) if *outcome == expected)
                && matches!(again, Ok(AddOutcome::AlreadyPresent))
                && !requests.wrote(mark);
            added_all &= findings.note(
                ok,
                format!("add value {index} at {value_name}: {added:?}, {again:?}"),
            );
            if !ok {
                common::live::not_asked(TEST, &value_name, RecordType::TXT, "an add failed");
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
                        && data.iter().all(|d| read.contains(d))
                        && read.ttl() == Some(setting_ttl)),
            format!("the values at {value_name} do not read back as added: {read:?}"),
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
                    common::live::not_asked(TEST, &value_name, RecordType::TXT, "a removal failed");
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
        } else {
            common::live::not_asked(TEST, &txt_name, RecordType::TXT, "the removal failed");
        }
    } else {
        findings.note(
            false,
            format!("{txt_name} TXT was not written: no value joins it"),
        );
    }
    // Two clients of different contexts add the same value to a fresh name at once: both read
    // no rrset and both send an addition; the slower one is refused (the assumption of
    // `rrset.rs`, "A new rrset"), reads again and finds the value.
    {
        let value = txt(&format!("zw-live-{tag}-race"));
        let mark = requests.mark();
        let (a, b) = tokio::join!(
            common::live::settle_value(
                TEST,
                "racing add",
                &client,
                &zone,
                &race_name,
                &value,
                true,
                AddOutcome::Created,
                || client.add_txt_value(&zone, &race_name, &value, None)
            ),
            common::live::settle_value(
                TEST,
                "racing add",
                &other,
                &zone,
                &race_name,
                &value,
                true,
                AddOutcome::Created,
                || other.add_txt_value(&zone, &race_name, &value, None)
            ),
        );
        eprintln!(
            "live: {TEST}: two clients add the same value at {race_name} at once: {a:?} and \
             {b:?}, sent {}",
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
        } else {
            common::live::not_asked(TEST, &race_name, RecordType::TXT, "the race failed");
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
        if findings.note(
            matches!(removed, Ok(RemoveOutcome::RrsetDeleted)),
            format!("the value removed from {race_name}: {removed:?}"),
        ) {
            findings
                .served(
                    &zone,
                    &race_name,
                    RecordType::TXT,
                    Vec::new(),
                    "after its removal",
                )
                .await;
        } else {
            common::live::not_asked(TEST, &race_name, RecordType::TXT, "its removal failed");
        }
    }

    // 10, second part: the assumption that an addition of an rrset that exists is refused
    // (`rrset.rs`, "A new rrset"; `records.rs`; `txt.rs`; `meta.rs`), through the public
    // operations. Under it, neither of two writers that both read "no rrset" loses its value;
    // if the API took the second addition as a replacement, both would report a create.
    {
        let values = [
            txt(&format!("zw-live-{tag}-race-a")),
            txt(&format!("zw-live-{tag}-race-b")),
        ];
        let mark = requests.mark();
        let (a, b) = tokio::join!(
            common::live::settle_value(
                TEST,
                "racing add",
                &client,
                &zone,
                &race_values_name,
                &values[0],
                true,
                AddOutcome::Created,
                || client.add_txt_value(&zone, &race_values_name, &values[0], None)
            ),
            common::live::settle_value(
                TEST,
                "racing add",
                &other,
                &zone,
                &race_values_name,
                &values[1],
                true,
                AddOutcome::Created,
                || other.add_txt_value(&zone, &race_values_name, &values[1], None)
            ),
        );
        eprintln!(
            "live: {TEST}: two clients add different values at {race_values_name} at once: \
             {a:?} and {b:?}, sent {}",
            requests.sent(mark)
        );
        findings.note(
            matches!(
                (&a, &b),
                (Ok(AddOutcome::Created), Ok(AddOutcome::Appended))
                    | (Ok(AddOutcome::Appended), Ok(AddOutcome::Created))
            ),
            format!("two adds of different values at once: {a:?} and {b:?}"),
        );
        let data: Vec<RecordData> = values.iter().map(|v| v.to_data().unwrap()).collect();
        let read = client
            .get_rrset(&zone, &race_values_name, RecordType::TXT)
            .await;
        eprintln!("live: {TEST}: {race_values_name} TXT reads {read:?}");
        let ok = matches!(&read, Ok(Some(read)) if read.records().len() == data.len()
                && data.iter().all(|d| read.contains(d)));
        findings.note(
            ok,
            format!("{race_values_name} TXT does not hold both values: {read:?}"),
        );
        if ok {
            findings
                .served(
                    &zone,
                    &race_values_name,
                    RecordType::TXT,
                    data.clone(),
                    "after the race",
                )
                .await;
        } else {
            common::live::not_asked(TEST, &race_values_name, RecordType::TXT, "the race failed");
        }
        let mut gone = true;
        for value in &values {
            let removed = common::live::settle_value(
                TEST,
                "removal",
                &client,
                &zone,
                &race_values_name,
                value,
                false,
                RemoveOutcome::Removed,
                || client.remove_txt_value(&zone, &race_values_name, value),
            )
            .await;
            gone &= findings.note(
                matches!(
                    removed,
                    Ok(RemoveOutcome::Removed | RemoveOutcome::RrsetDeleted)
                ),
                format!("the value removed from {race_values_name}: {removed:?}"),
            );
        }
        if gone {
            findings
                .served(
                    &zone,
                    &race_values_name,
                    RecordType::TXT,
                    Vec::new(),
                    "after the removals",
                )
                .await;
        } else {
            common::live::not_asked(TEST, &race_values_name, RecordType::TXT, "a removal failed");
        }
    }
    {
        let ours = set(
            race_set_name.clone(),
            RecordType::A,
            ttl,
            &strings(&["192.0.2.50"]),
        );
        let theirs = set(
            race_set_name.clone(),
            RecordType::A,
            ttl,
            &strings(&["192.0.2.51"]),
        );
        let mark = requests.mark();
        let (a, b) = tokio::join!(
            common::live::settle_set(
                TEST,
                "racing create",
                &client,
                &zone,
                &ours,
                SetOutcome::Created,
                || client.set_rrset(&zone, &ours, Expect::Absent)
            ),
            common::live::settle_set(
                TEST,
                "racing create",
                &other,
                &zone,
                &theirs,
                SetOutcome::Created,
                || other.set_rrset(&zone, &theirs, Expect::Absent)
            ),
        );
        eprintln!(
            "live: {TEST}: two clients create {race_set_name} A under `Expect::Absent` at \
             once: {a:?} and {b:?}, sent {}",
            requests.sent(mark)
        );
        let lost = |o: &Result<SetOutcome, Error>| matches!(o, Err(e) if e.kind() == ErrorKind::PreconditionFailed);
        let winner = match (&a, &b) {
            (Ok(SetOutcome::Created), other) if lost(other) => Some(&ours),
            (other, Ok(SetOutcome::Created)) if lost(other) => Some(&theirs),
            _ => None,
        };
        findings.note(
            winner.is_some(),
            format!("two creates of one A set at once: {a:?} and {b:?}"),
        );
        let read = client.get_rrset(&zone, &race_set_name, RecordType::A).await;
        eprintln!("live: {TEST}: {race_set_name} A reads {read:?}");
        if let Some(winner) = winner {
            let ok = matches!(&read, Ok(Some(read)) if read == winner);
            findings.note(
                ok,
                format!("{race_set_name} A is not the set of the create that won: {read:?}"),
            );
            if ok {
                findings
                    .served(
                        &zone,
                        &race_set_name,
                        RecordType::A,
                        winner.records().to_vec(),
                        "after the race",
                    )
                    .await;
            } else {
                common::live::not_asked(TEST, &race_set_name, RecordType::A, "the race failed");
            }
        } else {
            common::live::not_asked(TEST, &race_set_name, RecordType::A, "neither create won");
        }
        let deleted = common::live::settle_delete(
            TEST,
            "delete",
            &client,
            &zone,
            &race_set_name,
            RecordType::A,
            DeleteOutcome::Deleted,
            || client.delete_rrset(&zone, &race_set_name, RecordType::A, Expect::Any),
        )
        .await;
        if findings.note(
            matches!(deleted, Ok(DeleteOutcome::Deleted)),
            format!("delete {race_set_name} A: {deleted:?}"),
        ) {
            findings
                .served(
                    &zone,
                    &race_set_name,
                    RecordType::A,
                    Vec::new(),
                    "after its delete",
                )
                .await;
        } else {
            common::live::not_asked(TEST, &race_set_name, RecordType::A, "its delete failed");
        }
    }
    // 10, third part: a configured managed zone that does not exist is answered 404 by
    // `managedZones.get` (`api.rs`, `managed_zone`), and the check reports the zone not found
    // rather than an error. Read only.
    {
        let mark = requests.mark();
        let report = missing_zone.check([&zone]).await;
        eprintln!(
            "live: {TEST}: the check with a configured managed zone that does not exist: \
             {report:?}, sent {}",
            requests.sent(mark)
        );
        findings.note(
            matches!(&report, Ok(report) if !report.zones[0].found) && !requests.wrote(mark),
            format!("a configured managed zone that does not exist: {report:?}"),
        );
    }

    // 11, first part: the experiment's name is asked for before it exists, then it and a
    // wildcard next to it are created; they are observed during the wait of item 9.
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
    let mut experiment_created = Vec::new();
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
        if findings.note(
            matches!(outcome, Ok(SetOutcome::Created)),
            format!("experiment: create {} A: {outcome:?}", set.name()),
        ) {
            experiment_created.push(set.clone());
        }
    }

    // 9. Deletes, and a read at once after each.
    let mut deleted: Vec<RrSet> = Vec::new();
    for set in &written {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        let done = if name == &txt_name && rtype == RecordType::TXT {
            // Two clients that do not share a lock: both read the set and both send its
            // deletion; the provider refuses the slower one, whose new read finds it gone.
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
            findings.note(
                done(&a)
                    && done(&b)
                    && (matches!(a, Ok(DeleteOutcome::Deleted))
                        || matches!(b, Ok(DeleteOutcome::Deleted))),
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
            findings.note(
                matches!(outcome, Ok(DeleteOutcome::Deleted)),
                format!("delete {name} {rtype}: {outcome:?}"),
            )
        };
        let read = client.get_rrset(&zone, name, rtype).await;
        let gone = findings.note(
            matches!(read, Ok(None)),
            format!("a read at once after the delete of {name} {rtype}: {read:?}"),
        );
        if done && gone {
            deleted.push(set.clone());
        } else {
            common::live::not_asked(TEST, name, rtype, "its delete failed");
        }
    }
    eprintln!("live: {TEST}: a read at once after each delete found nothing, unless noted above");
    // The absence of every deleted set at the name servers; the experiment is observed at the
    // same time, so that it adds no wait of its own (11, second part).
    let absences = async {
        for set in &deleted {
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
    };
    let experiment_seen = async {
        if experiment_created.len() == experiment.len() {
            eprintln!(
                "live: {TEST}: experiment: {} A, asked for before it existed, and {} A, never \
                 asked for, observed for up to {propagation:?}",
                asked_first.name(),
                wildcard.name()
            );
            tokio::join!(
                observe(
                    dns,
                    &zone,
                    asked_first.name(),
                    RecordType::A,
                    asked_first.records().to_vec(),
                    propagation,
                ),
                observe(
                    dns,
                    &zone,
                    wildcard.name(),
                    RecordType::A,
                    wildcard.records().to_vec(),
                    propagation,
                ),
            );
        }
    };
    tokio::join!(absences, experiment_seen);
    // 11, last part: the experiment's sets are deleted; their removal is not waited for.
    for set in &experiment_created {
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

    eprintln!(
        "live: {TEST}: {} requests in the run, {} of them changes and {} looks at a pending \
         change",
        requests.total(start),
        requests.count(start, "changes"),
        requests.count(start, "change")
    );
    findings.failed
}

/// Exercises what the client assumes and the provider's documentation does not show (design
/// section 13.4 and the assumptions stated in `src/providers/google_cloud/`), in the zone
/// `ZONEWRIGHT_LIVE_GOOGLE_CLOUD_ZONE` under one generated label
/// `<ZONEWRIGHT_LIVE_GOOGLE_CLOUD_PREFIX>-<16 hex digits>`; it writes nothing at the zone itself.
/// Every item prints what it met (`live: assumptions: ...`), an item that does not hold is
/// recorded as `FAILED` and the run goes on, and the test fails at its end with the list.
///
/// Every set that will change is written with the TTL 1, the smallest the client accepts (the
/// API's `ttl` is an int32 the documentation asks to be positive), so that no name server may
/// serve a changed or deleted set from a cache; the changes of the TTL alone raise it to 60.
///
/// 1. The zone itself, read only: the SOA and the NS rrset through `get_rrset`, and the NS
///    rrset at the name servers as an observation. Nothing below the label is asked for at the
///    name servers before it exists.
/// 2. One rrset or more of every type the capabilities say the client writes (A, AAAA, CAA,
///    CNAME, MX, NS, SRV, TLSA, TXT), each created with `Expect::Absent`, read back equal and
///    canonical with `get_rrset` with the TTL it was written with, and `Unchanged` without a
///    write when set again:
///    - names: the label itself (CAA), names below it, a wildcard, `_svc._tcp` and `_443._tcp`;
///    - two members in a set of every type that takes several (A, AAAA, CAA, MX, NS, SRV,
///      TLSA, TXT); CNAME holds one;
///    - host targets (CNAME, MX, NS, SRV) outside the zone, inside it (`host`, given an address
///      first) and the zone itself, written absolute with the trailing dot;
///    - CAA with the tags `issue`, `issuewild` and `iodef`, and the flags 0 and 128;
///    - TXT: the classes the client writes (`records.rs`, `write_content`): plain; spaces and
///      `;` inside; exactly 255 octets; more than 255 (several character-strings); and, in a
///      set of their own, a space at the start and at the end and two spaces in a row;
///    - the TTL: 1 on every set but one AAAA set, written without a TTL, which must read back
///      with the `ttl` of the client's settings (120 when they state none). Not applicable: a
///      set with the provider's default TTL (the client offers none).
/// 3. `list_rrsets` holds every one of those sets with the same records and TTL, and nothing
///    else under the label; what it skipped is printed, with the number of listing requests.
/// 4. Every authoritative name server serves exactly each set (`common::live::dns`), the
///    wildcard asked by its own name.
/// 5. Replacements that keep the TTL, one for every writable type: an A and an AAAA set that
///    keep one member and lose another, a CAA value, a CNAME target (outside the zone to
///    inside), an MX priority alone, an NS member, an SRV port alone, a TLSA member, and a TXT
///    set in which one value changes. Each is read back and asked at the name servers.
/// 6. A change of the TTL alone, to 60, on a set of every writable type: the values stay, and
///    the name servers serve the same set. Not applicable: from the provider's default to a
///    number and back (the client offers no provider default).
/// 7. What the client refuses before any write, each `InvalidInput` or
///    `UnsupportedRecordType` (a name outside the zone: `NameOutsideZone`, the crate's kind for
///    it) with no `changes.create` in the request record: through
///    `set_rrset` a name outside the zone, the TTL 0, the provider's default TTL, a TXT value
///    with a double quote, wrapped in double quotes, with a backslash, with text outside ASCII,
///    and of over 1000 characters, a CAA value with a backslash (values whose canonical text
///    needs an escape are not sent: `records.rs`), SOA (read only), PTR (not written), and the
///    zone's own NS rrset (under an expectation it cannot meet); through `delete_rrset` the
///    zone's NS rrset, the SOA and a delete under `Expect::Absent`. The inputs at the zone apex
///    (the NS rrset and the SOA) go to the mock only: the live run prints them as not sent
///    (safety rule 1), and the twin checks their refusal. Through `add_txt_value` a name outside
///    the zone, the TTL 0, the provider's default TTL, and values that are not plain (a space, a
///    double quote, wrapped in double quotes, a backslash, text outside ASCII, 256 octets).
///    Not applicable: a TTL above the largest the client accepts (2147483647, the largest the
///    record model holds).
/// 8. TXT value operations: four plain values added one by one with `add_txt_value` at a name
///    of their own (with the TTL of the settings), each step asked at the name servers, read
///    back, and removed one by one down to the deletion of the set; a value joins the set the
///    record level wrote and leaves it, the other values and the TTL staying; two clients of
///    different contexts add the same value to a fresh name at once (one creates the set, the
///    other is refused, reads again and finds the value).
/// 9. Deletes: the TXT set by two clients of different contexts at once (one of them may find
///    the set gone, which the client confirms by a read), every other set by one with
///    `Expect::Matches`; a read at once afterwards finds nothing, and then no name server serves
///    any of them.
/// 10. The assumptions of `src/providers/google_cloud/` (the hits of the grep of
///     `TESTING_PROVIDERS.md`, section 2.1, item 4):
///     - an addition of an rrset that exists is refused (`rrset.rs`, "A new rrset";
///       `records.rs`, `txt.rs`, `meta.rs`, `mod.rs`): two clients of different contexts add
///       different values to a fresh name at once (both values stay; one is `Created`, the
///       other `Appended`), and create one A set under `Expect::Absent` at once (one is
///       `Created`, the other `PreconditionFailed`, and the set is the winner's). The change
///       itself is probed by `live_google_cloud_change_semantics` (`live.rs`);
///     - a missing rrset is an empty listing for a name and type, not a 404 (`api.rs`,
///       `rrsets`): a name nothing was written at reads as no rrset;
///     - a managed zone that does not exist is answered 404 (`api.rs`, `managed_zone`): a client
///       whose settings map the zone to `zw-live-missing-<tag>` reports it not found;
///     - the API accepts every positive int32 as a TTL (`config.rs`): 1 on the sets here, the
///       largest in `live_google_cloud_probes`;
///     - escapes and the 1000-character limit counted on the text sent (`records.rs`): the
///       refusals of item 7; what the API does with such values is probe P1's.
/// 11. Last, an experiment that only prints and cannot fail the test, under a second generated
///     label of its own: the name servers are asked for an A set at `asked-first` before it
///     exists; then it and a wildcard next to it are created, and they are observed during the
///     wait of item 9 for up to 180 s, with the time every server took printed (`live:
///     observe: ...`); both are deleted and their removal is not waited for.
///
/// The number of changes and of looks at a pending change is printed at the end.
///
/// Not applicable: the name servers' answer for an NS set below the zone (a referral, not the
/// set); the provider's default TTL (the client offers none); a TTL above the client's largest
/// (the record model holds no larger one).
///
/// Not covered, because a single ordinary account cannot show it or the client never sends it:
/// a zone without `visibility`, and a zone with a forwarding, peering, reverse lookup or service
/// directory configuration (`api.rs`, `usable`: the zone of the run is an ordinary public zone);
/// whether the API returns `signatureRrdatas` for the rrsets of a zone it signs (`rrset.rs`:
/// the zone of the run need not have DNSSEC on; `live_google_cloud_read_only` prints the sets the
/// listing skipped); the reason of a request-rate refusal (`api.rs`, `resource_quota_exceeded`:
/// no refusal is provoked; probe P6); whether a pending change is visible to a listing
/// (`rrset.rs`: the client waits for `done` before its next read); a listing of more than one
/// page (probe P5); the API's answer to values the client never sends (probe P1).
///
/// About 330 requests and 70 questions to the name servers. Expected duration, an estimate (no
/// run exists): each change is polled at the client's interval until done, so with changes done
/// and served within seconds about 10 minutes; each failed wait adds up to 180 s, and the
/// experiment up to 180 s within the wait of item 9. Everything it created is deleted afterwards
/// by name and type, also when an item failed; it touches nothing else and leaves nothing behind.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_google_cloud_assumptions() {
    const TEST: &str = "assumptions";
    let id = ProviderId::GoogleCloud;
    let (client, zone) = common::live::client(id);
    // A second client with a context, and so with name locks, of its own.
    let (other, _) = common::live::client(id);
    let settings = common::live::env("ZONEWRIGHT_LIVE_GOOGLE_CLOUD_SETTINGS");
    let prefix = common::live::env("ZONEWRIGHT_LIVE_GOOGLE_CLOUD_PREFIX");
    let plan = Plan::new(&zone, &prefix, setting_ttl(&settings));
    let missing_zone = Arc::new(
        AnyProvider::from_json(
            id,
            &with_missing_managed_zone(&settings, &zone, &plan.tag),
            &SecretString::from(common::live::env(
                "ZONEWRIGHT_LIVE_GOOGLE_CLOUD_CREDENTIALS",
            )),
            &Context::new(zonewright::ContextOptions::default()).unwrap(),
        )
        .unwrap(),
    );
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
            missing_zone,
        },
        Requests::Live,
        true,
    ));
    let outcome = common::live::body_ended(
        TEST,
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
        body.await,
    );

    // Cleanup: every name and type the test may have written at, all below its own labels.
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

/// The twin of `live_google_cloud_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2):
/// the same items against the mock, without the name servers, with the mock's request log as the
/// request record. The mock answers every change `done` at once, so that the run does not wait
/// for the polling interval; the looks at a pending change are pinned by
/// `google_cloud_changes_are_polled`. Every item holds, and after the cleanup no rrset is left
/// under the labels.
#[tokio::test]
async fn google_cloud_assumptions_steps_hold_against_the_mock() {
    let mock = GoogleCloudMock::start(Seed::standard()).await;
    let control = mock.control();
    control.set_change_polls(0);
    let settings = json!({
        "project_id": "zw-test-project",
        "dns_url": mock.dns_url(),
        "token_url": mock.token_url(),
        "change_poll_ms": 250,
    })
    .to_string();
    let credentials = json!({
        "service_account_key": Seed::standard().key_file(&test_key().private_pem),
    })
    .to_string();
    let build = |settings: &str, ctx: &Context| {
        Arc::new(
            AnyProvider::from_json(
                ProviderId::GoogleCloud,
                settings,
                &SecretString::from(credentials.clone()),
                ctx,
            )
            .unwrap(),
        )
    };
    let ctx = context();
    let client = build(&settings, &ctx);
    let plan = Plan::new(&zone(), "zwlive", setting_ttl(&settings));
    let missing = with_missing_managed_zone(&settings, &zone(), &plan.tag);
    let failed = assumptions_steps(
        plan.clone(),
        Clients {
            client: client.clone(),
            other: build(&settings, &context()),
            missing_zone: build(&missing, &context()),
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
    async fn google_cloud_txt_value_is_served_over_dns() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = txt_round_trip(&mock, &client, &dns).await;
        let control = mock.control();
        control.insert_rrset(
            ZONE,
            "alias.example.org",
            "CNAME",
            300,
            &["target.example.net"],
        );
        control.insert_rrset(ZONE, "plain.example.org", "TXT", 300, &["plain"]);
        control.insert_rrset(ZONE, "split.example.org", "TXT", 300, &["\"a b\" \"c\""]);
        link.settled().await;
        assert_eq!(link.skipped(), 0);
        assert_eq!(
            values(ask(dns.addr(), "alias.example.org", RecordType::CNAME).await),
            [rd(RecordType::CNAME, "target.example.net.")]
        );
        assert_eq!(
            values(ask(dns.addr(), "plain.example.org", RecordType::TXT).await),
            [txt("plain")]
        );
        assert_eq!(
            values(ask(dns.addr(), "split.example.org", RecordType::TXT).await),
            [rd(RecordType::TXT, "\"a b\" \"c\"")]
        );
        // The private zone of the same name is not published a second time.
        assert_eq!(mock.published().zones, ["example.org"]);
    }

    /// Record-level data written through the client are served; `reset` returns the mock to its
    /// seed.
    #[tokio::test]
    async fn google_cloud_records_are_served_and_reset() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        let mx = rrset(REC, RecordType::MX, Some(300), &["10 mx.example.org."]);
        client.set_rrset(&zone(), &mx, Expect::Any).await.unwrap();
        add(&client, "before-reset").await.unwrap();
        link.settled().await;
        assert_eq!(
            values(ask(dns.addr(), REC, RecordType::MX).await),
            [rd(RecordType::MX, "10 mx.example.org.")]
        );
        mock.control().reset();
        link.settled().await;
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
