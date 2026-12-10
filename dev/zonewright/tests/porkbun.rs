//! Tests of the Porkbun client (`porkbun`) against its mock.
#![cfg(feature = "porkbun")]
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
use zonewright::providers::porkbun::{Porkbun, PorkbunConfig, PorkbunCredentials};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome,
    SkipReason, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::axum;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::echo::{EchoServer, Echoed, Render};
use zonewright_mock::porkbun::{Paging, PorkbunMock, Seed};

use common::echo::{CANARY_KEY, CANARY_TOKEN, LogCapture, REDACTED, assert_clean, dialects};
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The keys of the standard seed.
const KEY: &str = "pk1_test-only-key";
const SECRET: &str = "sk1_test-only-secret";

/// The owner name most tests write to.
const NAME: &str = "_acme-challenge.example.org";

/// Fault patterns of the mock's paths.
const PING: &str = "/api/json/v3/ping";
const LIST_ALL: &str = "/api/json/v3/domain/listAll";
const RETRIEVE: &str = "/api/json/v3/dns/retrieve/*";
const CREATE: &str = "/api/json/v3/dns/create/*";
const EDIT: &str = "/api/json/v3/dns/edit/*/*";
const DELETE: &str = "/api/json/v3/dns/delete/*/*";

fn zone() -> DomainName {
    dn("example.org")
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// Settings pointed at `base_url`.
fn settings(base_url: String) -> PorkbunConfig {
    let mut config = PorkbunConfig::default();
    config.base_url = base_url;
    // The mock has no rate limit; `porkbun_requests_are_paced` tests the spacing.
    config.min_request_interval_ms = 0;
    config
}

fn credentials(key: &str, secret: &str) -> PorkbunCredentials {
    PorkbunCredentials::new(
        SecretString::from(key.to_owned()),
        SecretString::from(secret.to_owned()),
    )
}

fn client_with(mock: &PorkbunMock, key: &str, secret: &str, ctx: &Context) -> Porkbun {
    Porkbun::new(settings(mock.base_url()), credentials(key, secret), ctx).unwrap()
}

async fn setup() -> (PorkbunMock, Porkbun) {
    let mock = PorkbunMock::start(Seed::standard()).await;
    let client = client_with(&mock, KEY, SECRET, &context());
    (mock, client)
}

/// Adds `value` at [`NAME`].
async fn add(client: &impl Provider, value: &str) -> Result<AddOutcome, Error> {
    client
        .add_txt_value(&zone(), &name(), &txt(value), None)
        .await
}

/// Removes `value` at [`NAME`].
async fn remove(client: &impl Provider, value: &str) -> Result<RemoveOutcome, Error> {
    client.remove_txt_value(&zone(), &name(), &txt(value)).await
}

/// Number of write requests the mock received.
fn writes(mock: &PorkbunMock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), CREATE)
        + log.count(Some("POST"), EDIT)
        + log.count(Some("POST"), DELETE)
}

/// A refusal body in the documented shape.
fn refusal(code: &str, message: &str) -> String {
    serde_json::json!({"status": "ERROR", "code": code, "message": message}).to_string()
}

// ---- Secrets (design section 12.2) -------------------------------------------------------------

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

assert_not_impl!(Porkbun: std::fmt::Display, serde::Serialize);
assert_not_impl!(PorkbunCredentials: std::fmt::Display, serde::Serialize);

/// The canaries of the echo tests: the API key and the secret API key.
const CANARIES: [&str; 2] = [CANARY_KEY, CANARY_TOKEN];

/// What the echo's listing answers: no record, a record with a foreign value, or a record with
/// the value `v1`.
#[derive(Clone, Copy)]
enum Existing {
    Nothing,
    Foreign,
    Ours,
}

/// A renderer that answers the record listing like the API and every other request with
/// `errors`.
fn listing_then(errors: Render, existing: Existing) -> Render {
    Arc::new(move |e: &Echoed| {
        if e.method != Method::GET {
            return errors(e);
        }
        let record = |content: &str| {
            serde_json::json!([{
                "id": "1001", "name": NAME, "type": "TXT", "content": content,
                "ttl": "600", "prio": null, "notes": null
            }])
        };
        let records = match existing {
            Existing::Nothing => serde_json::json!([]),
            Existing::Foreign => record("foreign"),
            Existing::Ours => record("v1"),
        };
        let body = serde_json::json!({"status": "SUCCESS", "records": records});
        (StatusCode::OK, axum::Json(body)).into_response()
    })
}

/// A renderer that answers the ping and the domain lookup like the API and every other request
/// with `errors`.
fn ping_then(errors: Render) -> Render {
    Arc::new(move |e: &Echoed| {
        if e.path.ends_with("/ping") {
            let body = serde_json::json!({
                "status": "SUCCESS", "yourIp": "127.0.0.1", "credentialsValid": true
            });
            return (StatusCode::OK, axum::Json(body)).into_response();
        }
        errors(e)
    })
}

fn echo_client(echo: &EchoServer, ctx: &Context) -> Porkbun {
    let config = settings(echo.url("/api/json/v3"));
    Porkbun::new(config, credentials(CANARY_KEY, CANARY_TOKEN), ctx).unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Write {
    /// `add_txt_value`: a create.
    Add,
    /// `remove_txt_value` of the value the listing holds: a delete.
    Remove,
    /// `set_rrset` of the value the listing holds with another TTL: an edit.
    Edit,
}

/// Runs `write` against [`NAME`]; the outcome as text.
async fn run_write(client: &Porkbun, write: Write) -> Result<String, Error> {
    match write {
        Write::Add => add(client, "v1").await.map(|o| format!("{o:?}")),
        Write::Remove => remove(client, "v1").await.map(|o| format!("{o:?}")),
        Write::Edit => {
            let set = rr(NAME, RecordType::TXT, Some(900), &["\"v1\""]);
            client
                .set_rrset(&zone(), &set, Expect::Any)
                .await
                .map(|o| format!("{o:?}"))
        }
    }
}

/// `check` and a write against an echo that quotes every request back, both key headers
/// included: no canary in any error, `ZoneCheck::detail` or `Debug`, and the write's error shows
/// the redaction.
async fn echo_round(label: &str, client: &Porkbun, write: Write) {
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
    let text = match run_write(client, write).await {
        Ok(outcome) => panic!("{label}: the echo accepted a write: {outcome}"),
        Err(e) => format!("{e} | {e:?}"),
    };
    assert!(
        text.contains(REDACTED),
        "{label}: the echo did not reach the error: {text}"
    );
    texts.push(text);
    for text in &texts {
        assert_clean(label, text, &CANARIES);
    }
}

/// `check` and the writes against an echo, for every dialect. The reads carry both keys as
/// headers and the writes carry both in the body, so every echoed answer quotes both; five kinds
/// of request reach it: the ping, the domain lookup, the create, the edit and the delete.
#[tokio::test]
async fn porkbun_secret_echo() {
    let ctx = context();
    let echo = EchoServer::start(200).await;
    for dialect in dialects() {
        // The ping is the echo.
        for status in [400, 403] {
            let label = format!("{} {:?} {status} ping", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status));
            let client = echo_client(&echo, &ctx);
            echo_round(&label, &client, Write::Add).await;
            assert!(
                echo.log().count(Some("GET"), PING) > 0,
                "{label}: the ping did not reach the echo"
            );
        }
        // The ping is answered; the domain lookup is the echo.
        for status in [400, 403] {
            let label = format!("{} {:?} {status} domain", dialect.name, dialect.spelling);
            echo.reset(
                dialect
                    .echo(status)
                    .render_under("/api/json/v3/ping", ping_then(dialect.render.clone())),
            );
            let client = echo_client(&echo, &ctx);
            let e = client.check(&[zone()]).await.unwrap_err();
            let text = format!("{e} | {e:?} | {client:?}");
            assert!(text.contains(REDACTED), "{label}: {text}");
            assert_clean(&label, &text, &CANARIES);
            assert!(
                echo.log().count(Some("GET"), LIST_ALL) > 0,
                "{label}: the domain lookup did not reach the echo"
            );
        }
        // The listing answers normally, so the write itself reaches the echo: a create (with
        // and without a foreign record at the name) and a delete. A 500 to the delete, which
        // is retried with real back-off sleeps, is left out (the create's 500 covers the body).
        for (existing, write, statuses) in [
            (Existing::Nothing, Write::Add, [400, 403, 500].as_slice()),
            (Existing::Foreign, Write::Add, [400, 403, 500].as_slice()),
            (Existing::Ours, Write::Remove, [400, 403].as_slice()),
            (Existing::Ours, Write::Edit, [400, 403, 500].as_slice()),
        ] {
            for &status in statuses {
                let label = format!("{} {:?} {status} {write:?}", dialect.name, dialect.spelling);
                echo.reset(
                    dialect
                        .echo(status)
                        .render_under("/api/json/v3/ping", ping_then(dialect.render.clone()))
                        .render_under(
                            "/api/json/v3/dns/retrieve",
                            listing_then(dialect.render.clone(), existing),
                        ),
                );
                let client = echo_client(&echo, &ctx);
                let e = run_write(&client, write).await.unwrap_err();
                let text = format!("{e} | {e:?} | {client:?}");
                assert!(text.contains(REDACTED), "{label}: {text}");
                assert_clean(&label, &text, &CANARIES);
                let path = match write {
                    Write::Add => CREATE,
                    Write::Remove => DELETE,
                    Write::Edit => EDIT,
                };
                // Sent once (a delete answered 400 or 403 is not retried either), with both keys
                // in the body the echo quoted back.
                let sent = echo.log().matching(Some("POST"), path);
                assert_eq!(
                    sent.len(),
                    1,
                    "{label}: the write did not reach the echo once"
                );
                let body = sent[0].body_json().unwrap();
                assert_eq!(body["apikey"], serde_json::json!(CANARY_KEY), "{label}");
                assert_eq!(
                    body["secretapikey"],
                    serde_json::json!(CANARY_TOKEN),
                    "{label}"
                );
                // The reads carry the keys in headers only; the writes carry no key header.
                for entry in echo.log().entries() {
                    if entry.method == "GET" {
                        assert_clean(&label, &entry.body_str(), &CANARIES);
                    } else {
                        assert_eq!(entry.header("x-api-key"), None, "{label}");
                        assert_eq!(entry.header("x-secret-api-key"), None, "{label}");
                    }
                }
            }
        }
    }
}

/// An error body that quotes exactly one of the keys, in the `message` the client reads and in
/// the `code`: each is redacted, and neither becomes the provider code.
#[tokio::test]
async fn porkbun_secret_echo_of_each_key() {
    let (mock, client) = setup().await;
    for secret in [KEY, SECRET] {
        let body = serde_json::json!({
            "status": "ERROR", "code": "INVALID_INPUT",
            "message": format!("the request carried {secret} and was refused")
        })
        .to_string();
        mock.faults()
            .push(Fault::on("POST", CREATE).respond(400, body));
        let before = mock.log().count(Some("POST"), CREATE);
        let e = add(&client, "v1").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
        let text = format!("{e} | {e:?}");
        assert!(text.contains(REDACTED), "{text}");
        assert!(!text.contains(secret), "{text}");
        assert_eq!(mock.log().count(Some("POST"), CREATE), before + 1);
    }
    for secret in [KEY, SECRET] {
        let body = serde_json::json!({"status": "ERROR", "code": secret, "message": "no"});
        mock.faults()
            .push(Fault::on("POST", CREATE).respond(400, body.to_string()));
        let e = add(&client, "v1").await.unwrap_err();
        assert_eq!(e.provider_code(), None);
        assert!(!format!("{e} | {e:?}").contains(secret));
    }
}

/// A `TRACE` capture over a success, a refusal of the keys, a 500, a refusal of each write that
/// quotes its whole body (both keys), and a wrong key pair: the transport's events are there, and
/// no canary is, in any event, error or `Debug` output.
#[tokio::test(flavor = "current_thread")]
async fn porkbun_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.api_key = CANARY_KEY.into();
    seed.secret_api_key = CANARY_TOKEN.into();
    let mock = PorkbunMock::start(seed).await;
    let client = client_with(&mock, CANARY_KEY, CANARY_TOKEN, &context());
    let mut texts = Vec::new();

    client.check(&[zone()]).await.unwrap();
    add(&client, "v1").await.unwrap();
    let rrset = rr(NAME, RecordType::TXT, Some(900), &["\"v1\""]);
    client
        .set_rrset(&zone(), &rrset, Expect::Any)
        .await
        .unwrap();
    remove(&client, "v1").await.unwrap();

    mock.faults()
        .push(Fault::on("GET", RETRIEVE).always().respond(
            400,
            refusal("INVALID_API_KEYS_001", "Invalid API key. (001)"),
        ));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?}"));
    mock.faults().clear();

    mock.faults().push(Fault::on("POST", CREATE).status(500));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    // Each write answered with a refusal that quotes the whole request body, both keys in it.
    add(&client, "v1").await.unwrap();
    let quoted = |fields: serde_json::Value| {
        let mut body = serde_json::json!({"apikey": CANARY_KEY, "secretapikey": CANARY_TOKEN});
        body.as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let message = format!("refused request {body}");
        serde_json::json!({"status": "ERROR", "code": "INVALID_INPUT", "message": message})
            .to_string()
    };
    let cases = [
        (
            CREATE,
            Write::Add,
            quoted(serde_json::json!({"name": "_acme-challenge", "type": "TXT",
                                      "content": "v1", "ttl": 600})),
        ),
        (
            EDIT,
            Write::Edit,
            quoted(serde_json::json!({"name": "_acme-challenge", "type": "TXT",
                                      "content": "v1", "ttl": 900})),
        ),
        (DELETE, Write::Remove, quoted(serde_json::json!({}))),
    ];
    for (path, write, body) in cases {
        if matches!(write, Write::Add) {
            remove(&client, "v1").await.unwrap();
        }
        let before = mock.log().count(Some("POST"), path);
        mock.faults()
            .push(Fault::on("POST", path).respond(400, body));
        let e = run_write(&client, write).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{path}: {e:?}");
        assert_eq!(mock.log().count(Some("POST"), path), before + 1, "{path}");
        let text = format!("{e} | {e:?}");
        assert!(text.contains(REDACTED), "{path}: {text}");
        texts.push(text);
        if matches!(write, Write::Add) {
            add(&client, "v1").await.unwrap();
        }
    }

    let wrong = client_with(&mock, CANARY_TOKEN, CANARY_KEY, &context());
    let e = wrong.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?} | {wrong:?} | {client:?}"));

    let entries = capture.entries();
    assert!(
        entries.iter().any(|e| e.target == "zonewright::http"),
        "the capture holds no transport event"
    );
    texts.push(capture.text());
    for text in &texts {
        assert_clean("porkbun logs and errors", text, &CANARIES);
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request: another zone, a name that merely ends
/// with the zone's text, the zone's text inside another name, and a sibling zone.
#[tokio::test]
async fn porkbun_name_outside_zone_sends_nothing() {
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
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

/// A TXT value the provider refuses (empty) and a TTL below the observed minimum are refused
/// before any request.
#[tokio::test]
async fn porkbun_invalid_input_sends_nothing() {
    let (mock, client) = setup().await;
    let refused = [Txt::new("").unwrap()];
    for value in &refused {
        let e = client
            .add_txt_value(&zone(), &name(), value, None)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value:?}: {e:?}");
        let e = client
            .remove_txt_value(&zone(), &name(), value)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value:?}: {e:?}");
    }
    // The observed minimum is 60 (the documentation says "typically 600").
    for ttl in [1, 59] {
        let e = client
            .add_txt_value(
                &zone(),
                &name(),
                &txt("v1"),
                Some(RrsetTtl::from_secs(ttl).unwrap()),
            )
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{ttl}: {e:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
    // The record level refuses them after its read, before any write.
    for value in &refused {
        let set = RrSet::new(name(), RecordType::TXT, None, [value.to_data().unwrap()]).unwrap();
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value:?}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);
}

/// Every form of TXT value observed at the provider (design section 4.4; `records.rs`, "TXT
/// content"): written as quoted character-strings with escapes, served as the value, read back
/// equal, found again without a write, and removed.
#[tokio::test]
async fn porkbun_txt_values_of_every_observed_form() {
    let (mock, client) = setup().await;
    let long = format!("{}é{}", "x".repeat(254), "y".repeat(100));
    let values = [
        "two words",
        "semi;colon k=v",
        "a\"b",
        "a\\b",
        "café",
        "  lead and trail  ",
        "two  spaces",
        long.as_str(),
    ];
    for value in values {
        add(&client, value).await.unwrap();
    }
    // `content` is the canonical text of each value.
    let contents: Vec<String> = mock
        .control()
        .records_at(NAME, "TXT")
        .into_iter()
        .map(|r| r.content)
        .collect();
    let canonical: Vec<String> = values
        .iter()
        .map(|v| txt(v).to_data().unwrap().as_str().to_owned())
        .collect();
    assert_eq!(contents, canonical);
    assert_eq!(contents[2], "\"a\\\"b\"");
    assert_eq!(contents[3], "\"a\\\\b\"");
    assert_eq!(contents[4], "\"caf\\195\\169\"");
    // What the name servers serve is the value.
    assert_eq!(mock.control().txt_values(NAME), values);
    let read = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    let expected: Vec<RecordData> = values.iter().map(|v| txt(v).to_data().unwrap()).collect();
    let mut got = read.records().to_vec();
    got.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    let mut want = expected.clone();
    want.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    assert_eq!(got, want);
    let before = writes(&mock);
    for value in values {
        assert_eq!(
            add(&client, value).await.unwrap(),
            AddOutcome::AlreadyPresent
        );
    }
    let set = RrSet::new(name(), RecordType::TXT, None, expected).unwrap();
    assert_eq!(
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), before);
    for value in values {
        remove(&client, value).await.unwrap();
    }
    assert!(mock.control().txt_values(NAME).is_empty());
}

/// TXT records another tool wrote in either form the provider takes, and the unquoted plain
/// values earlier versions of the client wrote, read as their values: an operation that finds
/// the value writes nothing, a removal deletes the record.
#[tokio::test]
async fn porkbun_txt_written_elsewhere_reads_by_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let x300 = "x".repeat(300);
    // `content` as stored, and the value it is served as.
    let forms: [(&str, &str); 13] = [
        ("AAA", "AAA"),
        ("two words", "two words"),
        ("a\"b", "a\"b"),
        ("a\\b", "ab"),
        ("c\\\\d", "c\\d"),
        ("caf\\195\\169", "café"),
        ("lead and trail", "lead and trail"),
        (x300.as_str(), x300.as_str()),
        ("\"quoted words\"", "quoted words"),
        ("\"part one\" \"part two\"", "part onepart two"),
        ("\"e\\\"f\"", "e\"f"),
        ("\"thé\"", "thé"),
        ("\"  edges  \"", "  edges  "),
    ];
    for (content, _) in forms {
        control.insert_record("example.org", NAME, "TXT", content, 600);
    }
    assert_eq!(
        control.txt_values(NAME),
        forms.iter().map(|(_, v)| *v).collect::<Vec<_>>()
    );
    let read = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    for (content, value) in forms {
        let data = txt(value).to_data().unwrap();
        assert!(read.records().contains(&data), "{content}: {read:?}");
    }
    for (_, value) in forms {
        assert_eq!(
            add(&client, value).await.unwrap(),
            AddOutcome::AlreadyPresent
        );
    }
    let set = RrSet::new(
        name(),
        RecordType::TXT,
        None,
        forms.iter().map(|(_, v)| txt(v).to_data().unwrap()),
    )
    .unwrap();
    assert_eq!(
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), 0);
    // A removal deletes the record whatever its form; the others stay as they were.
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(remove(&client, "ab").await.unwrap(), RemoveOutcome::Removed);
    assert_eq!(
        remove(&client, "e\"f").await.unwrap(),
        RemoveOutcome::Removed
    );
    let left: Vec<String> = control
        .records_at(NAME, "TXT")
        .into_iter()
        .map(|r| r.content)
        .collect();
    assert_eq!(left.len(), forms.len() - 3);
    assert!(
        !left
            .iter()
            .any(|c| c == "AAA" || c == "a\\b" || c == "\"e\\\"f\"")
    );
}

/// `Created`, `Appended` for a second value, then `AlreadyPresent` without a write.
#[tokio::test]
async fn porkbun_add_is_idempotent() {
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
    assert_eq!(mock.control().txt_values(NAME), ["AAA", "BBB"]);
}

/// Removing an absent value next to foreign ones writes nothing; adding and removing our value
/// leaves the foreign records, their TTLs and notes as they were. A single foreign value is never
/// a reason to delete anything.
#[tokio::test]
async fn porkbun_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "TXT", "foreign-1", 600);
    control.insert_record_with(
        "example.org",
        NAME,
        "TXT",
        "foreign-2",
        900,
        None,
        Some("n"),
    );
    let original = control.records();

    let ours = txt("ours");
    assert_eq!(
        client
            .remove_txt_value(&zone(), &name(), &ours)
            .await
            .unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 0);
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    assert_eq!(control.txt_values(NAME), ["foreign-1", "foreign-2", "ours"]);
    // The value joins the rrset with its TTL as read: the smallest of its records.
    assert_eq!(control.records_at(NAME, "TXT")[2].ttl, 600);
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.records(), original);
    // Only the record with our value was named by a request, and never by name and type.
    assert_eq!(mock.log().count(Some("POST"), DELETE), 1);
    assert_eq!(
        mock.log()
            .count(None, "/api/json/v3/dns/deleteByNameType/**"),
        0
    );

    // A single foreign value: nothing is deleted.
    let other = "_acme-challenge.www.example.org";
    control.insert_record("example.org", other, "TXT", "foreign", 600);
    let before = writes(&mock);
    assert_eq!(
        client
            .remove_txt_value(&zone(), &dn(other), &ours)
            .await
            .unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), before);
    assert_eq!(control.txt_values(other), ["foreign"]);
}

/// Records of other types at the same name and TXT records at other names are not touched and
/// are not mistaken for ours.
#[tokio::test]
async fn porkbun_other_types_at_the_name_are_untouched() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "A", "192.0.2.1", 600);
    control.insert_record("example.org", NAME, "SPF", "AAA", 600);
    control.insert_record("example.org", "other.example.org", "TXT", "AAA", 600);
    let original = control.records();
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(control.records(), original);
}

#[tokio::test]
async fn porkbun_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().records().is_empty());
    assert_eq!(mock.log().count(Some("POST"), DELETE), 1);
}

#[tokio::test]
async fn porkbun_remove_is_idempotent() {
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
    assert!(mock.control().records().is_empty());
}

/// Every record with the value is removed (a duplicate made by a writer outside the process),
/// and nothing else.
#[tokio::test]
async fn porkbun_remove_deletes_every_copy_of_the_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "TXT", "AAA", 600);
    control.insert_record("example.org", NAME, "TXT", "foreign", 600);
    control.insert_record("example.org", NAME, "TXT", "AAA", 600);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.txt_values(NAME), ["foreign"]);
    assert_eq!(mock.log().count(Some("POST"), DELETE), 2);
}

/// Two clients sharing a `Context` add to one name at once, the first write delayed: the second
/// waits for the lock and sees the first one's record. Without the name lock both would read "no
/// record" and both report `Created`.
#[tokio::test]
async fn porkbun_concurrent_adds_are_serialized() {
    let mock = PorkbunMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, KEY, SECRET, &ctx);
    let b = client_with(&mock, KEY, SECRET, &ctx);
    mock.faults()
        .push(Fault::on("POST", CREATE).delay(Duration::from_millis(300)));
    let (zone, name, aaa, bbb) = (zone(), name(), txt("AAA"), txt("BBB"));
    let (ra, rb) = tokio::join!(
        a.add_txt_value(&zone, &name, &aaa, None),
        b.add_txt_value(&zone, &name, &bbb, None),
    );
    let mut outcomes = [ra.unwrap(), rb.unwrap()];
    outcomes.sort_by_key(|o| format!("{o:?}"));
    assert_eq!(outcomes, [AddOutcome::Appended, AddOutcome::Created]);
    let mut values = mock.control().txt_values(NAME);
    values.sort();
    assert_eq!(values, ["AAA", "BBB"]);
}

/// A foreign value added between the read and the write is not lost: the create names only our
/// value.
#[tokio::test]
async fn porkbun_foreign_value_added_between_read_and_write_survives() {
    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", CREATE).run(move || {
        hook.insert_record("example.org", NAME, "TXT", "foreign", 900);
    }));
    add(&client, "ours").await.unwrap();
    let mut values = mock.control().txt_values(NAME);
    values.sort();
    assert_eq!(values, ["foreign", "ours"]);
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(mock.control().txt_values(NAME), ["foreign"]);
    assert_eq!(mock.control().records()[0].ttl, 900);
}

/// Our value created by another writer between the read and the create: the provider refuses the
/// second record (with the code observed on 2026-12-07, or the documented `DUPLICATE_RECORD`), a
/// new read finds the value, and the add succeeds without another create; the repeat finds the
/// value. A refusal that the read does not confirm is the refusal. At the record level the same
/// refusal confirmed by the read is `Conflict`.
#[tokio::test]
async fn porkbun_duplicate_is_confirmed_by_a_read() {
    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", CREATE).run(move || {
        hook.insert_record("example.org", NAME, "TXT", "\"AAA\"", 600);
    }));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.log().count(Some("POST"), CREATE), 1);
    assert_eq!(mock.log().count(Some("GET"), RETRIEVE), 2);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
    // The documented code is handled the same way.
    let hook = mock.control().clone();
    let body = serde_json::json!({
        "status": "ERROR", "code": "DUPLICATE_RECORD",
        "message": "A record with this exact name, type and content already exists.",
        "existingId": "1"
    });
    mock.faults().push(
        Fault::on("POST", CREATE)
            .run(move || {
                hook.insert_record("example.org", NAME, "TXT", "\"CCC\"", 600);
            })
            .respond(400, body.to_string()),
    );
    assert_eq!(add(&client, "CCC").await.unwrap(), AddOutcome::Appended);
    // The observed code without the value at the name: the refusal.
    mock.faults().push(Fault::on("POST", CREATE).respond(
        400,
        refusal(
            "CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD",
            "Create error: We were unable to create the DNS record.",
        ),
    ));
    let e = add(&client, "DDD").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");

    let body = serde_json::json!({
        "status": "ERROR", "code": "DUPLICATE_RECORD",
        "message": "A record with this exact name, type and content already exists.",
        "existingId": "1"
    });
    mock.faults()
        .push(Fault::on("POST", CREATE).respond(400, body.to_string()));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(
        e.provider_code().map(|c| c.as_str()),
        Some("DUPLICATE_RECORD")
    );

    // The same at the record level: the mock refuses the identical record as observed.
    let www = "www.example.org";
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", CREATE).run(move || {
        hook.insert_record("example.org", www, "A", "192.0.2.1", 600);
    }));
    let set = rr(www, RecordType::A, None, &["192.0.2.1"]);
    let e = client
        .set_rrset(&zone(), &set, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
        SetOutcome::Unchanged
    );
}

/// The domain is deleted and created again between the read and the delete: the delete is
/// answered `INVALID_RECORD_ID`, and the removal never reports success for a value that is still
/// published. A record that is gone for another reason is a success.
#[tokio::test]
async fn porkbun_delete_not_found_reads_again() {
    let (mock, client) = setup().await;
    let control = mock.control();
    add(&client, "AAA").await.unwrap();
    let id = control.records()[0].id;
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("POST", DELETE).run(move || hook.delete_record(id)));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.records().is_empty());

    add(&client, "AAA").await.unwrap();
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("POST", DELETE).run(move || hook.recreate_domain("example.org")));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(control.txt_values(NAME), ["AAA"]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.records().is_empty());
}

/// Retry behavior: a create is sent once whatever happens (a 502, a 429, a refusal of the keys
/// and a refusal of the record are the operation's error, and the repeat starts with a read); a
/// repeated create could add a second copy of the value. The edit is sent once too.
#[tokio::test]
async fn porkbun_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let posts = || mock.log().count(Some("POST"), CREATE);

    mock.faults().push(Fault::on("POST", CREATE).status(502));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(posts(), 1);
    assert!(mock.control().records().is_empty());

    mock.faults()
        .push(Fault::on("POST", CREATE).rate_limited("1"));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(posts(), 2);

    mock.faults().push(Fault::on("POST", CREATE).respond(
        400,
        refusal("INVALID_API_KEYS_001", "Invalid API key. (001)"),
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert_eq!(posts(), 3);
    assert!(mock.control().records().is_empty());

    // The create is answered 502 but was applied: the repeat finds the value instead of
    // adding a second copy.
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("POST", CREATE)
            .run(move || {
                hook.insert_record("example.org", NAME, "TXT", "AAA", 600);
            })
            .status(502),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(posts(), 4);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(posts(), 4);
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);

    // A create refused by the provider is not repeated either.
    mock.faults().push(
        Fault::on("POST", CREATE).respond(400, refusal("ZONE_RECORD_LIMIT", "The zone is full.")),
    );
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(posts(), 5);

    // An edit (a TTL change at the record level) answered 502 or 429 is not repeated.
    let edits = || mock.log().count(Some("POST"), EDIT);
    let retuned = rr(NAME, RecordType::TXT, Some(900), &["\"AAA\""]);
    mock.faults().push(Fault::on("POST", EDIT).status(502));
    let e = client
        .set_rrset(&zone(), &retuned, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(edits(), 1);
    mock.faults()
        .push(Fault::on("POST", EDIT).rate_limited("1"));
    let e = client
        .set_rrset(&zone(), &retuned, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(edits(), 2);
    assert_eq!(mock.control().records_at(NAME, "TXT")[0].ttl, 600);
}

/// The delete of one record by its identifier is the one write that is repeated: a 502 is
/// retried, and a retry that finds the record gone is a success. A rate limit with a long wait
/// and a refusal of the keys are not repeated.
#[tokio::test]
async fn porkbun_delete_by_id_is_retried() {
    let (mock, client) = setup().await;
    let deletes = || mock.log().count(Some("POST"), DELETE);
    add(&client, "AAA").await.unwrap();
    mock.faults().push(Fault::on("POST", DELETE).status(502));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(deletes(), 2);
    assert!(mock.control().records().is_empty());

    // The first delete is applied and its answer lost; the retry is answered
    // `INVALID_RECORD_ID`, and the new read finds the value gone.
    add(&client, "AAA").await.unwrap();
    let hook = mock.control().clone();
    let id = mock.control().records()[0].id;
    mock.faults().push(
        Fault::on("POST", DELETE)
            .run(move || hook.delete_record(id))
            .status(502),
    );
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(deletes(), 4);

    add(&client, "AAA").await.unwrap();
    mock.faults()
        .push(Fault::on("POST", DELETE).rate_limited("120"));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), Some(Duration::from_secs(120)));
    assert_eq!(deletes(), 5);
    mock.faults().push(Fault::on("POST", DELETE).respond(
        400,
        refusal("INVALID_API_KEYS_001", "Invalid API key. (001)"),
    ));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert_eq!(deletes(), 6);
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
}

// ---- Requests, names and TTLs ------------------------------------------------------------------

/// The requests as the documentation describes them: reads by `GET` with both keys as headers
/// and no body; writes by `POST` with both keys as the first members of the body and no key
/// header; the create's fields with the name relative to the domain and an integer TTL; the
/// delete by identifier with the keys only.
#[tokio::test]
async fn porkbun_request_shapes() {
    let (mock, client) = setup().await;
    client.check(&[zone()]).await.unwrap();
    add(&client, "AAA").await.unwrap();
    remove(&client, "AAA").await.unwrap();
    let log = mock.log();
    let keys_first = format!(r#"{{"apikey":"{KEY}","secretapikey":"{SECRET}""#);
    for entry in log.entries() {
        if entry.method == "GET" {
            assert_eq!(entry.header("x-api-key"), Some(KEY), "{}", entry.path);
            assert_eq!(
                entry.header("x-secret-api-key"),
                Some(SECRET),
                "{}",
                entry.path
            );
            assert!(entry.body.is_empty(), "{}", entry.path);
        } else {
            assert_eq!(entry.method, "POST");
            assert_eq!(entry.header("x-api-key"), None, "{}", entry.path);
            assert_eq!(entry.header("x-secret-api-key"), None, "{}", entry.path);
            assert!(
                entry.body_str().starts_with(&keys_first),
                "{}",
                entry.body_str()
            );
        }
    }
    let ping = log.matching(Some("GET"), PING).pop().unwrap();
    assert_eq!(ping.query, None);
    let lookup = log.matching(Some("GET"), LIST_ALL).pop().unwrap();
    assert_eq!(lookup.query.as_deref(), Some("domain=example.org"));
    let list = log.matching(Some("GET"), RETRIEVE).pop().unwrap();
    assert_eq!(list.path, "/api/json/v3/dns/retrieve/example.org");
    let post = log.matching(Some("POST"), CREATE).pop().unwrap();
    assert_eq!(post.path, "/api/json/v3/dns/create/example.org");
    assert_eq!(
        post.body_json().unwrap(),
        serde_json::json!({
            "apikey": KEY, "secretapikey": SECRET,
            "name": "_acme-challenge", "type": "TXT", "content": "\"AAA\"", "ttl": 600
        })
    );
    let delete = log.matching(Some("POST"), DELETE).pop().unwrap();
    assert!(
        delete
            .path
            .starts_with("/api/json/v3/dns/delete/example.org/"),
        "{}",
        delete.path
    );
    assert_eq!(
        delete.body_json().unwrap(),
        serde_json::json!({"apikey": KEY, "secretapikey": SECRET})
    );

    // The apex is a blank name, a wildcard `*`.
    client
        .add_txt_value(&zone(), &zone(), &txt("apex"), None)
        .await
        .unwrap();
    client
        .add_txt_value(&zone(), &dn("*.example.org"), &txt("wild"), None)
        .await
        .unwrap();
    let names: Vec<serde_json::Value> = mock
        .log()
        .matching(Some("POST"), CREATE)
        .iter()
        .map(|r| r.body_json().unwrap()["name"].clone())
        .collect();
    assert_eq!(
        names,
        [
            serde_json::json!("_acme-challenge"),
            serde_json::json!(""),
            serde_json::json!("*")
        ]
    );
    assert_eq!(mock.control().txt_values("example.org"), ["apex"]);
    assert_eq!(mock.control().txt_values("*.example.org"), ["wild"]);
}

/// The TTL policy: a new rrset gets the caller's TTL or the configured one; a value joining an
/// existing rrset gets the rrset's TTL as read, whatever the caller asked; the configuration is
/// checked.
#[tokio::test]
async fn porkbun_ttl_policy() {
    let mock = PorkbunMock::start(Seed::standard()).await;
    let mut config = settings(mock.base_url());
    config.ttl = RrsetTtl::from_secs(1200).unwrap();
    let client = Porkbun::new(config, credentials(KEY, SECRET), &context()).unwrap();
    add(&client, "AAA").await.unwrap();
    client
        .add_txt_value(
            &zone(),
            &dn("b.example.org"),
            &txt("BBB"),
            Some(RrsetTtl::from_secs(3600).unwrap()),
        )
        .await
        .unwrap();
    client
        .add_txt_value(
            &zone(),
            &name(),
            &txt("CCC"),
            Some(RrsetTtl::from_secs(3600).unwrap()),
        )
        .await
        .unwrap();
    let control = mock.control();
    let ttls: Vec<u32> = control
        .records_at(NAME, "TXT")
        .iter()
        .map(|r| r.ttl)
        .collect();
    assert_eq!(ttls, [1200, 1200]);
    assert_eq!(control.records_at("b.example.org", "TXT")[0].ttl, 3600);

    // The provider's default cannot be configured: every record has a TTL of its own.
    let mut config = settings(mock.base_url());
    config.ttl = RrsetTtl::ProviderDefault;
    let e = Porkbun::new(config, credentials(KEY, SECRET), &context()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
    // Nor can a write ask for it.
    let before = mock.log().len();
    let e = client
        .add_txt_value(
            &zone(),
            &dn("c.example.org"),
            &txt("DDD"),
            Some(RrsetTtl::ProviderDefault),
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(mock.log().len(), before);
}

/// A record whose TTL the listing does not state reads without one, and a value added next to it
/// gets the configured TTL rather than none (without `ttl` the provider would apply the
/// account's minimum).
#[tokio::test]
async fn porkbun_unreported_ttl_takes_the_setting() {
    let (mock, client) = setup().await;
    let body = serde_json::json!({"status": "SUCCESS", "records": [{
        "id": "7", "name": NAME, "type": "TXT", "content": "foreign", "ttl": null, "prio": null
    }]});
    mock.faults()
        .push(Fault::on("GET", RETRIEVE).respond(200, body.to_string()));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);
    let post = mock.log().matching(Some("POST"), CREATE).pop().unwrap();
    assert_eq!(post.body_json().unwrap()["ttl"], serde_json::json!(600));
}

/// An account whose minimum TTL is higher than the 60 the live account had (mock-only: no such
/// account was available; the documentation calls 600 typical): the API raises a lower TTL to
/// its minimum, as it raised 1 to 60 on 2026-12-06, and the set reads back with that TTL. The
/// client does not refuse it, since it cannot learn an account's minimum.
#[tokio::test]
async fn porkbun_account_minimum_raises_a_lower_ttl() {
    let (mock, client) = setup().await;
    mock.control().set_account_min_ttl(600);
    let set = rr("low.example.org", RecordType::A, Some(300), &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let read = client
        .get_rrset(&zone(), &dn("low.example.org"), RecordType::A)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.ttl(), Some(RrsetTtl::from_secs(600).unwrap()));
    // With the account minimum the live API had, 60 is stored as sent.
    mock.control().set_account_min_ttl(60);
    let set = rr("min.example.org", RecordType::A, Some(60), &["192.0.2.1"]);
    client
        .set_rrset(&zone(), &set, Expect::Absent)
        .await
        .unwrap();
    assert_eq!(mock.control().records_at("min.example.org", "A")[0].ttl, 60);
}

/// A known key with a wrong secret is answered `INVALID_API_KEYS_002` (observed on 2026-12-07),
/// a refusal of the keys: `Error::Auth`, on a read and in `check`. A key the provider does not
/// hold at all, such as a revoked one (mock-only), is `INVALID_API_KEYS_001`, also `Auth`.
#[tokio::test]
async fn porkbun_wrong_or_revoked_keys_are_auth() {
    let mock = PorkbunMock::start(Seed::standard()).await;
    for (key, secret, code) in [
        (KEY, "sk1_wrong-secret", "INVALID_API_KEYS_002"),
        ("pk1_revoked-key", SECRET, "INVALID_API_KEYS_001"),
    ] {
        let client = client_with(&mock, key, secret, &context());
        let e = client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Auth, "{code}: {e:?}");
        let e = client.check(&[zone()]).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Auth, "{code}: {e:?}");
    }
}

// ---- check and zones ---------------------------------------------------------------------------

/// `check` pings with the keys on every call, so keys revoked in between are noticed, and looks
/// every zone up afresh: a domain the account lacks is not found, one that is not opted in to API
/// access is not usable, one served elsewhere carries a warning.
#[tokio::test]
async fn porkbun_check_exercises_the_credentials() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_domain("example.net");
    control.insert_domain("example.com");
    control.set_api_access("example.net", false);
    control.set_not_local("example.com", true);
    let report = client
        .check(&[
            zone(),
            dn("missing.test"),
            dn("example.net"),
            dn("example.com"),
        ])
        .await
        .unwrap();
    assert!(report.credentials_verified);
    assert!(report.zones[0].found && report.zones[0].detail.is_none());
    assert!(!report.zones[1].found && report.zones[1].detail.is_none());
    assert!(!report.zones[2].found);
    assert!(
        report.zones[2]
            .detail
            .as_ref()
            .unwrap()
            .as_str()
            .contains("API access")
    );
    assert!(report.zones[3].found);
    assert!(
        report.zones[3]
            .detail
            .as_ref()
            .unwrap()
            .as_str()
            .contains("not published")
    );
    client.check(&[]).await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), PING), 2);
    assert_eq!(mock.log().count(Some("GET"), LIST_ALL), 4);

    // A ping that does not confirm the keys: they were not taken.
    mock.faults()
        .push(Fault::on("GET", PING).respond(200, r#"{"status":"SUCCESS","yourIp":"127.0.0.1"}"#));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    // A key restricted by IP or scope: the transport's 403.
    mock.faults()
        .push(Fault::on("GET", PING).respond(403, refusal("IP_NOT_ALLOWED", "Not from this IP.")));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    // An answer about another domain is not taken for the one asked for.
    mock.faults().push(Fault::on("GET", LIST_ALL).respond(
        200,
        r#"{"status":"SUCCESS","count":1,"domains":[{"domain":"other.example","apiAccess":1,"notLocal":0}]}"#,
    ));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");

    let wrong = client_with(&mock, KEY, "wrong-secret", &context());
    let e = wrong.check(&[]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert!(!format!("{e} {e:?} {wrong:?}").contains("wrong-secret"));
}

/// A domain that is not opted in to API access is refused with `API_ACCESS_DISABLED`:
/// `Forbidden` for every operation, nothing written.
#[tokio::test]
async fn porkbun_api_access_disabled_is_forbidden() {
    let (mock, client) = setup().await;
    mock.control().set_api_access("example.org", false);
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    assert!(format!("{e}").contains("API_ACCESS_DISABLED"), "{e}");
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// Every domain of the account, over pages of 1000 domains read by offset; a server that does
/// not advance or a count that disagrees with the page is `Protocol`.
#[tokio::test]
async fn porkbun_list_zones_pages_by_offset() {
    // A mock seeded with `count` domains: `example.org` and `count - 1` others.
    async fn with_domains(count: usize) -> (PorkbunMock, Porkbun) {
        let mut seed = Seed::standard();
        seed.domains
            .extend((1..count).map(|i| format!("d{i:04}.example")));
        let mock = PorkbunMock::start(seed).await;
        let client = client_with(&mock, KEY, SECRET, &context());
        (mock, client)
    }
    let starts = |mock: &PorkbunMock| -> Vec<Option<String>> {
        mock.log()
            .matching(Some("GET"), LIST_ALL)
            .into_iter()
            .map(|r| r.query)
            .collect()
    };
    let (mock, client) = with_domains(2500).await;
    let zones = client.list_zones().await.unwrap();
    assert_eq!(zones.len(), 2500);
    assert!(zones.iter().any(|z| z.name == zone()));
    assert_eq!(
        starts(&mock),
        [
            Some("start=0".to_owned()),
            Some("start=1000".to_owned()),
            Some("start=2000".to_owned())
        ]
    );
    // A server that answers the first page whatever the offset.
    mock.control().set_paging(Paging::IgnoreStart);
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");

    // A number of domains that fills its pages exactly: the empty page after them ends it.
    let (mock, client) = with_domains(2000).await;
    assert_eq!(client.list_zones().await.unwrap().len(), 2000);
    assert_eq!(
        starts(&mock),
        [
            Some("start=0".to_owned()),
            Some("start=1000".to_owned()),
            Some("start=2000".to_owned())
        ]
    );

    // One page: one request. A count that disagrees with the page is `Protocol`.
    let (mock, client) = setup().await;
    assert_eq!(client.list_zones().await.unwrap().len(), 1);
    assert_eq!(mock.log().count(Some("GET"), LIST_ALL), 1);
    mock.faults().push(Fault::on("GET", LIST_ALL).respond(
        200,
        r#"{"status":"SUCCESS","count":2,"domains":[{"domain":"example.org","apiAccess":1,"notLocal":0}]}"#,
    ));
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

// ---- Errors ------------------------------------------------------------------------------------

/// A domain the account lacks (`INVALID_DOMAIN`, or `DOMAIN_NOT_FOUND`) is `ZoneNotFound`.
#[tokio::test]
async fn porkbun_zone_not_found() {
    let (mock, client) = setup().await;
    let other = dn("example.net");
    let e = client
        .add_txt_value(&other, &dn("_acme-challenge.example.net"), &txt("v"), None)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    let e = client
        .remove_txt_value(&other, &dn("_acme-challenge.example.net"), &txt("v"))
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    let e = client.list_rrsets(&other).await.unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    // The domain is gone between the read and the create.
    mock.faults().push(
        Fault::on("POST", CREATE).respond(400, refusal("DOMAIN_NOT_FOUND", "Not in the account.")),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
}

/// A 429 on a read is waited out and retried; a long wait is `RateLimited` with the wait. An
/// answer with the code `RATE_LIMIT_EXCEEDED` is a rate limit whatever its status.
#[tokio::test]
async fn porkbun_rate_limit() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", RETRIEVE).rate_limited("1"));
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), RETRIEVE), 2);
    mock.faults()
        .push(Fault::on("GET", RETRIEVE).rate_limited("120"));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), Some(Duration::from_secs(120)));
    mock.faults().push(
        Fault::on("POST", CREATE)
            .respond(400, refusal("RATE_LIMIT_EXCEEDED", "Slow down."))
            .header("retry-after", "30"),
    );
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), Some(Duration::from_secs(30)));
}

/// Two clients of different contexts add one value at once; the mock refuses the second create
/// of the identical record as the live API did on 2026-12-07. Both adds succeed and the value is
/// there once. The create of the loser is made to meet the winner's record by a hook, so the
/// race is the same in every run.
#[tokio::test]
async fn porkbun_two_adds_of_one_value_both_succeed() {
    let (mock, client) = setup().await;
    let other = client_with(&mock, KEY, SECRET, &context());
    let (a, b) = tokio::join!(add(&client, "RACE"), add(&other, "RACE"));
    assert!(a.is_ok() && b.is_ok(), "{a:?} {b:?}");
    assert_eq!(mock.control().txt_values(NAME), ["RACE"]);
    // The loser read before the winner wrote.
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", CREATE).run(move || {
        hook.insert_record("example.org", NAME, "TXT", "\"BOTH\"", 600);
    }));
    assert_eq!(add(&other, "BOTH").await.unwrap(), AddOutcome::Appended);
    assert_eq!(mock.control().txt_values(NAME), ["RACE", "BOTH"]);
}

/// The rate limit as the live API showed it on 2026-12-07: a 503 with the HTML page of the
/// provider's proxy, no `Retry-After`. A read is repeated after the back-off; a create is sent
/// once and ends as `RateLimited` without a wait. A 503 without that page stays a server
/// error.
#[tokio::test]
async fn porkbun_proxy_503_is_a_rate_limit() {
    const PAGE: &str = "<html>\r\n<head><title>503 Service Temporarily Unavailable</title></head>\r\n\
                        <body>\r\n<center><h1>503 Service Temporarily Unavailable</h1></center>\r\n\
                        <hr><center>openresty</center>\r\n</body>\r\n</html>\r\n";
    let throttled = || {
        Fault::on("GET", RETRIEVE)
            .respond(503, PAGE)
            .header("content-type", "text/html")
            .header("server", "openresty")
    };
    let (mock, client) = setup().await;
    mock.faults().push(throttled());
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.log().count(Some("GET"), RETRIEVE), 2);
    mock.faults().push(
        Fault::on("POST", CREATE)
            .respond(503, PAGE)
            .header("content-type", "text/html")
            .header("server", "openresty"),
    );
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), None);
    // The transport marks every write answered with a status other than 4xx; the mock, as the
    // live API was seen to, created nothing.
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(mock.log().count(Some("POST"), CREATE), 2);
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
    // A 503 with another body is a server error: a create answered so may have been applied.
    mock.faults()
        .push(Fault::on("POST", CREATE).respond(503, "{\"status\":\"ERROR\"}"));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    // Reads answered with the page every time end as `RateLimited`.
    mock.faults().push(throttled().always());
    let e = add(&client, "CCC").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    mock.faults().clear();
}

/// A 5xx on a read is retried; three in a row are `Transient`, which is retryable.
#[tokio::test]
async fn porkbun_server_errors_are_retried_then_transient() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("GET", RETRIEVE).status(502));
    add(&client, "AAA").await.unwrap();
    mock.faults()
        .push(Fault::on("GET", RETRIEVE).times(3).respond(
            500,
            refusal("DNS_READ_FAILED", "The current zone could not be read."),
        ));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(mock.log().count(Some("GET"), RETRIEVE), 5);
}

/// The provider's refusals are `Rejected` with the status and its code and message; a success
/// status with `status: ERROR` is a refusal too; an answer the client cannot interpret is
/// `Protocol`.
#[tokio::test]
async fn porkbun_refusals_are_rejected() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", CREATE).respond(
        400,
        refusal("RECORD_CONFLICT", "A CNAME record exists at this name."),
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    match e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(status, Some(400));
            assert_eq!(
                detail.as_str(),
                "RECORD_CONFLICT: A CNAME record exists at this name."
            );
        }
        other => panic!("{other:?}"),
    }
    mock.faults().push(Fault::on("POST", CREATE).respond(
        200,
        refusal("INVALID_API_KEYS_001", "Invalid API key. (001)"),
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    for body in [
        r#"{"records":[]}"#,
        r#"{"status":"PENDING","records":[]}"#,
        r#"{"status":"SUCCESS"}"#,
        "<html>oops</html>",
    ] {
        mock.faults()
            .push(Fault::on("GET", RETRIEVE).respond(200, body));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
    }
    mock.faults()
        .push(Fault::on("GET", RETRIEVE).respond(204, ""));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(mock.control().records().is_empty());
}

/// A refusal carries the `code` of the error body as the provider code; the kind follows the
/// codes whose meaning the documentation states.
#[tokio::test]
async fn porkbun_refusal_carries_the_provider_code() {
    let (mock, client) = setup().await;
    mock.faults().push(
        Fault::on("POST", CREATE).respond(400, refusal("ZONE_RECORD_LIMIT", "The zone is full.")),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(
        e.provider_code().map(|c| c.as_str()),
        Some("ZONE_RECORD_LIMIT")
    );
    mock.faults().push(
        Fault::on("POST", CREATE).respond(400, refusal("INVALID_INPUT", "ttl is out of range.")),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("INVALID_INPUT"));
    mock.faults()
        .push(Fault::on("POST", CREATE).respond(400, r#"{"status":"ERROR","message":"refused"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code(), None);
}

/// A `code` that echoes either key is not carried, and the key appears nowhere in the error. Both
/// test keys fit the code's alphabet, so only the scrubber keeps them out.
#[tokio::test]
async fn porkbun_provider_code_never_carries_a_credential() {
    let (mock, client) = setup().await;
    for secret in [KEY, SECRET] {
        let body = serde_json::json!({"status": "ERROR", "code": secret, "message": "refused"});
        mock.faults()
            .push(Fault::on("POST", CREATE).respond(400, body.to_string()));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
        assert_eq!(e.provider_code(), None);
        let text = format!("{e} | {e:?}");
        assert!(!text.contains(secret), "{text}");
    }
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn porkbun_from_json_builds_the_client() {
    let mock = PorkbunMock::start(Seed::standard()).await;
    let ctx = context();
    let client = AnyProvider::from_json(
        ProviderId::Porkbun,
        &serde_json::json!({ "base_url": mock.base_url() }).to_string(),
        &SecretString::from(
            serde_json::json!({"api_key": KEY, "secret_api_key": SECRET, "other": 1}).to_string(),
        ),
        &ctx,
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::Porkbun);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

/// The smallest configuration the shared test support uses to build a client without a request.
#[test]
fn porkbun_minimal_configuration_builds() {
    let credentials = r#"{"api_key":"pk1_test-only-key","secret_api_key":"sk1_test-only-secret"}"#;
    let client = AnyProvider::from_json(
        ProviderId::Porkbun,
        r#"{"base_url":"http://127.0.0.1:9/api/json/v3"}"#,
        &SecretString::from(credentials.to_owned()),
        &context(),
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::Porkbun);
    // The default endpoint is public, which the loopback-only test context refuses.
    AnyProvider::from_json(
        ProviderId::Porkbun,
        "{}",
        &SecretString::from(credentials.to_owned()),
        &context(),
    )
    .unwrap_err();
}

/// The request spacing of the setting: requests of one client are at least the interval apart
/// by default, 1000 ms, as metadata and settings say; 0 turns the spacing off.
#[tokio::test]
async fn porkbun_requests_are_paced() {
    assert_eq!(PorkbunConfig::default().min_request_interval_ms, 1000);
    let field = ProviderId::Porkbun
        .meta()
        .fields
        .iter()
        .find(|f| f.key == "min_request_interval_ms")
        .unwrap();
    assert_eq!(field.default, Some("1000"));
    let parsed: PorkbunConfig = serde_json::from_str("{}").unwrap();
    assert_eq!(parsed.min_request_interval_ms, 1000);

    let mock = PorkbunMock::start(Seed::standard()).await;
    let mut config = settings(mock.base_url());
    config.min_request_interval_ms = 400;
    let client = Porkbun::new(config, credentials(KEY, SECRET), &context()).unwrap();
    let start = std::time::Instant::now();
    for _ in 0..4 {
        client.check(&[]).await.unwrap();
    }
    let paced = start.elapsed();
    assert_eq!(mock.log().len(), 4);
    assert!(paced >= Duration::from_millis(1200), "{paced:?}");
    // An add is a read and a create: they are spaced too.
    let start = std::time::Instant::now();
    add(&client, "AAA").await.unwrap();
    assert!(
        start.elapsed() >= Duration::from_millis(400),
        "{:?}",
        start.elapsed()
    );

    // 0: no spacing. The default (1000 ms) would space four requests by 3 s at least; the bound
    // leaves a loaded machine room below that.
    let client = client_with(&mock, KEY, SECRET, &context());
    let start = std::time::Instant::now();
    for _ in 0..4 {
        client.check(&[]).await.unwrap();
    }
    assert!(
        start.elapsed() < Duration::from_millis(2500),
        "{:?}",
        start.elapsed()
    );
}

/// Keys pasted with surrounding whitespace are sent without it.
#[tokio::test]
async fn porkbun_keys_are_trimmed() {
    let mock = PorkbunMock::start(Seed::standard()).await;
    let client = client_with(
        &mock,
        &format!(" {KEY}\n"),
        &format!("{SECRET} "),
        &context(),
    );
    client.check(&[zone()]).await.unwrap();
}

/// Configuration errors are `Config`, name the key and never repeat a value.
#[test]
fn porkbun_config_errors_name_no_value() {
    let ctx = context();
    let canary = "cfg-canary-91d2";
    let base = || serde_json::json!({ "base_url": "http://127.0.0.1:1/api/json/v3" });
    let with = |key: &str, value: serde_json::Value| {
        let mut settings = base();
        settings[key] = value;
        settings
    };
    let keys = serde_json::json!({"api_key": "pk", "secret_api_key": "sk"}).to_string();
    let cases = [
        (with("ttl", serde_json::json!(59)), keys.clone(), "ttl"),
        (
            with("min_request_interval_ms", serde_json::json!(60_001)),
            keys.clone(),
            "min_request_interval_ms",
        ),
        (
            with("ttl", serde_json::json!("provider_default")),
            keys.clone(),
            "ttl",
        ),
        (
            with(canary, serde_json::json!(canary)),
            keys.clone(),
            "unknown keys",
        ),
        (
            with(
                "base_url",
                serde_json::json!(format!("http://example.com/{canary}")),
            ),
            keys.clone(),
            "base_url",
        ),
        (
            with(
                "base_url",
                serde_json::json!(format!("https://u:{canary}@api.example.org")),
            ),
            keys.clone(),
            "base_url",
        ),
        (
            base(),
            serde_json::json!({"api_key": canary}).to_string(),
            "secret_api_key",
        ),
        (
            base(),
            serde_json::json!({"apikey": canary, "secretapikey": canary}).to_string(),
            "api_key",
        ),
        (
            base(),
            serde_json::json!({"api_key": "", "secret_api_key": canary}).to_string(),
            "api_key",
        ),
        (
            base(),
            serde_json::json!({"api_key": canary, "secret_api_key": " \n"}).to_string(),
            "secret_api_key",
        ),
    ];
    for (settings, credentials, key) in cases {
        let e = AnyProvider::from_json(
            ProviderId::Porkbun,
            &settings.to_string(),
            &SecretString::from(credentials),
            &ctx,
        )
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config, "{key}: {e:?}");
        let text = format!("{e} | {e:?}");
        assert!(key == "unknown keys" || text.contains(key), "{key}: {text}");
        assert!(!text.contains(canary), "{key}: {text}");
    }
    // A key with a character a header cannot carry is a configuration error.
    for (key, secret, named) in [
        ("bad\u{1}key", "sk", "api_key"),
        ("pk", "bad\u{1}secret", "secret_api_key"),
    ] {
        let e = Porkbun::new(
            settings("http://127.0.0.1:1/api/json/v3".into()),
            credentials(key, secret),
            &ctx,
        )
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config);
        let text = format!("{e}");
        assert!(text.contains(named) && !text.contains("bad"), "{text}");
    }
}

/// Every key of the metadata is a key of the settings or of the credentials, and the other way
/// round; the defaults of the metadata are those of the settings type.
#[test]
fn porkbun_config_keys_match_metadata() {
    let meta = ProviderId::Porkbun.meta();
    let settings = serde_json::to_value(PorkbunConfig::default()).unwrap();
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
    assert_eq!(secret, ["api_key", "secret_api_key"]);
    for field in meta.fields.iter().filter(|f| f.default.is_some()) {
        let value = &settings[field.key];
        let text = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        assert_eq!(Some(text.as_str()), field.default, "{}", field.key);
    }
    assert_eq!(
        meta.default_propagation_timeout,
        Some(Duration::from_secs(600))
    );
    assert!(meta.verified);
}

// ---- Record level (design sections 3.4, 3.6 and 12.3) ------------------------------------------

/// A record value in canonical text.
fn rdata(rtype: RecordType, text: &str) -> RecordData {
    RecordData::parse(rtype, text).unwrap()
}

/// An rrset at `owner`.
fn rr(owner: &str, rtype: RecordType, ttl: Option<u32>, texts: &[&str]) -> RrSet {
    RrSet::new(
        dn(owner),
        rtype,
        ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
        texts.iter().map(|t| rdata(rtype, t)),
    )
    .unwrap()
}

/// The `content` of the records of `rtype` at `owner`, sorted.
fn stored(mock: &PorkbunMock, owner: &str, rtype: &str) -> Vec<String> {
    let mut values: Vec<String> = mock
        .control()
        .records_at(owner, rtype)
        .into_iter()
        .map(|r| r.content)
        .collect();
    values.sort();
    values
}

/// Every supported type through set, get and list with canonical equality: the apex, an IDN
/// name, a wildcard, a delegation, multi-value sets; and the `content` each type is stored with.
#[tokio::test]
async fn porkbun_record_round_trips() {
    let (mock, client) = setup().await;
    let sets = [
        rr(
            "example.org",
            RecordType::A,
            None,
            &["192.0.2.1", "192.0.2.2"],
        ),
        rr(
            "bücher.example.org",
            RecordType::A,
            Some(900),
            &["192.0.2.3"],
        ),
        rr("*.example.org", RecordType::AAAA, None, &["2001:db8::1"]),
        rr(
            "www.example.org",
            RecordType::CNAME,
            None,
            &["target.example.net."],
        ),
        rr(
            "sub.example.org",
            RecordType::NS,
            Some(3600),
            &["ns1.example.net.", "ns2.example.net."],
        ),
        rr(
            "example.org",
            RecordType::MX,
            None,
            &["10 mail.example.org.", "20 backup.example.net."],
        ),
        rr(
            "_sip._tcp.example.org",
            RecordType::SRV,
            None,
            &["1 5 5060 sip.example.org.", "2 0 5061 sip2.example.org."],
        ),
        rr(
            "example.org",
            RecordType::CAA,
            None,
            &[
                "0 issue \"letsencrypt.org\"",
                "128 iodef \"mailto:sec@example.org\"",
            ],
        ),
        rr(
            "_25._tcp.mail.example.org",
            RecordType::TLSA,
            None,
            &["3 1 1 0A1B2C"],
        ),
        rr("example.org", RecordType::TXT, None, &["\"v=1\"", "\"x\""]),
    ];
    let default_ttl = Some(RrsetTtl::from_secs(600).unwrap());
    for set in &sets {
        let label = format!("{} {}", set.name(), set.rtype());
        assert_eq!(
            client
                .set_rrset(&zone(), set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{label}"
        );
        let expected = set.clone().with_ttl(set.ttl().or(default_ttl));
        let got = client
            .get_rrset(&zone(), set.name(), set.rtype())
            .await
            .unwrap();
        assert_eq!(got.as_ref(), Some(&expected), "{label}");
        assert!(got.unwrap().records().iter().all(RecordData::is_canonical));
        let before = writes(&mock);
        assert_eq!(
            client.set_rrset(&zone(), set, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged,
            "{label}"
        );
        assert_eq!(writes(&mock), before, "{label}");
    }
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
    assert_eq!(listing.rrsets.len(), sets.len());
    for set in &sets {
        let expected = set.clone().with_ttl(set.ttl().or(default_ttl));
        assert!(listing.rrsets.contains(&expected), "{expected:?}");
    }

    // The fields the API stores.
    let control = mock.control();
    let mx = control.records_at("example.org", "MX");
    assert!(
        mx.iter()
            .any(|r| r.content == "mail.example.org" && r.prio == Some(10))
    );
    let srv = control.records_at("_sip._tcp.example.org", "SRV");
    assert!(
        srv.iter()
            .any(|r| r.content == "5 5060 sip.example.org" && r.prio == Some(1))
    );
    assert_eq!(
        stored(&mock, "example.org", "CAA"),
        [
            "0 issue \"letsencrypt.org\"",
            "128 iodef \"mailto:sec@example.org\""
        ]
    );
    assert_eq!(
        stored(&mock, "_25._tcp.mail.example.org", "TLSA"),
        ["3 1 1 0a1b2c"]
    );
    assert_eq!(
        stored(&mock, "www.example.org", "CNAME"),
        ["target.example.net"]
    );
    assert_eq!(stored(&mock, "example.org", "TXT"), ["\"v=1\"", "\"x\""]);
    assert_eq!(
        stored(&mock, "xn--bcher-kva.example.org", "A"),
        ["192.0.2.3"]
    );
    assert!(
        control
            .records()
            .iter()
            .any(|r| r.name == "*" && r.rtype == "AAAA")
    );
    // A, AAAA, CNAME, NS, CAA, TLSA and TXT carry no priority.
    assert!(
        control
            .records()
            .iter()
            .filter(|r| r.rtype != "MX" && r.rtype != "SRV")
            .all(|r| r.prio.is_none())
    );

    // A host name stated with a trailing dot by another writer reads as the same value.
    control.insert_record_with(
        "example.org",
        "other.example.org",
        "MX",
        "Mail.Example.org.",
        900,
        Some(10),
        None,
    );
    let other = rr(
        "other.example.org",
        RecordType::MX,
        Some(900),
        &["10 mail.example.org."],
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &dn("other.example.org"), RecordType::MX)
            .await
            .unwrap(),
        Some(other.clone())
    );
    let before = writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &other, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), before);
}

/// `Expect::Absent` on an existing set and `Expect::Matches` on a different or missing one are
/// `PreconditionFailed` and write nothing; an expectation that holds lets the write through.
#[tokio::test]
async fn porkbun_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", "www.example.org", "A", "192.0.2.1", 900);
    let original = control.records();
    let www = "www.example.org";
    let wanted = rr(www, RecordType::A, None, &["192.0.2.7"]);
    let other = rr(www, RecordType::A, None, &["192.0.2.2"]);
    let more = rr(www, RecordType::A, None, &["192.0.2.1", "192.0.2.2"]);
    let ttl = rr(www, RecordType::A, Some(600), &["192.0.2.1"]);
    for expect in [
        Expect::Absent,
        Expect::Matches(&other),
        Expect::Matches(&more),
        Expect::Matches(&ttl),
    ] {
        let e = client
            .set_rrset(&zone(), &wanted, expect)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{expect:?}: {e:?}");
        assert!(!e.is_retryable());
    }
    for expect in [Expect::Matches(&other), Expect::Matches(&ttl)] {
        let e = client
            .delete_rrset(&zone(), &dn(www), RecordType::A, expect)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{expect:?}: {e:?}");
    }
    let txt_set = rr(www, RecordType::TXT, None, &["\"v\""]);
    let e = client
        .set_rrset(&zone(), &txt_set, Expect::Matches(&txt_set))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    assert_eq!(writes(&mock), 0);
    assert_eq!(control.records(), original);

    let current = rr(www, RecordType::A, Some(900), &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&current))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.7"]);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Matches(&wanted))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
}

/// `Any` replaces whatever is there, creates before deletes; an equal set is `Unchanged`; a TTL
/// change alone edits the records in place with only the TTL, keeping their notes; a delete
/// removes every record and a repeat is `NotPresent`.
#[tokio::test]
async fn porkbun_set_any_replaces_and_delete_converges() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record_with("example.org", www, "A", "192.0.2.1", 600, None, Some("old"));
    control.insert_record_with(
        "example.org",
        www,
        "A",
        "192.0.2.2",
        600,
        None,
        Some("keep"),
    );
    let replaced = rr(www, RecordType::A, None, &["192.0.2.2", "192.0.2.3"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &replaced, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.2", "192.0.2.3"]);
    let order: Vec<String> = mock
        .log()
        .entries()
        .into_iter()
        .filter(|r| r.method == "POST")
        .map(|r| r.path.split('/').nth(5).unwrap_or_default().to_owned())
        .collect();
    assert_eq!(order, ["create", "delete"]);

    let before = writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &replaced, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), before);

    let retuned = replaced
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(900).unwrap()));
    assert_eq!(
        client
            .set_rrset(&zone(), &retuned, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let edits = mock.log().matching(Some("POST"), EDIT);
    assert_eq!(edits.len(), 2);
    // The whole record goes out, the content as read and the new TTL; `notes` is left out.
    let mut bodies: Vec<serde_json::Value> = edits.iter().map(|e| e.body_json().unwrap()).collect();
    bodies.sort_by_key(|b| b["content"].to_string());
    assert_eq!(
        bodies,
        ["192.0.2.2", "192.0.2.3"].map(|content| serde_json::json!({
            "apikey": KEY, "secretapikey": SECRET,
            "name": "www", "type": "A", "content": content, "ttl": 900
        }))
    );
    let records = control.records_at(www, "A");
    assert!(records.iter().all(|r| r.ttl == 900));
    assert!(
        records
            .iter()
            .any(|r| r.content == "192.0.2.2" && r.notes.as_deref() == Some("keep"))
    );

    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(control.records_at(www, "A").is_empty());
    let before = writes(&mock);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
    assert_eq!(writes(&mock), before);
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(www), RecordType::A)
            .await
            .unwrap(),
        None
    );
}

/// A CNAME is replaced in place by an edit of its `content`; a record removed between the read
/// and the edit is `Conflict`, and the repeat creates the value.
#[tokio::test]
async fn porkbun_cname_is_replaced_in_place() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let id = control.insert_record("example.org", www, "CNAME", "old.example.net", 900);
    let new = rr(www, RecordType::CNAME, None, &["new.example.net."]);
    assert_eq!(
        client.set_rrset(&zone(), &new, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    let records = control.records_at(www, "CNAME");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].id, id);
    assert_eq!(records[0].content, "new.example.net");
    assert_eq!(records[0].ttl, 900);
    let edit = mock.log().matching(Some("POST"), EDIT).pop().unwrap();
    assert_eq!(edit.path, format!("/api/json/v3/dns/edit/example.org/{id}"));
    assert_eq!(
        edit.body_json().unwrap(),
        serde_json::json!({
            "apikey": KEY, "secretapikey": SECRET,
            "name": "www", "type": "CNAME", "content": "new.example.net", "ttl": 900
        })
    );
    assert_eq!(mock.log().count(Some("POST"), CREATE), 0);
    assert_eq!(mock.log().count(Some("POST"), DELETE), 0);

    let hook = control.clone();
    mock.faults()
        .push(Fault::on("POST", EDIT).run(move || hook.delete_record(id)));
    let other = rr(www, RecordType::CNAME, None, &["other.example.net."]);
    let e = client
        .set_rrset(&zone(), &other, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(
        client
            .set_rrset(&zone(), &other, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    assert_eq!(stored(&mock, www, "CNAME"), ["other.example.net"]);
}

/// A change of only the priority of an MX or SRV value is an edit of that record's `prio` in
/// place, as the live API was observed to take it on 2026-12-07: no create (which the provider
/// refuses as a duplicate) and no delete. A set that holds one exchange or target at two
/// priorities cannot be written at all and is refused before any write.
#[tokio::test]
async fn porkbun_priority_change_is_an_edit_in_place() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record_with(
        "example.org",
        "@",
        "MX",
        "mail.example.org",
        600,
        Some(10),
        None,
    );
    let sip = "_sip._tcp.example.org";
    control.insert_record_with(
        "example.org",
        sip,
        "SRV",
        "5 5060 sip.example.org",
        600,
        Some(1),
        None,
    );
    // A set with one exchange or target at two priorities: refused before any write.
    for (set, expect) in [
        (
            rr(
                "other.example.org",
                RecordType::MX,
                None,
                &["10 mx.example.net.", "20 mx.example.net."],
            ),
            Expect::Absent,
        ),
        (
            rr(
                "example.org",
                RecordType::MX,
                None,
                &["10 mail.example.org.", "20 mail.example.org."],
            ),
            Expect::Any,
        ),
        (
            rr(
                sip,
                RecordType::SRV,
                None,
                &["1 5 5060 sip.example.org.", "2 5 5060 sip.example.org."],
            ),
            Expect::Any,
        ),
    ] {
        let e = client.set_rrset(&zone(), &set, expect).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
        assert!(!e.is_retryable());
        let text = e.to_string();
        assert!(text.contains("cannot be written"), "{text}");
        // The refusal reads as one sentence: its words are one space apart.
        assert!(!text.contains("  "), "{text}");
    }
    assert_eq!(writes(&mock), 0);
    let ids: Vec<u64> = control.records().iter().map(|r| r.id).collect();

    // Only the priority changes: one edit each, the records keep their identifiers.
    for (set, owner, rtype, prio) in [
        (
            rr(
                "example.org",
                RecordType::MX,
                None,
                &["20 mail.example.org."],
            ),
            "example.org",
            "MX",
            20,
        ),
        (
            rr(sip, RecordType::SRV, None, &["2 5 5060 sip.example.org."]),
            sip,
            "SRV",
            2,
        ),
    ] {
        let before = writes(&mock);
        assert_eq!(
            client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
            SetOutcome::Replaced
        );
        assert_eq!(writes(&mock), before + 1);
        assert_eq!(mock.log().count(Some("POST"), CREATE), 0);
        assert_eq!(mock.log().count(Some("POST"), DELETE), 0);
        let records = control.records_at(owner, rtype);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].prio, Some(prio));
        assert!(ids.contains(&records[0].id));
        assert_eq!(
            client
                .get_rrset(&zone(), &dn(owner), set.rtype())
                .await
                .unwrap()
                .unwrap()
                .records(),
            set.records()
        );
    }
    // A priority change next to a new value: the new one is created, the old one edited.
    let both = rr(
        "example.org",
        RecordType::MX,
        None,
        &["30 mail.example.org.", "40 mx2.example.org."],
    );
    assert_eq!(
        client.set_rrset(&zone(), &both, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    let mut stored: Vec<(String, Option<u32>)> = control
        .records_at("example.org", "MX")
        .into_iter()
        .map(|r| (r.content, r.prio))
        .collect();
    stored.sort();
    assert_eq!(
        stored,
        [
            ("mail.example.org".to_owned(), Some(30)),
            ("mx2.example.org".to_owned(), Some(40))
        ]
    );
    // Another weight is another content: replaced as usual, creates before deletes.
    let reweighted = rr(sip, RecordType::SRV, None, &["1 6 5060 sip.example.org."]);
    assert_eq!(
        client
            .set_rrset(&zone(), &reweighted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        control.records_at(sip, "SRV")[0].content,
        "6 5060 sip.example.org"
    );
}

/// The read shows every record at the name, so a CNAME next to other data is refused after the
/// read and before any write, either way round.
#[tokio::test]
async fn porkbun_cname_and_other_data_are_refused_before_a_write() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", "a.example.org", "A", "192.0.2.1", 600);
    control.insert_record(
        "example.org",
        "c.example.org",
        "CNAME",
        "t.example.net",
        600,
    );
    let cname = rr(
        "a.example.org",
        RecordType::CNAME,
        None,
        &["t.example.net."],
    );
    let e = client
        .set_rrset(&zone(), &cname, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    let a = rr("c.example.org", RecordType::A, None, &["192.0.2.2"]);
    let e = client
        .set_rrset(&zone(), &a, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// Refusals before any request: the apex NS set is not writable, a type outside the list is
/// `UnsupportedRecordType` for every operation, a TTL below 60 and an expectation
/// about another name or type are `InvalidInput`, a name outside the zone is `NameOutsideZone`.
#[tokio::test]
async fn porkbun_record_refusals_send_nothing() {
    let (mock, client) = setup().await;
    let apex_ns = rr("example.org", RecordType::NS, None, &["ns1.example.net."]);
    let e = client
        .set_rrset(&zone(), &apex_ns, Expect::Any)
        .await
        .unwrap_err();
    // Unsupported since 0.5 (design section 3.4), `InvalidInput` before.
    assert_eq!(
        e.unsupported_part(),
        Some(zonewright::OperationPart::ApexNs),
        "{e:?}"
    );
    let e = client
        .delete_rrset(&zone(), &zone(), RecordType::NS, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");

    for rtype in [RecordType::SOA, RecordType::PTR, RecordType::ALIAS] {
        let e = client.get_rrset(&zone(), &name(), rtype).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{rtype}: {e:?}");
        let e = client
            .delete_rrset(&zone(), &name(), rtype, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{rtype}: {e:?}");
    }
    for ttl in [1, 59] {
        let set = rr("www.example.org", RecordType::A, Some(ttl), &["192.0.2.1"]);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{ttl}: {e:?}");
    }
    let a = rr("www.example.org", RecordType::A, None, &["192.0.2.1"]);
    let txt_set = rr("www.example.org", RecordType::TXT, None, &["\"v\""]);
    let e = client
        .set_rrset(&zone(), &a, Expect::Matches(&txt_set))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    let e = client
        .delete_rrset(
            &zone(),
            &dn("www.example.org"),
            RecordType::A,
            Expect::Absent,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    for (zone, owner) in [
        ("example.org", "example.net"),
        ("example.org", "badexample.org"),
        ("a.example.org", "b.example.org"),
    ] {
        let set = rr(owner, RecordType::A, None, &["192.0.2.1"]);
        let e = client
            .set_rrset(&dn(zone), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NameOutsideZone, "{e:?}");
        let e = client
            .get_rrset(&dn(zone), &dn(owner), RecordType::A)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NameOutsideZone, "{e:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());

    // The bounds themselves are accepted.
    for ttl in [600, 86_400] {
        let set = rr("www.example.org", RecordType::A, Some(ttl), &["192.0.2.1"]);
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
        assert_eq!(
            mock.control().records_at("www.example.org", "A")[0].ttl,
            ttl
        );
    }
}

/// Values the provider refuses or whose handling was not observed are refused after the read
/// and nothing is written; such a value already at the provider is kept as it is and a plain
/// value joins it.
#[tokio::test]
async fn porkbun_values_without_an_encoding_are_refused() {
    let (mock, client) = setup().await;
    for set in [
        rr("www.example.org", RecordType::TXT, None, &["\"\""]),
        rr("www.example.org", RecordType::MX, None, &["10 192.0.2.1."]),
        rr("www.example.org", RecordType::NS, None, &["192.0.2.1."]),
        // The root only in the observed null MX and SRV "no service".
        rr("www.example.org", RecordType::MX, None, &["10 ."]),
        rr(
            "_sip._tcp.example.org",
            RecordType::SRV,
            None,
            &["1 0 5060 ."],
        ),
        rr(
            "www.example.org",
            RecordType::CNAME,
            None,
            &["a\\.b.example.net."],
        ),
        rr(
            "www.example.org",
            RecordType::CAA,
            None,
            &["0 issue \"a\\\"b\""],
        ),
        rr(
            "www.example.org",
            RecordType::CAA,
            None,
            &["0 issue \"tab\\009\""],
        ),
        rr(
            "www.example.org",
            RecordType::HTTPS,
            None,
            &["1 . ipv6hint=2001:db8::1"],
        ),
    ] {
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);

    mock.control().insert_record(
        "example.org",
        "www.example.org",
        "TXT",
        "v=spf1 mx -all",
        600,
    );
    let read = client
        .get_rrset(&zone(), &dn("www.example.org"), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records()[0].as_str(), "\"v=spf1 mx -all\"");
    let mut members = read.records().to_vec();
    members.push(rdata(RecordType::TXT, "\"plain\""));
    let both = RrSet::new(dn("www.example.org"), RecordType::TXT, None, members).unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &both, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        stored(&mock, "www.example.org", "TXT"),
        ["\"plain\"", "v=spf1 mx -all"]
    );
}

/// The listing reports every rrset the API lists with the smallest TTL of each; the provider's
/// default NS records are not among them; a type the model does not know, a name it cannot hold
/// and two CNAME records at one name are in `skipped`, an unparseable value is non-canonical
/// data, and a type outside the record-level list is listed.
#[tokio::test]
async fn porkbun_listing_reports_skipped_sets() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_zone_defaults("example.org");
    control.insert_record("example.org", "www.example.org", "A", "192.0.2.1", 900);
    control.insert_record("example.org", "www.example.org", "A", "192.0.2.2", 600);
    control.insert_record("example.org", "odd.example.org", "A", "not an address", 600);
    control.insert_record("example.org", "x.example.org", "WEIRD", "whatever", 600);
    control.insert_record(
        "example.org",
        "two.example.org",
        "CNAME",
        "a.example.net",
        600,
    );
    control.insert_record(
        "example.org",
        "two.example.org",
        "CNAME",
        "b.example.net",
        600,
    );
    control.insert_record("example.org", "bad name", "A", "192.0.2.9", 600);
    control.insert_record(
        "example.org",
        "example.org",
        "ALIAS",
        "host.example.net",
        600,
    );
    let listing = client.list_rrsets(&zone()).await.unwrap();

    let get = |owner: &str, rtype: RecordType| {
        listing
            .rrsets
            .iter()
            .find(|s| s.name() == &dn(owner) && s.rtype() == rtype)
            .cloned()
    };
    assert_eq!(
        get("www.example.org", RecordType::A),
        Some(rr(
            "www.example.org",
            RecordType::A,
            Some(600),
            &["192.0.2.1", "192.0.2.2"]
        ))
    );
    assert_eq!(get("example.org", RecordType::NS), None);
    let odd = get("odd.example.org", RecordType::A).unwrap();
    assert!(!odd.records()[0].is_canonical());
    assert_eq!(odd.records()[0].as_str(), "not an address");
    let alias = get("example.org", RecordType::ALIAS).unwrap();
    assert_eq!(alias.records()[0].as_str(), "host.example.net.");

    let mut skipped: Vec<(String, String, SkipReason)> = listing
        .skipped
        .iter()
        .map(|s| (s.name.to_string(), s.type_name.clone(), s.reason))
        .collect();
    skipped.sort_by_key(|s| format!("{s:?}"));
    let mut expected = vec![
        (
            "example.org.".to_owned(),
            "A".to_owned(),
            SkipReason::UnsupportedName,
        ),
        (
            "two.example.org.".to_owned(),
            "CNAME".to_owned(),
            SkipReason::NotPlainRecords,
        ),
        (
            "x.example.org.".to_owned(),
            "WEIRD".to_owned(),
            SkipReason::UnknownType,
        ),
    ];
    expected.sort_by_key(|s| format!("{s:?}"));
    assert_eq!(skipped, expected);
    assert_eq!(listing.rrsets.len(), 3);
    assert_eq!(mock.log().count(Some("GET"), RETRIEVE), 1);
}

/// A listing or a read whose answer is not complete or not in the documented form is an error,
/// never a shorter result, and nothing is written after it.
#[tokio::test]
async fn porkbun_unreadable_listing_writes_nothing() {
    let (mock, client) = setup().await;
    let set = rr("www.example.org", RecordType::A, None, &["192.0.2.2"]);
    for body in [
        r#"{"status":"SUCCESS"}"#,
        r#"{"status":"SUCCESS","records":{}}"#,
        r#"{"status":"SUCCESS","records":[{"id":"1","name":"www.example.org","type":"A","content":"192.0.2.1","ttl":"600"}],"#,
    ] {
        mock.faults()
            .push(Fault::on("GET", RETRIEVE).respond(200, body));
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
        mock.faults()
            .push(Fault::on("GET", RETRIEVE).respond(200, body));
        let e = client.list_rrsets(&zone()).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
    }
    // A record the layer wants to delete, listed without an identifier, is refused before any
    // write.
    mock.faults().push(Fault::on("GET", RETRIEVE).respond(
        200,
        r#"{"status":"SUCCESS","records":[{"name":"www.example.org","type":"A","content":"192.0.2.1","ttl":"600"}]}"#,
    ));
    let e = client
        .delete_rrset(&zone(), &dn("www.example.org"), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// A record whose name the listing states in a form other than a fully qualified name in the
/// zone is never taken for a record of the name, so it is never deleted.
#[tokio::test]
async fn porkbun_names_must_be_fully_qualified() {
    let (mock, client) = setup().await;
    let body = serde_json::json!({"status": "SUCCESS", "records": [
        {"id": "7", "name": "_acme-challenge", "type": "TXT", "content": "AAA", "ttl": "600"},
        {"id": "8", "name": "_acme-challenge.example.net", "type": "TXT", "content": "AAA",
         "ttl": "600"},
    ]});
    mock.faults()
        .push(Fault::on("GET", RETRIEVE).respond(200, body.to_string()));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 0);
    // Upper case and a trailing dot are the same name.
    mock.control()
        .insert_record("example.org", NAME, "TXT", "BBB", 600);
    let body = serde_json::json!({"status": "SUCCESS", "records": [
        {"id": mock.control().records()[0].id.to_string(), "name": "_ACME-challenge.Example.org.",
         "type": "TXT", "content": "BBB", "ttl": "600"},
    ]});
    mock.faults()
        .push(Fault::on("GET", RETRIEVE).respond(200, body.to_string()));
    assert_eq!(
        remove(&client, "BBB").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().records().is_empty());
}

/// A record-level delete answered `INVALID_RECORD_ID` is done only when a new read no longer
/// finds the value.
#[tokio::test]
async fn porkbun_record_delete_not_found_reads_again() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let id = control.insert_record("example.org", www, "A", "192.0.2.1", 600);
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("POST", DELETE).run(move || hook.delete_record(id)));
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    control.insert_record("example.org", www, "A", "192.0.2.1", 600);
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("POST", DELETE).run(move || hook.recreate_domain("example.org")));
    let e = client
        .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.1"]);
}

/// Two clients sharing a `Context` replace one rrset at once: the second waits for the lock and
/// sees the first one's records.
#[tokio::test]
async fn porkbun_concurrent_record_writes_are_serialized() {
    let mock = PorkbunMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, KEY, SECRET, &ctx);
    let b = client_with(&mock, KEY, SECRET, &ctx);
    mock.faults()
        .push(Fault::on("POST", CREATE).delay(Duration::from_millis(300)));
    let www = "www.example.org";
    let first = rr(www, RecordType::A, None, &["192.0.2.1"]);
    let second = rr(www, RecordType::A, None, &["192.0.2.2"]);
    let zone = zone();
    let (ra, rb) = tokio::join!(
        a.set_rrset(&zone, &first, Expect::Absent),
        b.set_rrset(&zone, &second, Expect::Absent),
    );
    let outcomes = [ra.is_ok(), rb.is_ok()];
    assert_eq!(outcomes.iter().filter(|ok| **ok).count(), 1, "{outcomes:?}");
    assert_eq!(mock.control().records_at(www, "A").len(), 1);
}

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------

/// The connection check and the listings; writes nothing (`common::live::read_only`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_porkbun_read_only() {
    common::live::read_only(ProviderId::Porkbun).await;
}

/// A zone the account does not hold, an AAAA and an NS set, the bounds of the TTL
/// (`common::live::probes`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_porkbun_probes() {
    common::live::probes(ProviderId::Porkbun).await;
}

/// The provider's ID, for the live helpers.
const LIVE: ProviderId = ProviderId::Porkbun;

/// The smallest TTL the client writes, which every set that will change is written with: a
/// changed or deleted rrset can be served from a cache for up to the TTL it had (section 3 of
/// `TESTING_PROVIDERS.md`).
const LIVE_TTL: u32 = 600;

/// The TTL the changes of the TTL alone ask for.
const LIVE_RAISED_TTL: u32 = 900;

/// Adds and removes two values under a generated label in the zone the maintainer names, and
/// removes exactly the values it added afterwards, also when the body failed. After the adds and
/// after the last removal the zone's name servers are asked (`common::live::dns`).
///
/// About 14 requests to the API and two questions to the name servers; with the client's
/// spacing of one request a second about 35 seconds (the runs of 2026-12-06 and 2026-12-07,
/// without it, took 19.5 s and 20.9 s).
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_porkbun_add_and_remove() {
    let (client, zone) = common::live::client(LIVE);
    let tag = common::live::random_u64();
    let name = zone.prepend(&format!("_zw-live-{tag:016x}")).unwrap();
    let values = [
        txt(&format!("zw-live-{tag:016x}-a")),
        txt(&format!("zw-live-{tag:016x}-b")),
    ];
    common::live::announce("add_and_remove", &[&name]);
    let body = {
        let (client, zone, name, values) =
            (client.clone(), zone.clone(), name.clone(), values.clone());
        tokio::spawn(async move {
            let report = client.check([&zone]).await.unwrap();
            assert!(report.credentials_verified);
            assert!(report.zones[0].found, "{report:?}");
            let [a, b] = &values;
            common::live::stop_if_rate_refused("add_and_remove");
            assert_eq!(
                client.add_txt_value(&zone, &name, a, None).await.unwrap(),
                AddOutcome::Created
            );
            common::live::stop_if_rate_refused("add_and_remove");
            assert_eq!(
                client.add_txt_value(&zone, &name, b, None).await.unwrap(),
                AddOutcome::Appended
            );
            common::live::stop_if_rate_refused("add_and_remove");
            assert_eq!(
                client.add_txt_value(&zone, &name, b, None).await.unwrap(),
                AddOutcome::AlreadyPresent
            );
            // What the API accepted is what the zone's name servers serve.
            common::live::dns(
                LIVE,
                &zone,
                &name,
                RecordType::TXT,
                common::live::Dns::Exact(values.iter().map(|v| v.to_data().unwrap()).collect()),
            )
            .await;
            common::live::stop_if_rate_refused("add_and_remove");
            assert_eq!(
                client.remove_txt_value(&zone, &name, a).await.unwrap(),
                RemoveOutcome::Removed
            );
            common::live::stop_if_rate_refused("add_and_remove");
            assert_eq!(
                client.remove_txt_value(&zone, &name, a).await.unwrap(),
                RemoveOutcome::NotPresent
            );
            common::live::stop_if_rate_refused("add_and_remove");
            assert_eq!(
                client.remove_txt_value(&zone, &name, b).await.unwrap(),
                RemoveOutcome::RrsetDeleted
            );
            common::live::dns(
                LIVE,
                &zone,
                &name,
                RecordType::TXT,
                common::live::Dns::Exact(Vec::new()),
            )
            .await;
        })
    };
    let outcome = common::live::body_ended("add_and_remove", &[&name], body.await);
    // Cleanup: exactly the values this test added, with the value operations.
    let mut cleanup = Vec::new();
    for value in &values {
        if !common::live::cleanup_may_send(&mut cleanup, &format!("{name} TXT")) {
            continue;
        }
        if let Err(e) = client.remove_txt_value(&zone, &name, value).await {
            common::live::note(&e);
            cleanup.push(format!("{name} TXT: {e}"));
        }
    }
    common::live::report_cleanup("add_and_remove", &cleanup);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}

/// A record-level round trip on a name it creates under a generated label in the zone the
/// maintainer names: create, read, list, replace, an unchanged repeat, a change of the TTL
/// alone, delete. After the create, after each replacement and after the delete, the zone's
/// name servers are asked for the set (`common::live::dns`). Afterwards it deletes the A rrset
/// at that name, which only this test wrote, also when the body failed.
///
/// The set is written with the smallest TTL the client takes, 600: a name server that answers a
/// changed or deleted set from a cache can do so for up to that long, which the propagation
/// timeout of the metadata (600 s) covers. About 20 requests and four questions to the name
/// servers; with the client's spacing of one request a second about 40 seconds when they serve
/// each change at once (the run of 2026-12-07, without it, took 29.2 s).
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_porkbun_record_round_trip() {
    let (client, zone) = common::live::client(LIVE);
    let tag = common::live::random_u64();
    let name = zone.prepend(&format!("zw-live-{tag:016x}")).unwrap();
    let set = |ttl: Option<u32>, texts: &[&str]| {
        RrSet::new(
            name.clone(),
            RecordType::A,
            ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
            texts.iter().map(|t| rdata(RecordType::A, t)),
        )
        .unwrap()
    };
    let first = set(Some(LIVE_TTL), &["192.0.2.1", "192.0.2.2"]);
    // A replacement without a TTL keeps the set's.
    let second = set(None, &["192.0.2.2", "192.0.2.3"]);
    let second_as_read = second.clone().with_ttl(first.ttl());
    let third = set(Some(LIVE_RAISED_TTL), &["192.0.2.2", "192.0.2.3"]);
    common::live::announce("record_round_trip", &[&name]);

    let body = {
        let (client, zone, name) = (client.clone(), zone.clone(), name.clone());
        tokio::spawn(async move {
            let served = |records: &[RecordData]| {
                common::live::dns(
                    LIVE,
                    &zone,
                    &name,
                    RecordType::A,
                    common::live::Dns::Exact(records.to_vec()),
                )
            };
            assert_eq!(
                client
                    .set_rrset(&zone, &first, Expect::Absent)
                    .await
                    .unwrap(),
                SetOutcome::Created
            );
            let read = client.get_rrset(&zone, &name, RecordType::A).await.unwrap();
            assert_eq!(read.as_ref(), Some(&first));
            let listing = client.list_rrsets(&zone).await.unwrap();
            assert!(listing.rrsets.contains(&first), "{listing:?}");
            served(first.records()).await;
            common::live::stop_if_rate_refused("record_round_trip");
            assert_eq!(
                client
                    .set_rrset(&zone, &second, Expect::Matches(&first))
                    .await
                    .unwrap(),
                SetOutcome::Replaced
            );
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                Some(second_as_read.clone())
            );
            common::live::stop_if_rate_refused("record_round_trip");
            assert_eq!(
                client.set_rrset(&zone, &second, Expect::Any).await.unwrap(),
                SetOutcome::Unchanged
            );
            served(second.records()).await;
            common::live::stop_if_rate_refused("record_round_trip");
            assert_eq!(
                client.set_rrset(&zone, &third, Expect::Any).await.unwrap(),
                SetOutcome::Replaced
            );
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                Some(third.clone())
            );
            served(third.records()).await;
            common::live::stop_if_rate_refused("record_round_trip");
            assert_eq!(
                client
                    .delete_rrset(&zone, &name, RecordType::A, Expect::Matches(&third))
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
    let outcome = common::live::body_ended("record_round_trip", &[&name], body.await);

    // Cleanup: the A rrset at the generated name, which nothing but this test wrote.
    let mut left = Vec::new();
    if common::live::cleanup_may_send(&mut left, &format!("{name} A"))
        && let Err(e) = client
            .delete_rrset(&zone, &name, RecordType::A, Expect::Any)
            .await
    {
        common::live::note(&e);
        left.push(format!("{name} A: {e}"));
    }
    common::live::report_cleanup("record_round_trip", &left);
    if let Err(e) = outcome {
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

    /// True when a request since `mark` was a write (anything but a `GET`: the client reads with
    /// `GET` and writes with `POST`).
    fn wrote(&self, mark: usize) -> bool {
        self.since(mark).iter().any(|(method, _)| method != "GET")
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
            LIVE,
            &zone,
            &name,
            rtype,
            common::live::Dns::Exact(expected),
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

/// `live_served`, or, without the name servers (the twin), a printed line and `true`.
#[allow(clippy::print_stderr)]
async fn served(
    dns: bool,
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    expected: Vec<RecordData>,
) -> bool {
    if !dns {
        eprintln!("live: dns: NOT ASKED for {name} {rtype} (run without the name servers)");
        return true;
    }
    live_served(zone, name, rtype, expected).await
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

/// The TXT values of the assumptions: a plain one and one for each class of text the client
/// writes with quotes and escapes (`records.rs`, "TXT content").
fn live_txt_values(tag: &str) -> [Txt; 8] {
    [
        txt(&format!("zw-live-{tag}")),
        txt(&format!("zw-live {tag} two words; k=v")),
        txt(&format!("zw-live-{tag} a \"quoted\" word")),
        txt(&format!("zw-live-{tag} back\\slash \\\\ two")),
        txt(&format!("zw-live-{tag} café ünïcode")),
        txt(&format!("  zw-live-{tag} edge spaces  ")),
        txt(&format!("zw-live-{tag}  two  inner  spaces")),
        // A two-octet character divided between the first and the second character-string.
        txt(&format!("{}é{}", "x".repeat(254), "y".repeat(100))),
    ]
}

/// What a run of the assumptions writes, built once for the run and for its cleanup.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    base: DomainName,
    tag: String,
    /// The address of the name the targets inside the zone point at.
    host: DomainName,
    txt_name: DomainName,
    /// The name of the value operations of step 8, and their values.
    value_name: DomainName,
    txt_values: Vec<Txt>,
    sets: Vec<RrSet>,
    /// The name of the refusals of step 7, which must write nothing.
    refused_name: DomainName,
    /// The experiment of step 11, under a label of its own.
    experiment: [RrSet; 2],
}

impl Plan {
    fn new(zone: &DomainName, prefix: &str) -> Plan {
        let tag = format!("{:016x}", common::live::random_u64());
        let base = zone.prepend(&format!("{prefix}-{tag}")).unwrap();
        assert_ne!(&base, zone);
        // `prepend` takes one label, and some of the names below have two.
        let owner = |labels: &str| {
            labels
                .rsplit('.')
                .fold(base.clone(), |name, label| name.prepend(label).unwrap())
        };
        let set = |name: DomainName, rtype: RecordType, ttl: Option<u32>, texts: &[String]| {
            RrSet::new(
                name,
                rtype,
                ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
                texts.iter().map(|t| rdata(rtype, t)),
            )
            .unwrap()
        };
        let ttl = Some(LIVE_TTL);
        let host = owner("host");
        let experiment_base = zone
            .prepend(&format!("{prefix}-{:016x}", common::live::random_u64()))
            .unwrap();
        assert_ne!(experiment_base, base);
        let experiment = [
            set(
                experiment_base.prepend("asked-first").unwrap(),
                RecordType::A,
                ttl,
                &["192.0.2.30".to_owned()],
            ),
            set(
                experiment_base.prepend("*").unwrap(),
                RecordType::A,
                ttl,
                &["192.0.2.31".to_owned()],
            ),
        ];
        let txt_values = live_txt_values(&tag);
        let txt_name = owner("txt");
        let sets: Vec<RrSet> = vec![
            // The address of the name the targets inside the zone point at; written first.
            set(
                host.clone(),
                RecordType::A,
                ttl,
                &["192.0.2.1".to_owned(), "192.0.2.2".to_owned()],
            ),
            // The one set without a TTL: the client's configured one.
            set(owner("*"), RecordType::A, None, &["192.0.2.20".to_owned()]),
            set(
                owner("v6"),
                RecordType::AAAA,
                ttl,
                &["2001:db8::10".to_owned(), "2001:db8::11".to_owned()],
            ),
            set(
                base.clone(),
                RecordType::CAA,
                ttl,
                &[
                    "0 issue \"letsencrypt.org\"".to_owned(),
                    "0 issuewild \"ca.example.net\"".to_owned(),
                ],
            ),
            set(
                owner("caa-iodef"),
                RecordType::CAA,
                ttl,
                &["0 iodef \"mailto:security@example.net\"".to_owned()],
            ),
            set(
                owner("caa-critical"),
                RecordType::CAA,
                ttl,
                &["128 issue \"ca.example.net\"".to_owned()],
            ),
            set(
                owner("alias"),
                RecordType::CNAME,
                ttl,
                &["target.example.net.".to_owned()],
            ),
            set(
                owner("alias-in"),
                RecordType::CNAME,
                ttl,
                &[host.to_string()],
            ),
            set(
                owner("alias-apex"),
                RecordType::CNAME,
                ttl,
                &[zone.to_string()],
            ),
            set(
                owner("mx"),
                RecordType::MX,
                ttl,
                &[format!("10 {host}"), "20 mx.example.net.".to_owned()],
            ),
            set(
                owner("mx-apex"),
                RecordType::MX,
                ttl,
                &[format!("10 {zone}")],
            ),
            set(
                owner("sub"),
                RecordType::NS,
                ttl,
                &[host.to_string(), "ns.zw-live.example.net.".to_owned()],
            ),
            set(owner("sub-apex"), RecordType::NS, ttl, &[zone.to_string()]),
            // DS at the delegation `sub` (its NS set is written above): taken there, refused at a
            // name without NS (observed on 2026-12-09).
            set(
                owner("sub"),
                RecordType::DS,
                ttl,
                &[
                    format!("12345 13 2 {}", "0123456789abcdef".repeat(4)),
                    format!("54321 8 2 {}", "fedcba9876543210".repeat(4)),
                ],
            ),
            set(
                owner("_svc._tcp"),
                RecordType::SRV,
                ttl,
                &[
                    format!("10 20 5060 {host}"),
                    "20 0 5061 sip.example.net.".to_owned(),
                ],
            ),
            set(
                owner("_apex._tcp"),
                RecordType::SRV,
                ttl,
                &[format!("10 20 5060 {zone}")],
            ),
            set(
                owner("_25._tcp"),
                RecordType::TLSA,
                ttl,
                &["3 1 1 0A1B2C3D".to_owned(), "3 1 1 0A1B2C3D4E".to_owned()],
            ),
            // The forms the probe of 2026-12-07 showed the API to store and serve.
            set(
                owner("sshfp"),
                RecordType::SSHFP,
                ttl,
                &[
                    format!("1 1 {}", "0123456789abcdef".repeat(2) + "01234567"),
                    format!("4 2 {}", "0123456789abcdef".repeat(4)),
                ],
            ),
            set(
                owner("https"),
                RecordType::HTTPS,
                ttl,
                &["1 . alpn=h2".to_owned(), "2 . alpn=h3".to_owned()],
            ),
            set(
                owner("svcb"),
                RecordType::SVCB,
                ttl,
                &[
                    "1 svc.example.net. port=8443".to_owned(),
                    format!("2 {host} port=8444"),
                ],
            ),
            // The smallest TTL the client takes, 60: the one the account was observed to store.
            set(
                owner("ttl-min"),
                RecordType::A,
                Some(60),
                &["192.0.2.60".to_owned()],
            ),
            RrSet::new(
                txt_name.clone(),
                RecordType::TXT,
                Some(RrsetTtl::from_secs(LIVE_TTL).unwrap()),
                txt_values.iter().map(|v| v.to_data().unwrap()),
            )
            .unwrap(),
        ];
        Plan {
            zone: zone.clone(),
            refused_name: owner("refused"),
            value_name: owner("txt-values"),
            base,
            tag,
            host,
            txt_name,
            txt_values: txt_values.to_vec(),
            sets,
            experiment,
        }
    }

    /// Every (name, type) the run may write: the cleanup list. The refusals write nothing; their
    /// names are cleaned up all the same.
    fn created(&self) -> Vec<(DomainName, RecordType)> {
        let mut created: Vec<(DomainName, RecordType)> = self
            .sets
            .iter()
            .map(|s| (s.name().clone(), s.rtype()))
            .collect();
        for rtype in [
            RecordType::A,
            RecordType::CAA,
            RecordType::HTTPS,
            RecordType::MX,
            RecordType::NS,
            RecordType::TXT,
        ] {
            created.push((self.refused_name.clone(), rtype));
        }
        created.push((self.value_name.clone(), RecordType::TXT));
        created.push((common::live::kept_txt_name(&self.base), RecordType::TXT));
        created.extend(
            self.experiment
                .iter()
                .map(|s| (s.name().clone(), s.rtype())),
        );
        // DS sets are deleted before the NS sets of their names, as the probe of 2026-12-09
        // deleted them (whether Porkbun deletes an NS record under a DS was not tried).
        created.sort_by_key(|(_, rtype)| *rtype != RecordType::DS);
        created
    }

    /// The labels the run writes under.
    fn labels(&self) -> [DomainName; 2] {
        [
            self.base.clone(),
            self.experiment[0].name().parent().unwrap(),
        ]
    }

    /// The set of the plan at `what` (labels below the base, `""` for the base) and `rtype`.
    fn find(&self, what: &str, rtype: RecordType) -> RrSet {
        let name = if what.is_empty() {
            self.base.clone()
        } else {
            what.rsplit('.').fold(self.base.clone(), |name, label| {
                name.prepend(label).unwrap()
            })
        };
        self.sets
            .iter()
            .find(|s| s.name() == &name && s.rtype() == rtype)
            .unwrap()
            .clone()
    }
}

/// The two clients of a run, of different contexts (so with name locks of their own).
struct Clients {
    client: Arc<AnyProvider>,
    other: Arc<AnyProvider>,
}

/// The items of the assumptions (`TESTING_PROVIDERS.md`, section 6), run by
/// `live_porkbun_assumptions` against the live API and by
/// `porkbun_assumptions_steps_hold_against_the_mock` against the mock. Returns what did not
/// hold. `dns` asks the zone's name servers; without it every question is printed as not asked.
/// The documentation of the live test says what each item does. Every write whose outcome can be
/// unknown (`maybe_applied`) goes through `common::live::settle`.
// The output of a run is its record.
#[allow(clippy::print_stderr, clippy::too_many_lines)]
async fn assumptions_steps(
    plan: Plan,
    clients: Clients,
    requests: Requests,
    dns: bool,
) -> Vec<String> {
    const TEST: &str = "assumptions";
    /// Name-server questions that may fail before the rest are skipped: each failed one waits
    /// for the whole propagation timeout.
    const DNS_FAILURES: usize = 2;

    let Clients { client, other } = clients;
    let capabilities = LIVE.meta().capabilities;
    let zone = plan.zone.clone();
    let (base, host, tag) = (&plan.base, &plan.host, &plan.tag);
    let (txt_name, refused_name) = (&plan.txt_name, &plan.refused_name);
    let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
        panic!("the client's record types are not a list");
    };
    // Every type the capabilities say the client writes has a set.
    for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
        assert!(
            plan.sets.iter().any(|s| s.rtype() == *rtype),
            "no set of type {rtype}"
        );
    }
    for s in &plan.sets {
        assert!(capabilities.can_write(s.rtype()), "{}", s.rtype());
        assert!(s.name() != &zone, "a set at the zone itself");
    }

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
    let delegation = |name: &DomainName, rtype: RecordType| {
        eprintln!(
            "live: dns: SKIPPED for {name} {rtype} (a delegation is answered with a referral)"
        );
    };
    let rd = |rtype: RecordType, texts: &[String]| -> Vec<RecordData> {
        texts.iter().map(|t| rdata(rtype, t)).collect()
    };

    // 1. The zone itself, read only.
    let report = client.check([&zone]).await.unwrap();
    assert!(
        report.credentials_verified && report.zones[0].found,
        "{report:?}"
    );
    eprintln!(
        "live: {TEST}: the zone's SOA is not read: the API lists none (the client does not offer \
         the type)"
    );
    let apex_ns = client.get_rrset(&zone, &zone, RecordType::NS).await;
    eprintln!("live: {TEST}: the zone's NS rrset reads as {apex_ns:?}");
    match &apex_ns {
        Ok(Some(apex_ns)) => {
            note(
                apex_ns.records().iter().all(RecordData::is_canonical),
                "the zone's NS rrset holds non-canonical data".to_owned(),
            );
            // An observation, not a step that can fail: on 2026-12-07 the API listed
            // `<city>.porkbun.com.` at the apex while the name servers serve
            // `<city>.ns.porkbun.com.` (`records.rs`). Both sets are printed: the API's above,
            // the servers' answers by `observe`, which waits 10 s at most.
            eprintln!(
                "live: {TEST}: the zone's NS rrset as the name servers serve it, compared with \
                 the API's {:?}:",
                apex_ns.records()
            );
            observe(
                dns,
                &zone,
                &zone,
                RecordType::NS,
                apex_ns.records().to_vec(),
                Duration::from_secs(10),
            )
            .await;
        }
        Ok(None) => eprintln!(
            "live: {TEST}: the API lists no NS rrset at the zone: the provider's default NS \
             records are excluded from `/dns/retrieve` (documented)"
        ),
        Err(e) => {
            note(false, format!("the zone's NS rrset cannot be read: {e:?}"));
        }
    }

    // 2. Every set: created, read back equal and canonical, unchanged on a repeat.
    let mut written: Vec<RrSet> = Vec::new();
    for set in &plan.sets {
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
        // The set as it is now, with the TTL the provider stated.
        written.push(match &read {
            Ok(Some(read)) => set.clone().with_ttl(read.ttl()),
            _ => set.clone(),
        });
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
        } else if let Ok(Some(read)) = &read {
            eprintln!(
                "live: {TEST}: {name} {rtype} written without a TTL reads {:?}",
                read.ttl()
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

    // 3. The listing of the zone.
    let mark = requests.mark();
    let listing = client.list_rrsets(&zone).await;
    eprintln!(
        "live: {TEST}: the listing: {:?}, sent {}",
        listing
            .as_ref()
            .map(|l| (l.rrsets.len(), l.skipped.len()))
            .map_err(ToString::to_string),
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
                .filter(|l| l.name().is_within(base))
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
                note(
                    below
                        .iter()
                        .any(|listed| listed.same_records(set) && listed.ttl() == set.ttl()),
                    format!(
                        "{} {} is not in the listing as written, with TTL {:?}",
                        set.name(),
                        set.rtype(),
                        set.ttl()
                    ),
                );
            }
            note(
                below.len() == written.len(),
                format!(
                    "the listing holds {} rrsets under the label, {} were written",
                    below.len(),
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
            delegation(name, rtype);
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

    // 5. Replacements that keep the TTL, one set of every writable type, each read back and
    // asked at the name servers. A replacement that held takes the place of its set in
    // `written`.
    let moved = |what: &str, rtype: RecordType, records: Vec<RecordData>| {
        RrSet::new(plan.find(what, rtype).name().clone(), rtype, None, records).unwrap()
    };
    let mut txt_after: Vec<RecordData> = plan.find("txt", RecordType::TXT).records().to_vec();
    if let Some(first) = txt_after.first_mut() {
        *first = txt(&format!("zw-live-{tag}-changed")).to_data().unwrap();
    }
    let mut replaced_types = Vec::new();
    for after in [
        // Keeps one member and loses another.
        moved(
            "host",
            RecordType::A,
            rd(
                RecordType::A,
                &["192.0.2.2".to_owned(), "192.0.2.3".to_owned()],
            ),
        ),
        moved(
            "v6",
            RecordType::AAAA,
            rd(
                RecordType::AAAA,
                &["2001:db8::11".to_owned(), "2001:db8::12".to_owned()],
            ),
        ),
        // A CAA value changes.
        moved(
            "",
            RecordType::CAA,
            rd(
                RecordType::CAA,
                &[
                    "0 issue \"letsencrypt.org\"".to_owned(),
                    "0 issuewild \"ca2.example.net\"".to_owned(),
                ],
            ),
        ),
        // A target changes: an edit in place.
        moved(
            "alias",
            RecordType::CNAME,
            rd(RecordType::CNAME, &[host.to_string()]),
        ),
        // An exchange changes, its priority stays.
        moved(
            "mx",
            RecordType::MX,
            rd(
                RecordType::MX,
                &[format!("10 {host}"), "20 mx2.example.net.".to_owned()],
            ),
        ),
        // A name server of the delegation changes.
        moved(
            "sub",
            RecordType::NS,
            rd(
                RecordType::NS,
                &[host.to_string(), "ns2.zw-live.example.net.".to_owned()],
            ),
        ),
        // One DS of the delegation changes.
        moved(
            "sub",
            RecordType::DS,
            rd(
                RecordType::DS,
                &[
                    format!("12345 13 2 {}", "0123456789abcdef".repeat(4)),
                    format!("54321 13 2 {}", "fedcba9876543210".repeat(4)),
                ],
            ),
        ),
        // A port changes.
        moved(
            "_svc._tcp",
            RecordType::SRV,
            rd(
                RecordType::SRV,
                &[
                    format!("10 20 5070 {host}"),
                    "20 0 5061 sip.example.net.".to_owned(),
                ],
            ),
        ),
        // The association data of one member changes.
        moved(
            "_25._tcp",
            RecordType::TLSA,
            rd(
                RecordType::TLSA,
                &["3 1 1 0A1B2C3D".to_owned(), "3 1 1 0A1B2C3D5F".to_owned()],
            ),
        ),
        // One value of the TXT set changes.
        moved("txt", RecordType::TXT, txt_after),
        moved(
            "sshfp",
            RecordType::SSHFP,
            rd(
                RecordType::SSHFP,
                &[
                    format!("1 1 {}", "0123456789abcdef".repeat(2) + "01234567"),
                    format!("4 2 {}", "fedcba9876543210".repeat(4)),
                ],
            ),
        ),
        moved(
            "https",
            RecordType::HTTPS,
            rd(
                RecordType::HTTPS,
                &["1 . alpn=h2".to_owned(), "3 . alpn=h3".to_owned()],
            ),
        ),
        moved(
            "svcb",
            RecordType::SVCB,
            rd(
                RecordType::SVCB,
                &[
                    "1 svc.example.net. port=8443".to_owned(),
                    "2 svc2.example.net. port=8445".to_owned(),
                ],
            ),
        ),
    ] {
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
        let read = client.get_rrset(&zone, name, rtype).await;
        eprintln!("live: {TEST}: after the replacement {name} {rtype} reads {read:?}");
        let ok = matches!(outcome, Ok(SetOutcome::Replaced))
            && matches!(&read, Ok(Some(read)) if read.same_records(&after));
        note(
            ok,
            format!("the replacement of {name} {rtype} did not hold"),
        );
        if let Ok(Some(read)) = &read {
            note(
                read.ttl() == secs(LIVE_TTL),
                format!(
                    "{name} {rtype} replaced without a TTL reads {:?}, the set had {LIVE_TTL}",
                    read.ttl()
                ),
            );
        }
        if !ok {
            continue;
        }
        replaced_types.push(rtype);
        if let Some(slot) = written.get_mut(position) {
            *slot = after.clone().with_ttl(secs(LIVE_TTL));
        }
        if rtype == RecordType::NS {
            delegation(name, rtype);
        } else if dns_failures < DNS_FAILURES
            && !served(dns, &zone, name, rtype, after.records().to_vec()).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve {name} {rtype} as replaced"),
            );
        }
    }
    for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
        note(
            replaced_types.contains(rtype),
            format!("no replacement of a set of type {rtype} held"),
        );
    }

    // 5, last part. The MX set in which an exchange changes only its priority: an edit of
    // that record's `prio` in place (observed on 2026-12-07), read back and asked at the name
    // servers.
    if let Some(mx) = written
        .iter()
        .find(|w| w.name() == plan.find("mx", RecordType::MX).name() && w.rtype() == RecordType::MX)
        .cloned()
    {
        let reprioritized = RrSet::new(
            mx.name().clone(),
            RecordType::MX,
            None,
            mx.records().iter().map(|r| {
                let text = r.as_str();
                match text.strip_prefix("10 ") {
                    Some(exchange) => rdata(RecordType::MX, &format!("30 {exchange}")),
                    None => r.clone(),
                }
            }),
        )
        .unwrap();
        let mark = requests.mark();
        let outcome = common::live::settle_set(
            TEST,
            "priority change",
            &client,
            &zone,
            &reprioritized,
            SetOutcome::Replaced,
            || client.set_rrset(&zone, &reprioritized, Expect::Any),
        )
        .await;
        eprintln!(
            "live: {TEST}: a priority change only on {} MX: {outcome:?}, sent {}",
            mx.name(),
            requests.sent(mark)
        );
        let read = client.get_rrset(&zone, mx.name(), RecordType::MX).await;
        eprintln!(
            "live: {TEST}: after the priority change {} MX reads {read:?}",
            mx.name()
        );
        let ok = matches!(outcome, Ok(SetOutcome::Replaced))
            && matches!(&read, Ok(Some(read)) if read.same_records(&reprioritized));
        note(ok, "a priority change only did not hold".to_owned());
        if ok {
            if let Some(slot) = written
                .iter_mut()
                .find(|w| w.name() == mx.name() && w.rtype() == RecordType::MX)
            {
                *slot = reprioritized.clone().with_ttl(mx.ttl());
            }
            if dns_failures < DNS_FAILURES
                && !served(
                    dns,
                    &zone,
                    mx.name(),
                    RecordType::MX,
                    reprioritized.records().to_vec(),
                )
                .await
            {
                dns_failures += 1;
                note(
                    false,
                    format!(
                        "the name servers do not serve {} MX after the priority change",
                        mx.name()
                    ),
                );
            }
        }
    }

    // 6. A change of the TTL alone, on one set of every type and on each kind of CAA.
    let mut retuned_types = Vec::new();
    for (what, rtype) in [
        ("host", RecordType::A),
        ("v6", RecordType::AAAA),
        ("", RecordType::CAA),
        ("caa-iodef", RecordType::CAA),
        ("caa-critical", RecordType::CAA),
        ("alias", RecordType::CNAME),
        ("mx", RecordType::MX),
        ("sub", RecordType::NS),
        ("sub", RecordType::DS),
        ("_svc._tcp", RecordType::SRV),
        ("_25._tcp", RecordType::TLSA),
        ("txt", RecordType::TXT),
        ("sshfp", RecordType::SSHFP),
        ("https", RecordType::HTTPS),
        ("svcb", RecordType::SVCB),
    ] {
        let wanted = plan.find(what, rtype);
        let name = wanted.name();
        let Some(position) = written
            .iter()
            .position(|w| w.name() == name && w.rtype() == rtype)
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
        // A TTL change reads back with the new TTL only when applied; the settle compares the
        // records, which stay, so it is checked by the read below.
        let outcome = common::live::settle(
            TEST,
            "TTL change",
            &client,
            &zone,
            name,
            rtype,
            |read: Option<&RrSet>| read.is_some_and(|r| r == &retuned),
            SetOutcome::Replaced,
            || client.set_rrset(&zone, &retuned, Expect::Any),
        )
        .await;
        eprintln!(
            "live: {TEST}: TTL alone on {name} {rtype}: {outcome:?}, sent {}",
            requests.sent(mark)
        );
        let read = client.get_rrset(&zone, name, rtype).await;
        eprintln!("live: {TEST}: after the TTL change {name} {rtype} reads {read:?}");
        let ok = matches!(outcome, Ok(SetOutcome::Replaced))
            && matches!(&read, Ok(Some(read)) if read == &retuned);
        note(
            ok,
            format!("a TTL change of {name} {rtype} did not leave the set with the new TTL"),
        );
        if ok {
            retuned_types.push(rtype);
            if let Some(slot) = written.get_mut(position) {
                *slot = retuned.clone();
            }
            // The edit states `content` and `prio` again: what is served must not change.
            if rtype == RecordType::NS {
                delegation(name, rtype);
            } else if dns_failures < DNS_FAILURES
                && !served(dns, &zone, name, rtype, retuned.records().to_vec()).await
            {
                dns_failures += 1;
                note(
                    false,
                    format!("the name servers do not serve {name} {rtype} after the TTL change"),
                );
            }
        }
    }
    for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
        note(
            retuned_types.contains(rtype),
            format!("no TTL change of a set of type {rtype} held"),
        );
    }

    // 7. What the client refuses before any write.
    {
        let mut refused = |what: &str, outcome: Result<(), Error>, mark: usize| {
            let kind = outcome.as_ref().err().map(Error::kind);
            eprintln!(
                "live: {TEST}: refusal of {what}: {kind:?}, sent {}",
                requests.sent(mark)
            );
            note(
                matches!(
                    kind,
                    Some(ErrorKind::InvalidInput | ErrorKind::UnsupportedRecordType)
                ) && !requests.wrote(mark),
                format!("{what} was not refused before a write: {outcome:?}"),
            );
        };
        let one = |rtype: RecordType, ttl: Option<u32>, text: &str| {
            RrSet::new(
                refused_name.clone(),
                rtype,
                ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
                [rdata(rtype, text)],
            )
            .unwrap()
        };
        for (what, value) in [("an empty TXT value", Txt::new("").unwrap())] {
            let as_set = RrSet::new(
                refused_name.clone(),
                RecordType::TXT,
                None,
                [value.to_data().unwrap()],
            )
            .unwrap();
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            let outcome = client.set_rrset(&zone, &as_set, Expect::Any).await;
            refused(
                &format!("{what} through set_rrset"),
                outcome.map(|_| ()),
                mark,
            );
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            let outcome = client
                .add_txt_value(&zone, refused_name, &value, None)
                .await;
            refused(
                &format!("{what} through add_txt_value"),
                outcome.map(|_| ()),
                mark,
            );
        }
        for (what, set) in [
            ("a TTL of 59", one(RecordType::A, Some(59), "192.0.2.40")),
            (
                "a TTL of 86401",
                one(RecordType::A, Some(86_401), "192.0.2.40"),
            ),
            (
                "a CAA value with a control octet",
                one(
                    RecordType::CAA,
                    Some(LIVE_TTL),
                    "0 issue \"ca\\009example\"",
                ),
            ),
            (
                "a CAA value with a double quote",
                one(RecordType::CAA, Some(LIVE_TTL), "0 issue \"ca\\\"example\""),
            ),
            (
                "an MX exchange that reads as an IPv4 address",
                one(RecordType::MX, Some(LIVE_TTL), "10 192.0.2.1."),
            ),
            (
                "an NS target that reads as an IPv4 address",
                one(RecordType::NS, Some(LIVE_TTL), "192.0.2.1."),
            ),
            (
                "an HTTPS set with ipv6hint",
                one(
                    RecordType::HTTPS,
                    Some(LIVE_TTL),
                    "1 . ipv6hint=2001:db8::1",
                ),
            ),
            (
                "a PTR set",
                one(RecordType::PTR, Some(LIVE_TTL), "host.example.net."),
            ),
        ] {
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            let outcome = client.set_rrset(&zone, &set, Expect::Any).await;
            refused(what, outcome.map(|_| ()), mark);
        }
    }

    // 8. TXT value operations at a name of their own: the values added one by one, read back,
    // served, one more added by two clients at once, then all removed.
    {
        let (value_name, values) = (&plan.value_name, &plan.txt_values);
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
                value_name,
                value,
                true,
                expected,
                || client.add_txt_value(&zone, value_name, value, None),
            )
            .await;
            eprintln!("live: {TEST}: add value {index} at {value_name}: {added:?}");
            added_all &= note(
                matches!(&added, Ok(outcome) if *outcome == expected),
                format!("add value {index} at {value_name}: {added:?}"),
            );
        }
        let mut data: Vec<RecordData> = values.iter().map(|v| v.to_data().unwrap()).collect();
        let read = client.get_rrset(&zone, value_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: the values at {value_name} read {read:?}");
        note(
            matches!(&read, Ok(Some(read)) if read.records().len() == data.len()
                && data.iter().all(|d| read.contains(d))),
            format!("the values at {value_name} do not read back as added"),
        );
        if added_all
            && dns_failures < DNS_FAILURES
            && !served(dns, &zone, value_name, RecordType::TXT, data.clone()).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve the values at {value_name}"),
            );
        }
        // Two clients that do not share a lock add the same value at once: the provider refuses
        // the second create (`CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD`, observed on
        // 2026-12-07), which its client confirms by a read, unless its read already saw the
        // value. Both succeed.
        let both = txt(&format!("zw-live-{tag}-both"));
        let mark = requests.mark();
        let (a, b) = tokio::join!(
            client.add_txt_value(&zone, value_name, &both, None),
            other.add_txt_value(&zone, value_name, &both, None),
        );
        eprintln!(
            "live: {TEST}: two adds of one value at once: {a:?} and {b:?}, sent {}",
            requests.sent(mark)
        );
        note(
            a.is_ok() && b.is_ok(),
            format!("two adds of one value at once: {a:?} and {b:?}"),
        );
        let read = client.get_rrset(&zone, value_name, RecordType::TXT).await;
        let both_data = both.to_data().unwrap();
        let count = read.as_ref().map_or(0, |r| {
            r.as_ref().map_or(0, |r| {
                r.records().iter().filter(|d| **d == both_data).count()
            })
        });
        eprintln!("live: {TEST}: after the two adds the value is there {count} time(s)");
        note(
            count == 1,
            format!("after two adds at once the value is there {count} times"),
        );
        data.push(both_data);
        if added_all
            && dns_failures < DNS_FAILURES
            && !served(dns, &zone, value_name, RecordType::TXT, data.clone()).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve the values at {value_name}"),
            );
        }
        let mut all = values.clone();
        all.push(both);
        for (index, value) in all.iter().enumerate() {
            let expected = if index + 1 == all.len() {
                RemoveOutcome::RrsetDeleted
            } else {
                RemoveOutcome::Removed
            };
            let removed = common::live::settle_value(
                TEST,
                "removal",
                &client,
                &zone,
                value_name,
                value,
                false,
                expected,
                || client.remove_txt_value(&zone, value_name, value),
            )
            .await;
            note(
                !added_all || matches!(&removed, Ok(outcome) if *outcome == expected),
                format!("remove value {index} at {value_name}: {removed:?}"),
            );
        }
        let read = client.get_rrset(&zone, value_name, RecordType::TXT).await;
        note(
            matches!(read, Ok(None)),
            format!("after the removals {value_name} TXT reads {read:?}"),
        );
        if dns_failures < DNS_FAILURES
            && !served(dns, &zone, value_name, RecordType::TXT, Vec::new()).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers still serve values at {value_name}"),
            );
        }
    }

    // 8, second part. A value operation on the set the record level wrote.
    if let Some(txt_set) = written
        .iter()
        .find(|w| w.name() == txt_name && w.rtype() == RecordType::TXT)
        .cloned()
    {
        let joined = txt(&format!("zw-live-{tag} joined \"value\""));
        let mark = requests.mark();
        let added = common::live::settle_value(
            TEST,
            "add",
            &client,
            &zone,
            txt_name,
            &joined,
            true,
            AddOutcome::Appended,
            || client.add_txt_value(&zone, txt_name, &joined, None),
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
        let mut with: Vec<RecordData> = txt_set.records().to_vec();
        with.push(joined.to_data().unwrap());
        let read = client.get_rrset(&zone, txt_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: with the value {txt_name} TXT reads {read:?}");
        note(
            matches!(&read, Ok(Some(read)) if read.records().len() == with.len()
                && with.iter().all(|r| read.contains(r))),
            "the TXT set does not hold its values and the added one".to_owned(),
        );
        if dns_failures < DNS_FAILURES && !served(dns, &zone, txt_name, RecordType::TXT, with).await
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
            txt_name,
            &joined,
            false,
            RemoveOutcome::Removed,
            || client.remove_txt_value(&zone, txt_name, &joined),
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
        let read = client.get_rrset(&zone, txt_name, RecordType::TXT).await;
        note(
            matches!(&read, Ok(Some(read)) if read.same_records(&txt_set)),
            format!("after the removal the TXT set reads {read:?}"),
        );
        if dns_failures < DNS_FAILURES
            && !served(
                dns,
                &zone,
                txt_name,
                RecordType::TXT,
                txt_set.records().to_vec(),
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

    // 8a. The TXT strings kept (`TESTING_PROVIDERS.md`, section 6, item 12), at a name of
    // their own, deleted by the step.
    for finding in common::live::kept_txt(
        TEST,
        &client,
        &zone,
        &common::live::kept_txt_name(base),
        &common::live::kept_txt_forms(255),
        (LIVE_TTL, LIVE_RAISED_TTL),
        dns,
        || requests.mark(),
        |mark| requests.wrote(mark),
    )
    .await
    {
        note(false, finding);
    }

    // 9. Deletes, and a read at once after each; DS sets before the NS sets of their names.
    let (ds_sets, other_sets): (Vec<&RrSet>, Vec<&RrSet>) = written
        .iter()
        .partition(|set| set.rtype() == RecordType::DS);
    for set in ds_sets.into_iter().chain(other_sets) {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        if rtype == RecordType::TXT {
            // Two clients that do not share a lock: both read the records, both delete them, and
            // the slower one is answered `INVALID_RECORD_ID`.
            let (a, b) = tokio::join!(
                client.delete_rrset(&zone, name, rtype, Expect::Any),
                other.delete_rrset(&zone, name, rtype, Expect::Any),
            );
            eprintln!(
                "live: {TEST}: two deletes of {name} {rtype} at once: {a:?} and {b:?}, sent {}",
                requests.sent(mark)
            );
            let done = |o: &Result<DeleteOutcome, Error>| {
                matches!(o, Ok(DeleteOutcome::Deleted | DeleteOutcome::NotPresent))
            };
            note(
                done(&a) && done(&b),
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
            delegation(name, rtype);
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

    // 11. The experiment: only what the API answers can fail the test here.
    {
        let [asked_first, wildcard] = &plan.experiment;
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
        for set in &plan.experiment {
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
        for set in &plan.experiment {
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

/// Exercises what the client assumes and the provider's documentation does not show (design
/// section 13.4, item 36; `TESTING_PROVIDERS.md`, section 6), in the zone
/// `ZONEWRIGHT_LIVE_PORKBUN_ZONE` under one generated label
/// `<ZONEWRIGHT_LIVE_PORKBUN_PREFIX>-<16 hex digits>`; it writes nothing at the zone itself.
/// Every step prints what it met (`live: assumptions: ...`), a step that does not meet what the
/// client assumes is noted and the run goes on, and the test fails at its end with the list:
/// one run shows everything. The steps are `assumptions_steps`, which
/// `porkbun_assumptions_steps_hold_against_the_mock` runs against the mock. Every write whose
/// outcome can be unknown is settled by a read (`common::live::settle`).
///
/// Every set is written with a TTL of 600, except the wildcard, which is written without one
/// (the client's configured TTL), and `ttl-min`, written with 60, the smallest the client takes
/// (the account of 2026-12-06 stored it as sent); the replacements come before the changes of
/// the TTL, which raise it to 900 only.
///
/// 1. The zone itself, read only: the NS rrset as the client reads it (the API lists no SOA, so
///    the client reads none), and, when it reads one, what the name servers serve, printed next
///    to it. An observation that cannot fail the test: on 2026-12-07 the API listed
///    `<city>.porkbun.com.` at the apex while the zone's name servers serve
///    `<city>.ns.porkbun.com.` (`src/providers/porkbun/records.rs`).
/// 2. One rrset or more of every type the capabilities say the client writes (A, AAAA, CAA,
///    CNAME, DS, HTTPS, MX, NS, SRV, SSHFP, SVCB, TLSA, TXT; DS at the delegation `sub`, after its
///    NS set, deleted before it), each created with `Expect::Absent`, read
///    back equal and canonical with `get_rrset`, and `Unchanged` without a write when set again:
///    - names: the label itself, names below it, a wildcard, `_svc._tcp` and `_25._tcp` below
///      it; `/dns/retrieve` must state each fully qualified;
///    - sets of two members (A, AAAA, CAA, HTTPS, MX, NS, SRV, SSHFP, SVCB, TLSA) and of eight
///      (TXT);
///    - CNAME, MX, NS, SRV and SVCB targets outside the zone, inside it and the zone itself;
///    - CAA with the tags `issue`, `issuewild` and `iodef` and with the flags 0 and 128;
///    - TXT values with a space, `;`, double quotes, backslashes, text outside ASCII, spaces at
///      both ends, two spaces in a row, and more than 255 octets with a two-octet character
///      divided between two character-strings;
///    - SSHFP, HTTPS (`alpn`) and SVCB (`port`) in the forms the probe of 2026-12-07 showed the
///      API to store and serve; an A set with the TTL 60.
/// 3. `list_rrsets` holds every one of those sets under the same name and with the same TTL,
///    and nothing else under the label; what it skipped is printed with the listing requests.
/// 4. Every authoritative name server serves exactly each set (`common::live::dns`), the
///    wildcard asked by its own name. The NS sets are delegations, which a name server answers
///    with a referral and not with the set: they are read through the API only, with a line
///    saying so.
/// 5. Replacements that keep the TTL, one set of every writable type, each read back and asked
///    at the name servers (the NS set through the API only): an A set and an AAAA set that each
///    keep one member and lose another (a create, then a delete), a CAA value, a CNAME target (an
///    edit in place), an MX exchange at the same priority, a name server of the NS delegation,
///    an SRV port, the data of one TLSA member, one value of the TXT set, one SSHFP fingerprint,
///    one HTTPS priority and one SVCB target and port. Then a change of only the priority of an
///    MX value: an edit of that record's `prio` in place (observed on 2026-12-07), read back and
///    served.
/// 6. A change of the TTL alone, to 900, on a set of every type and on each kind of CAA: the
///    edit sends the whole record with its `content` and `prio` as read, and must leave the
///    value and the other fields as they were; every set but the NS ones is then asked at the
///    name servers.
/// 7. What the client refuses before any write is `InvalidInput` (or
///    `UnsupportedRecordType`) and the request log shows no write: an empty TXT value (the API
///    refuses it), through `set_rrset` and `add_txt_value`; the TTLs 59 and 86401; CAA with a
///    control octet in the value (not tried) and with a double quote (the API served it without
///    the quote); an MX exchange and an NS target that read as an IPv4 address (the API refused
///    them); an HTTPS set with `ipv6hint` (not tried); a PTR set.
/// 8. TXT value operations: the eight values added one by one at a name of their own, read
///    back, served, two clients of different contexts adding one more value at once (both must
///    succeed, the value must be there once: on 2026-12-07 the second create was refused with
///    `CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD`), the values removed one by one
///    and the name served empty; and a value that joins and leaves the set the record level
///    wrote, asked at the name servers each time. Then the TXT strings kept (section 6, item
///    12; `common::live::kept_txt`) at `txt-kept` below the label: a set of the kept reading
///    with a DNS-SD attribute list of two strings, three one-octet strings, and a string of 255
///    octets followed by another, read back string for string, `Unchanged` on a repeat, listed
///    in the kept reading and served string for string; its TTL changed in the joined reading
///    with every record's strings kept; a change of the cuts alone written, read back and
///    served; deleted.
/// 9. Deletes: the TXT set by two clients of different contexts at once (one of them may be
///    answered `INVALID_RECORD_ID`, which the client confirms by a read), every other set by one
///    with `Expect::Matches`; a read at once afterwards finds nothing, and then no name server
///    serves any of them.
/// 10. The comments in `src/providers/porkbun/` that say "assumed", "not observed" or
///     "inferred": what was not observed is refused in step 7; the others go to "Not covered"
///     below.
///
/// Not covered, because a single ordinary account cannot show it or the client never sends it:
/// a `/domain/listAll` answer of more than one page (1000 domains; mock-only,
/// `porkbun_list_zones_pages_by_offset`), a zone larger than one answer of `/dns/retrieve`
/// (there is no paging; the provider's limit of 2,500 records a zone keeps an answer far below
/// the transport's 4 MiB), an account whose minimum TTL is above 60 (mock-only,
/// `porkbun_account_minimum_raises_a_lower_ttl`), a revoked key (mock-only,
/// `porkbun_wrong_or_revoked_keys_are_auth`; a wrong secret was probed), a domain not delegated
/// to the provider (mock-only, `porkbun_check_exercises_the_credentials`), how long the
/// provider's rate refusal lasts (under 15 minutes by the probe of 2026-12-07; the client spaces
/// its requests), the raw text of names and values in the API's answers (bodies are never
/// printed; the probe script shows them), the type the client does not write (ALIAS, a CNAME to
/// the provider), and
/// an NS set below the zone at the name servers here (a delegation is answered with a
/// referral; the probe of 2026-12-07 found the referral naming exactly the written set).
///
/// 11. Last, an experiment that only prints and cannot fail the test, under a second generated
///     label of its own: the name servers are asked for an A set at `asked-first` before it
///     exists; then it and a wildcard next to it are created, and each is waited for at the
///     name servers for up to 300 s, with the time every server took printed
///     (`live: assumptions: experiment: ...`). It shows how long the servers keep a negative
///     answer.
///
/// About 420 requests (a create is one `POST`, every read a `GET` of the whole zone) and about
/// 85 questions to the name servers. With the client's spacing of one request a second the
/// last run of 2026-12-07 took 476 s (349 requests, no refusal); with SSHFP, HTTPS, SVCB and the
/// TTL 60 added it is estimated at about 9 minutes, when the servers serve each change at once,
/// as they did that day (within 11 seconds). A question about a changed or deleted set
/// can wait for the TTL the set had (600 or 900 s, bounded by the 600 s propagation timeout,
/// after two such failures the rest is not asked), and the experiment can add up to 600 s.
/// Everything it created is deleted afterwards by name and type, also when a step failed; it
/// touches nothing else.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_porkbun_assumptions() {
    const TEST: &str = "assumptions";
    let (client, zone) = common::live::client(LIVE);
    // A second client with a context, and so with name locks, of its own.
    let (other, _) = common::live::client(LIVE);
    let plan = Plan::new(&zone, &common::live::env("ZONEWRIGHT_LIVE_PORKBUN_PREFIX"));
    let created = plan.created();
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

/// The twin of `live_porkbun_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2): the
/// same items against the mock, without the name servers and without the client's spacing.
/// Every item holds, and after the cleanup no record is left under the labels.
#[tokio::test]
async fn porkbun_assumptions_steps_hold_against_the_mock() {
    let mock = PorkbunMock::start(Seed::standard()).await;
    let build = || {
        Arc::new(
            AnyProvider::from_json(
                ProviderId::Porkbun,
                &serde_json::json!({
                    "base_url": mock.base_url(),
                    "min_request_interval_ms": 0,
                })
                .to_string(),
                &SecretString::from(
                    serde_json::json!({"api_key": KEY, "secret_api_key": SECRET}).to_string(),
                ),
                // A context each, as two processes would have: the clients share no name
                // locks, so the items of two clients at once race as in the live run.
                &context(),
            )
            .unwrap(),
        )
    };
    let client = build();
    let plan = Plan::new(&zone(), "zwlive");
    let failed = assumptions_steps(
        plan.clone(),
        Clients {
            client: client.clone(),
            other: build(),
        },
        Requests::Mock(mock.log().clone()),
        false,
    )
    .await;
    assert!(failed.is_empty(), "{failed:#?}");
    for (name, rtype) in plan.created() {
        client
            .delete_rrset(&zone(), &name, rtype, Expect::Any)
            .await
            .unwrap();
    }
    let labels = plan.labels();
    let left: Vec<_> = mock
        .control()
        .records()
        .into_iter()
        .filter(|r| {
            let owner = if r.name.is_empty() {
                r.domain.clone()
            } else {
                format!("{}.{}", r.name, r.domain)
            };
            labels.iter().any(|label| dn(&owner).is_within(label))
        })
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

// ---- TXT strings kept, and what is not offered --------------------------------------------------

/// The owner name of the kept-reading tests.
const KEPT: &str = "kept.example.org";

/// A TXT record of the kept reading from its strings.
fn kept(strings: &[&[u8]]) -> zonewright::CharacterStrings {
    zonewright::CharacterStrings::new(strings.iter().map(|s| s.to_vec())).unwrap()
}

/// A TXT rrset of the kept reading at `name`.
fn kept_set(name: &str, records: &[&[&[u8]]]) -> RrSet {
    RrSet::new_txt_kept(dn(name), None, records.iter().map(|r| kept(r))).unwrap()
}

/// The `content` of the TXT records at `name`, sorted.
fn kept_contents(mock: &PorkbunMock, name: &str) -> Vec<String> {
    let mut contents: Vec<String> = mock
        .control()
        .records_at(name, "TXT")
        .into_iter()
        .map(|r| r.content)
        .collect();
    contents.sort();
    contents
}

/// The published values of `name` and `rtype` as a DNS server would serve them, sorted.
fn published_values(mock: &PorkbunMock, name: &str, rtype: &str) -> Vec<String> {
    use zonewright_mock::changes::ChangeSource as _;
    let mut values: Vec<String> = mock
        .published()
        .rrsets
        .into_iter()
        .filter(|c| c.name == name && c.rtype == rtype)
        .flat_map(|c| c.rrset.map(|r| r.values).unwrap_or_default())
        .collect();
    values.sort();
    values
}

/// The kept reading: records with their own strings are written string by string, read back
/// in the kept reading equal and canonical, published as written, and `Unchanged` on a repeat
/// with no write; the joined reading of the same records is their joined values; a change of
/// the cuts alone is `Replaced`; the kept listing holds the set; a delete under `Matches`
/// removes it.
#[tokio::test]
async fn porkbun_kept_txt_round_trip() {
    let (mock, client) = setup().await;
    let long = [b'x'; 255];
    let set = kept_set(
        KEPT,
        &[
            &[b"part one", b"part two"],
            &[&long, &long, b"z"],
            &[&long, &long, &long],
            &[b"a", b"", b"b"],
        ],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let mut texts: Vec<String> = set
        .records()
        .iter()
        .map(|r| r.as_str().to_owned())
        .collect();
    texts.sort();
    assert_eq!(kept_contents(&mock, KEPT), texts);
    assert_eq!(published_values(&mock, KEPT, "TXT"), texts);
    let read = client
        .get_rrset_with(
            &zone(),
            &dn(KEPT),
            RecordType::TXT,
            zonewright::TxtBoundaries::Kept,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.txt_boundaries(), zonewright::TxtBoundaries::Kept);
    assert!(read.same_records(&set), "{read:?}");
    assert!(read.records().iter().all(RecordData::is_canonical));

    let before = writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), before);

    let joined = client
        .get_rrset(&zone(), &dn(KEPT), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(joined.txt_boundaries(), zonewright::TxtBoundaries::Joined);
    assert!(
        joined
            .records()
            .iter()
            .any(|r| Txt::from_data(r).unwrap().as_bytes() == b"part onepart two")
    );

    let recut = kept_set(
        KEPT,
        &[
            &[b"part ", b"onepart two"],
            &[&long, &long, b"z"],
            &[&long, &long, &long],
            &[b"a", b"", b"b"],
        ],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &recut, Expect::Matches(&set))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let listing = client
        .list_rrsets_with(&zone(), zonewright::TxtBoundaries::Kept)
        .await
        .unwrap();
    let listed = listing
        .rrsets
        .iter()
        .find(|s| s.name() == &dn(KEPT) && s.rtype() == RecordType::TXT)
        .unwrap();
    assert_eq!(listed.txt_boundaries(), zonewright::TxtBoundaries::Kept);
    assert!(listed.same_records(&recut), "{listed:?}");

    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(KEPT), RecordType::TXT, Expect::Matches(&recut))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(kept_contents(&mock, KEPT).is_empty());
}

/// A kept record with an empty string in any form but `"a" "" "b"` (decision 149 (7)) is refused
/// after the read and before any write (the API refuses empty content, observed on 2026-12-07; an
/// empty string first or last beside others, two in a row, or with more strings around it was not
/// tried; `"a" "" "b"` is written, `porkbun_kept_txt_round_trip`). A kept `Expect::Matches` against
/// a joined write is `InvalidInput` before any request.
#[tokio::test]
async fn porkbun_kept_txt_refuses_unseen_forms() {
    let (mock, client) = setup().await;
    for records in [
        &[&[b"" as &[u8]] as &[&[u8]]] as &[&[&[u8]]],
        &[&[b"a"], &[b"", b"x"]],
        &[&[b"x", b""]],
        &[&[b"a", b"", b"", b"b"]],
        &[&[b"a", b"", b"b", b"", b"c"]],
        &[&[b"a", b"b", b"", b"c"]],
    ] {
        let set = kept_set(KEPT, records);
        let before = writes(&mock);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
        assert_eq!(writes(&mock), before, "{set:?}");
    }
    assert!(kept_contents(&mock, KEPT).is_empty());

    let joined = rr(KEPT, RecordType::TXT, None, &["\"ab\""]);
    let kept = kept_set(KEPT, &[&[b"a", b"b"]]);
    let requests = mock.log().len();
    let e = client
        .set_rrset(&zone(), &joined, Expect::Matches(&kept))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(mock.log().len(), requests);
}

/// Records another writer stored, read in the kept reading as the name servers serve them
/// (each read agrees with what the mock publishes): quoted strings and bare words one by one, a
/// quoted string of 256 octets as 255 and 1, unquoted content as one string without its end
/// spaces and with its escapes read, cut at 255; the empty quoted string of `"a" "" "b"` as an
/// empty string (observed on 2026-12-09), and an empty quoted string in any other form (first,
/// last, two in a row, with more strings around it after splitting), whose serving was not
/// observed and which the client does not write, as non-canonical data (decision 149 (7)). A
/// joined value added next to them keeps them.
#[tokio::test]
async fn porkbun_kept_read_of_foreign_forms() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let contents = [
        r#""one" bare "three""#.to_owned(),
        format!("\"{}\"", "q".repeat(256)),
        r"un\065quoted".to_owned(),
        "w".repeat(300),
        r#""a\999b""#.to_owned(),
    ];
    for content in &contents {
        control.insert_record("example.org", KEPT, "TXT", content, 600);
    }
    let read = client
        .get_rrset_with(
            &zone(),
            &dn(KEPT),
            RecordType::TXT,
            zonewright::TxtBoundaries::Kept,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(
        read.records().iter().all(RecordData::is_canonical),
        "{read:?}"
    );
    let mut texts: Vec<String> = read
        .records()
        .iter()
        .map(|r| r.as_str().to_owned())
        .collect();
    texts.sort();
    let mut expected: Vec<String> = [
        kept(&[b"one", b"bare", b"three"]),
        kept(&[&[b'q'; 255], b"q"]),
        kept(&[b"unAquoted"]),
        kept(&[&[b'w'; 255], &[b'w'; 45]]),
        kept(&[&[b'a', 231, b'b']]),
    ]
    .iter()
    .map(|k| k.to_data().unwrap().as_str().to_owned())
    .collect();
    expected.sort();
    assert_eq!(texts, expected);
    // What the mock publishes for the same records.
    assert_eq!(published_values(&mock, KEPT, "TXT"), expected);

    // The empty quoted string of `"a" "" "b"`: a string (observed); in any other form: not
    // observed served, read as the content itself.
    let long_first = format!(r#""{}" "" "b""#, "a".repeat(256));
    let long_last = format!(r#""a" "" "{}""#, "b".repeat(256));
    for (at, content, strings) in [
        (
            "empty.example.org",
            r#""a" "" "b""#,
            Some(&[b"a" as &[u8], b"", b"b"] as &[&[u8]]),
        ),
        ("first.example.org", r#""" "x""#, None),
        ("last.example.org", r#""x" """#, None),
        ("two.example.org", r#""a" "" "" "b""#, None),
        ("five.example.org", r#""a" "" "b" "" "c""#, None),
        ("four.example.org", r#""a" "b" "" "c""#, None),
        ("long-first.example.org", &long_first, None),
        ("long-last.example.org", &long_last, None),
    ] {
        control.insert_record("example.org", at, "TXT", content, 600);
        let read = client
            .get_rrset_with(
                &zone(),
                &dn(at),
                RecordType::TXT,
                zonewright::TxtBoundaries::Kept,
            )
            .await
            .unwrap()
            .unwrap();
        match strings {
            Some(strings) => assert_eq!(
                read.records()[0].as_str(),
                kept(strings).to_data().unwrap().as_str(),
                "{content}"
            ),
            None => {
                assert!(!read.records()[0].is_canonical(), "{read:?}");
                assert_eq!(read.records()[0].as_str(), content);
            }
        }
    }

    let before = kept_contents(&mock, KEPT);
    client
        .add_txt_value(&zone(), &dn(KEPT), &txt("added"), None)
        .await
        .unwrap();
    let after = kept_contents(&mock, KEPT);
    assert!(before.iter().all(|c| after.contains(c)), "{after:?}");
    assert_eq!(after.len(), before.len() + 1);
}

/// The kept reading tells `"a" "b"` from `"ab"`, and a change of the cuts alone is a write
/// (`common::kept`).
#[tokio::test]
async fn porkbun_kept_txt_tells_cuts_apart() {
    let (_mock, client) = setup().await;
    common::kept::tells_cuts_apart(&client, &zone(), "kept-cuts").await;
}

/// A joined write, a TTL change and the TXT value operations next to a record of several
/// strings keep its strings (`common::kept`).
#[tokio::test]
async fn porkbun_kept_txt_joined_writes_keep_cuts() {
    let (_mock, client) = setup().await;
    common::kept::joined_writes_keep_cuts(&client, &zone(), "kept-joined").await;
}

/// Two quoted strings with nothing between them, another writer's form, are two strings in the
/// kept reading: Porkbun stored and listed `"a""b"` as sent and served it as `a`, `b` (observed
/// on 2026-12-09).
#[tokio::test]
async fn porkbun_kept_read_of_adjacent_strings() {
    let (mock, client) = setup().await;
    mock.control()
        .insert_record("example.org", KEPT, "TXT", r#""a""b""#, 600);
    let read = client
        .get_rrset_with(
            &zone(),
            &dn(KEPT),
            RecordType::TXT,
            zonewright::TxtBoundaries::Kept,
        )
        .await
        .unwrap()
        .unwrap();
    let [record] = read.records() else {
        panic!("{read:?}");
    };
    assert_eq!(
        record.as_str(),
        kept(&[b"a", b"b"]).to_data().unwrap().as_str()
    );
}

/// A kept set in which two records hold one joined value in different strings is refused after
/// the read and before any write, whether both are new or one is held already: whether Porkbun
/// takes such a pair was not observed.
#[tokio::test]
async fn porkbun_kept_txt_refuses_two_cuts_of_one_value() {
    let (mock, client) = setup().await;
    let both = kept_set(KEPT, &[&[b"ab"], &[b"a", b"b"]]);
    let before = writes(&mock);
    let e = client
        .set_rrset(&zone(), &both, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), before);
    assert!(kept_contents(&mock, KEPT).is_empty());

    let one = kept_set(KEPT, &[&[b"ab"]]);
    assert_eq!(
        client
            .set_rrset(&zone(), &one, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let read = client
        .get_rrset_with(
            &zone(),
            &dn(KEPT),
            RecordType::TXT,
            zonewright::TxtBoundaries::Kept,
        )
        .await
        .unwrap()
        .unwrap();
    let before = writes(&mock);
    let e = client
        .set_rrset(&zone(), &both, Expect::Matches(&read))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), before);
    // A change of the cuts that replaces the record is a write as before.
    let recut = kept_set(KEPT, &[&[b"a", b"b"]]);
    assert_eq!(
        client
            .set_rrset(&zone(), &recut, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
}

/// DS at a delegation (an NS record at the name first) is written as `content` with the digest in
/// lower case, read back canonical, listed, `Unchanged` on a repeat and deleted; a DS create at a
/// name where the read finds no NS record is refused with `InvalidInput` before any write (the
/// API's refusal, observed on 2026-12-09, is a generic `CREATE_ERROR_…`); a refusal by the API
/// after all (the NS record deleted by another writer after the read) is `Rejected` with its
/// code. A DS at the zone apex is refused before any request.
#[tokio::test]
async fn porkbun_ds_at_a_delegation() {
    let (mock, client) = setup().await;
    let digest = "0123456789abcdef".repeat(4);
    let text = format!("12345 13 2 {digest}");
    let alone = rr("alone.example.org", RecordType::DS, None, &[&text]);
    let before = writes(&mock);
    let e = client
        .set_rrset(&zone(), &alone, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");
    assert!(e.to_string().contains("NS"), "{e}");
    assert_eq!(writes(&mock), before);

    let ns = rr(
        "deleg.example.org",
        RecordType::NS,
        None,
        &["ns1.example.net."],
    );
    client
        .set_rrset(&zone(), &ns, Expect::Absent)
        .await
        .unwrap();
    let ds = rr("deleg.example.org", RecordType::DS, None, &[&text]);
    assert_eq!(
        client
            .set_rrset(&zone(), &ds, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let stored: Vec<String> = mock
        .control()
        .records_at("deleg.example.org", "DS")
        .into_iter()
        .map(|r| r.content)
        .collect();
    assert_eq!(stored, std::slice::from_ref(&text));
    let read = client
        .get_rrset(&zone(), &dn("deleg.example.org"), RecordType::DS)
        .await
        .unwrap()
        .unwrap();
    assert!(read.same_records(&ds), "{read:?}");
    assert!(read.records().iter().all(RecordData::is_canonical));
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(
        listing
            .rrsets
            .iter()
            .any(|s| s.rtype() == RecordType::DS && s.same_records(&ds))
    );
    let before = writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &ds, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), before);

    // The NS record goes away between the read and the create: the API's refusal.
    let other = format!("54321 13 2 {}", "fedcba9876543210".repeat(4));
    let second = rr(
        "deleg.example.org",
        RecordType::DS,
        None,
        &[text.as_str(), other.as_str()],
    );
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", CREATE).run(move || {
        for record in hook.records_at("deleg.example.org", "NS") {
            hook.delete_record(record.id);
        }
    }));
    let e = client
        .set_rrset(&zone(), &second, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");

    let requests = mock.log().len();
    let apex = rr("example.org", RecordType::DS, None, &[&text]);
    let e = client
        .set_rrset(&zone(), &apex, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(mock.log().len(), requests);

    assert_eq!(
        client
            .delete_rrset(
                &zone(),
                &dn("deleg.example.org"),
                RecordType::DS,
                Expect::Any
            )
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
}

/// What Porkbun does not offer is `Unsupported` before any request: the SOA ("cannot be
/// edited", not listed) and a write of the NS rrset at the zone apex (the default NS records
/// cannot be edited).
#[tokio::test]
async fn porkbun_extras_not_offered_send_nothing() {
    let (mock, client) = setup().await;
    let e = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
    let update = zonewright::SoaFields {
        minimum: Some(300),
        ..zonewright::SoaFields::default()
    };
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
    let apex = rr("example.org", RecordType::NS, None, &["ns1.example.net."]);
    let e = client
        .set_rrset(&zone(), &apex, Expect::Matches(&apex))
        .await
        .unwrap_err();
    assert_eq!(
        e.unsupported_part(),
        Some(zonewright::OperationPart::ApexNs)
    );
    assert!(mock.log().is_empty());
}
