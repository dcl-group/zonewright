//! Tests of the Yandex 360 client (`yandex_360`) against its mock.
#![cfg(feature = "yandex_360")]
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
use zonewright::providers::yandex_360::{Yandex360, Yandex360Config, Yandex360Credentials};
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
use zonewright_mock::yandex_360::{ORG_ID, Seed, Yandex360Mock};

use common::echo::{CANARY_KEY, CANARY_TOKEN, LogCapture, REDACTED, assert_clean, dialects};
use common::live::Dns;
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The token of the standard seed.
const TOKEN: &str = "test-only-token";

/// The owner name most tests write to.
const NAME: &str = "_acme-challenge.example.org";

/// Fault patterns of the mock's paths.
const DOMAINS: &str = "/directory/v1/org/*/domains";
const RECORDS: &str = "/directory/v1/org/*/domains/*/dns";
const RECORD: &str = "/directory/v1/org/*/domains/*/dns/*";

fn zone() -> DomainName {
    dn("example.org")
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// Settings pointed at `base_url`, for the organization of the standard seed.
fn settings(base_url: String) -> Yandex360Config {
    let mut config = Yandex360Config::new(ORG_ID);
    config.base_url = base_url;
    config
}

fn credentials(token: &str) -> Yandex360Credentials {
    Yandex360Credentials::new(SecretString::from(token.to_owned()))
}

fn client_with(mock: &Yandex360Mock, token: &str, ctx: &Context) -> Yandex360 {
    Yandex360::new(settings(mock.base_url()), credentials(token), ctx).unwrap()
}

async fn setup() -> (Yandex360Mock, Yandex360) {
    let mock = Yandex360Mock::start(Seed::standard()).await;
    let client = client_with(&mock, TOKEN, &context());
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
fn writes(mock: &Yandex360Mock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), RECORDS) + log.count(Some("DELETE"), RECORD)
}

/// The settings JSON of `from_json` for `mock`.
fn settings_json(mock: &Yandex360Mock) -> String {
    serde_json::json!({ "base_url": mock.base_url(), "org_id": ORG_ID }).to_string()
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

assert_not_impl!(Yandex360: std::fmt::Display, serde::Serialize);
assert_not_impl!(Yandex360Credentials: std::fmt::Display, serde::Serialize);
// A config with a required key has no `Default` (design section 2.8).
assert_not_impl!(Yandex360Config: Default);

/// What the echo's record listings answer: no record, a record with a foreign value, a record
/// with the value `v1`, or a CNAME record.
#[derive(Clone, Copy)]
enum Existing {
    Nothing,
    Foreign,
    Ours,
    Cname,
}

/// The domain listing as the API answers it: one delegated domain.
fn domains_answer() -> axum::response::Response {
    let body = serde_json::json!({
        "domains": [{"name": "example.org", "delegated": true}],
        "page": 1, "pages": 1, "perPage": 10, "total": 1
    });
    (StatusCode::OK, axum::Json(body)).into_response()
}

/// A renderer that answers the domain listing like the API and every other request with
/// `errors`.
fn domains_then(errors: Render) -> Render {
    Arc::new(move |e: &Echoed| {
        if e.method == Method::GET && e.path.ends_with("/domains") {
            return domains_answer();
        }
        errors(e)
    })
}

/// A renderer that answers the listings like the API and every other request with `errors`.
fn listings_then(errors: Render, existing: Existing) -> Render {
    let domains = domains_then(errors);
    Arc::new(move |e: &Echoed| {
        if e.method != Method::GET || e.path.ends_with("/domains") {
            return domains(e);
        }
        let records = match existing {
            Existing::Nothing => serde_json::json!([]),
            Existing::Foreign => serde_json::json!([{
                "recordId": 1001, "type": "TXT", "name": "_acme-challenge",
                "text": "foreign", "ttl": 300
            }]),
            Existing::Ours => serde_json::json!([{
                "recordId": 1001, "type": "TXT", "name": "_acme-challenge",
                "text": "v1", "ttl": 300
            }]),
            Existing::Cname => serde_json::json!([{
                "recordId": 1001, "type": "CNAME", "name": "_acme-challenge",
                "target": "old.example.net.", "ttl": 300
            }]),
        };
        let count = records.as_array().map_or(0, Vec::len);
        let body = serde_json::json!({
            "records": records, "page": 1, "pages": 1, "perPage": 50, "total": count
        });
        (StatusCode::OK, axum::Json(body)).into_response()
    })
}

fn echo_client(echo: &EchoServer, ctx: &Context) -> Yandex360 {
    let config = settings(echo.url(""));
    Yandex360::new(config, credentials(CANARY_TOKEN), ctx).unwrap()
}

/// `check` and a write against an echo that quotes every request back: no canary in any error,
/// `ZoneCheck::detail` or `Debug`, and the write's error shows the redaction.
async fn echo_round(label: &str, client: &Yandex360, write: Write) {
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
    let result = match write {
        Write::Add => add(client, "v1").await.map(|o| format!("{o:?}")),
        Write::Remove => remove(client, "v1").await.map(|o| format!("{o:?}")),
    };
    let text = match result {
        Ok(outcome) => panic!("{label}: the echo accepted a write: {outcome}"),
        Err(e) => format!("{e} | {e:?}"),
    };
    assert!(
        text.contains(REDACTED),
        "{label}: the echo did not reach the error: {text}"
    );
    texts.push(text);
    for text in &texts {
        assert_clean(label, text, &[CANARY_TOKEN]);
    }
}

#[derive(Clone, Copy, Debug)]
enum Write {
    Add,
    Remove,
}

/// `check` and the writes against an echo, for every dialect. Four kinds of request reach it:
/// the domain listing, the record listing (the probe of `check` and the read of a write), the
/// create and the delete.
#[tokio::test]
async fn yandex_360_secret_echo() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    for dialect in dialects() {
        // The domain listing is the echo.
        for status in [400, 401] {
            let label = format!("{} {:?} {status} domains", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status));
            let client = echo_client(&echo, &ctx);
            echo_round(&label, &client, Write::Add).await;
            assert!(echo.api_requests() > 0, "{label}: the API was not reached");
        }
        // The domain listing is answered; the record listing is the echo.
        for status in [400, 401, 403] {
            let label = format!("{} {:?} {status} records", dialect.name, dialect.spelling);
            echo.reset(
                dialect
                    .echo(status)
                    .render_under("/directory", domains_then(dialect.render.clone())),
            );
            let client = echo_client(&echo, &ctx);
            let e = client.check(&[zone()]).await.unwrap_err();
            let text = format!("{e} | {e:?} | {client:?}");
            assert_clean(&label, &text, &[CANARY_TOKEN]);
            assert!(
                echo.log().count(Some("GET"), RECORDS) > 0,
                "{label}: the record listing did not reach the echo"
            );
        }
        // Both listings answer normally, so the write itself reaches the echo: a create (with
        // and without a foreign record at the name) and a delete. The listings must not get
        // the echo's status: a 500 to an idempotent read is retried with real back-off sleeps
        // and adds seconds per dialect, without coverage (the reads' echo is covered by the
        // loops above, the 5xx body by the create's 500).
        for (existing, write, statuses) in [
            (
                Existing::Nothing,
                Write::Add,
                [400, 401, 403, 500].as_slice(),
            ),
            (
                Existing::Foreign,
                Write::Add,
                [400, 401, 403, 500].as_slice(),
            ),
            (Existing::Ours, Write::Remove, [400, 401, 403].as_slice()),
        ] {
            for &status in statuses {
                let label = format!("{} {:?} {status} {write:?}", dialect.name, dialect.spelling);
                echo.reset(dialect.echo(status).render_under(
                    "/directory",
                    listings_then(dialect.render.clone(), existing),
                ));
                let client = echo_client(&echo, &ctx);
                echo_round(&label, &client, write).await;
                let (method, path) = match write {
                    Write::Add => ("POST", RECORDS),
                    Write::Remove => ("DELETE", RECORD),
                };
                assert_eq!(
                    echo.log().count(Some(method), path),
                    1,
                    "{label}: the write did not reach the echo exactly once"
                );
            }
        }
    }
}

/// A `TRACE` capture over a success, repeated 401s, a 500 and a wrong token: the transport's
/// events are there, and no canary is.
#[tokio::test(flavor = "current_thread")]
async fn yandex_360_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.token = CANARY_TOKEN.into();
    let mock = Yandex360Mock::start(seed).await;
    let client = client_with(&mock, CANARY_TOKEN, &context());
    let mut texts = Vec::new();

    add(&client, "v1").await.unwrap();
    remove(&client, "v1").await.unwrap();

    mock.faults()
        .push(Fault::on("GET", RECORDS).always().status(401));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?}"));
    mock.faults().clear();

    mock.faults().push(Fault::on("POST", RECORDS).status(500));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    let wrong = client_with(&mock, CANARY_KEY, &context());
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
        assert_clean(
            "yandex_360 logs and errors",
            text,
            &[CANARY_TOKEN, CANARY_KEY],
        );
    }
}

/// A refusal carries the `code` of the error body, in decimal; the kind does not change.
#[tokio::test]
async fn yandex_360_refusal_carries_the_provider_code() {
    let (mock, client) = setup().await;
    mock.faults().push(
        Fault::on("POST", RECORDS)
            .respond(400, r#"{"code":3,"message":"bad record","details":[]}"#),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("3"));
    mock.faults()
        .push(Fault::on("POST", RECORDS).respond(400, r#"{"message":"bad record"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code(), None);
}

/// A code that echoes the token is not carried, and the token appears nowhere in the error. The
/// codes are numbers, so the token is numeric here.
#[tokio::test]
async fn yandex_360_provider_code_never_carries_a_credential() {
    let token = "3344556677";
    let mock = Yandex360Mock::start(Seed {
        token: token.into(),
        ..Seed::standard()
    })
    .await;
    let client = client_with(&mock, token, &context());
    let body = format!(r#"{{"code":{token},"message":"refused","details":[]}}"#);
    mock.faults()
        .push(Fault::on("POST", RECORDS).respond(400, body));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code(), None);
    let text = format!("{e} | {e:?}");
    assert!(!text.contains(token), "{text}");
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request: another zone, a name that merely ends
/// with the zone's text, the zone's text inside another name, and a sibling zone.
#[tokio::test]
async fn yandex_360_name_outside_zone_sends_nothing() {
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

/// A value the API would change, could not state back or refuses, and a request for a
/// provider default TTL, which the API does not have, are refused before any request.
#[tokio::test]
async fn yandex_360_invalid_input_sends_nothing() {
    let (mock, client) = setup().await;
    let long = "x".repeat(256);
    for value in [
        " lead",
        "trail ",
        " lead and trail ",
        "tab\t",
        "\"quoted\"",
        "ends with a quote\"",
        "",
        "nul\u{0}inside",
        // A control character at either end: U+0001 was seen only inside a text.
        "\u{1}lead",
        "trail\u{1f}",
        long.as_str(),
    ] {
        let e = add(&client, value).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value:?}: {e:?}");
        let e = remove(&client, value).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value:?}: {e:?}");
    }
    let not_utf8 = Txt::new(vec![0xff, 0xfe]).unwrap();
    let e = client
        .add_txt_value(&zone(), &name(), &not_utf8, None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    let e = client
        .add_txt_value(
            &zone(),
            &name(),
            &txt("v1"),
            Some(RrsetTtl::ProviderDefault),
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

/// The TTLs the live API accepted on 2026-12-06 are accepted, both ends of the range included.
#[tokio::test]
async fn yandex_360_observed_ttls_are_accepted() {
    let (mock, client) = setup().await;
    for (index, ttl) in [0, 1, 59, 60, 299, 86_400, 604_800, 2_147_483_647]
        .into_iter()
        .enumerate()
    {
        let owner = format!("ttl-{index}.example.org");
        client
            .add_txt_value(
                &zone(),
                &dn(&owner),
                &txt("v1"),
                Some(RrsetTtl::from_secs(ttl).unwrap()),
            )
            .await
            .unwrap();
        assert_eq!(mock.control().txt_records(&owner)[0].ttl, ttl);
        let read = client
            .get_rrset(&zone(), &dn(&owner), RecordType::TXT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.ttl(), Some(RrsetTtl::from_secs(ttl).unwrap()));
    }
    let caps = ProviderId::Yandex360.meta().capabilities;
    assert!(caps.ttl.accepts(0) && caps.ttl.accepts(2_147_483_647));
    assert!(!caps.provider_default_ttl.exists());
}

/// TXT values with a space, a semicolon, a quote, a backslash and text outside ASCII go through
/// the value operations: sent as they are, found again in the listing's escaped form
/// (`AlreadyPresent`, and a remove that removes exactly them).
#[tokio::test]
async fn yandex_360_txt_values_outside_plain_ascii() {
    let (mock, client) = setup().await;
    let values = [
        "two words",
        "semi; colon",
        "a  b",
        "in\"ner",
        "\"starts with a quote",
        "back\\slash",
        "ends with a backslash\\",
        "юникод-café",
    ];
    for (index, value) in values.iter().enumerate() {
        let expected = if index == 0 {
            AddOutcome::Created
        } else {
            AddOutcome::Appended
        };
        assert_eq!(add(&client, value).await.unwrap(), expected, "{value}");
        // The request carries the value itself.
        let post = mock.log().matching(Some("POST"), RECORDS).pop().unwrap();
        assert_eq!(post.body_json().unwrap()["text"], *value, "{value}");
        let before = writes(&mock);
        assert_eq!(
            add(&client, value).await.unwrap(),
            AddOutcome::AlreadyPresent,
            "{value}"
        );
        assert_eq!(writes(&mock), before, "{value}");
    }
    assert_eq!(mock.control().txt_values(NAME), values);
    // The record level reads the same values, canonical.
    let read = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    let expected: Vec<RecordData> = values.iter().map(|v| txt(v).to_data().unwrap()).collect();
    assert_eq!(read.records().len(), expected.len());
    assert!(
        expected.iter().all(|d| read.records().contains(d)),
        "{read:?}"
    );
    for (index, value) in values.iter().enumerate() {
        let expected = if index + 1 == values.len() {
            RemoveOutcome::RrsetDeleted
        } else {
            RemoveOutcome::Removed
        };
        assert_eq!(remove(&client, value).await.unwrap(), expected, "{value}");
    }
    assert!(mock.control().records().is_empty());
}

/// A TTL change of a TXT rrset edits its records in place, and each edit states the record's
/// value again. The listing states that value escaped, a write takes it as it is: the edit
/// must send the value itself, or a quote, a backslash and text outside ASCII would be stored
/// with the listing's backslashes. The stored values are unchanged, only the TTL differs.
#[tokio::test]
async fn yandex_360_txt_ttl_change_keeps_the_values() {
    let (mock, client) = setup().await;
    let owner = "text.example.org";
    let texts = [
        "back\\slash",
        "in\"ner",
        "plain",
        "two words; semi",
        "юникод",
    ];
    let members: Vec<RecordData> = texts.iter().map(|t| txt(t).to_data().unwrap()).collect();
    let set = RrSet::new(dn(owner), RecordType::TXT, None, members).unwrap();
    client
        .set_rrset(&zone(), &set, Expect::Absent)
        .await
        .unwrap();
    assert_eq!(stored(&mock, owner, "TXT"), texts);
    let ids: Vec<u64> = mock.control().records().iter().map(|r| r.id).collect();

    let retuned = set
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(600).unwrap()));
    assert_eq!(
        client
            .set_rrset(&zone(), &retuned, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    // Edited in place: the same records, the same values, the new TTL.
    assert_eq!(edits(&mock), texts.len());
    assert_eq!(stored(&mock, owner, "TXT"), texts);
    let after = mock.control().records();
    assert_eq!(after.iter().map(|r| r.id).collect::<Vec<_>>(), ids);
    assert!(after.iter().all(|r| r.ttl == 600), "{after:?}");
    // Each edit carried the value itself, not the listed form.
    let mut sent: Vec<String> = mock
        .log()
        .matching(Some("POST"), RECORD)
        .iter()
        .map(|r| r.body_json().unwrap()["text"].as_str().unwrap().to_owned())
        .collect();
    sent.sort();
    assert_eq!(sent, texts);
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(owner), RecordType::TXT)
            .await
            .unwrap(),
        Some(retuned.clone())
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &retuned, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
}

/// A TXT record whose listed text the client cannot decode (a value that ends with a quote, as
/// another writer stored it) cannot be given another TTL: the edit would have to state a value
/// the client does not know. The write is `InvalidInput` after the read and before any write,
/// also for the records of the set it could have edited.
#[tokio::test]
async fn yandex_360_txt_ttl_change_of_an_undecodable_text_is_refused() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let owner = "text.example.org";
    control.insert_record("example.org", owner, "TXT", "plain", 300);
    control.insert_record("example.org", owner, "TXT", "\"quoted\"", 300);
    let original = control.records();
    let read = client
        .get_rrset(&zone(), &dn(owner), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    let retuned = read
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(600).unwrap()));
    let e = client
        .set_rrset(&zone(), &retuned, Expect::Matches(&read))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(e.to_string().contains("delete the rrset"), "{e}");
    assert_eq!(record_writes(&mock), 0);
    assert_eq!(control.records(), original);
    // The set can be deleted, and the decodable part written anew.
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(owner), RecordType::TXT, Expect::Matches(&read))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
}

/// A value another writer stored that ends with a quote is listed without that quote (as the
/// live API listed `"quoted"`), so the client cannot read it: it is a value it does not know,
/// kept as non-canonical data, never taken for ours and never removed.
#[tokio::test]
async fn yandex_360_a_listed_text_that_cannot_be_decoded_is_foreign() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "TXT", "\"quoted\"", 300);
    let original = control.records();
    let read = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert!(!read.records()[0].is_canonical(), "{read:?}");
    assert_eq!(read.records()[0].as_str(), "\\\"quoted\\");
    // A value whose listed form is the same text is not that record.
    assert_eq!(
        remove(&client, "\\\"quoted\\\\").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.records(), original);
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1);
}

/// The API refuses a record that exists already with the answer it gives to any invalid record.
/// A value another writer adds between the read and the create makes the create fail that way;
/// the client reads again, finds the value and counts the add as done, with one record. A
/// refusal without the value at the name stays the provider's refusal.
#[tokio::test]
async fn yandex_360_a_refused_create_is_decided_by_a_new_read() {
    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", RECORDS).run(move || {
        hook.insert_record("example.org", NAME, "TXT", "AAA", 300);
    }));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
    assert_eq!(mock.log().count(Some("POST"), RECORDS), 1);
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 2);

    // The record level, the same way.
    let www = "www.example.org";
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", RECORDS).run(move || {
        hook.insert_fields(
            "example.org",
            "www",
            "A",
            serde_json::json!({"address": "192.0.2.1"}),
            300,
        );
    }));
    let set = rr(www, RecordType::A, None, &["192.0.2.1"]);
    client
        .set_rrset(&zone(), &set, Expect::Absent)
        .await
        .unwrap();
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.1"]);

    // The mock's own refusal of a duplicate, in the shape observed at the live API, when the
    // value is not at the name the client reads: the refusal is the error.
    mock.log().clear();
    mock.faults().push(Fault::on("POST", RECORDS).respond(
        400,
        r#"{"code":3,"details":[{"requestId":"rest-0000-test"}],"message":"Некорректный запрос."}"#,
    ));
    let e = add(&client, "BBB").await.unwrap_err();
    match &e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(*status, Some(400));
            assert_eq!(detail.as_str(), "Некорректный запрос.");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("3"));
    assert_eq!(mock.log().count(Some("POST"), RECORDS), 1);
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 2);
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
}

/// `Created`, `Appended` for a second value (the apex and the wildcard of one certificate share
/// a name), then `AlreadyPresent` without a write.
#[tokio::test]
async fn yandex_360_add_is_idempotent() {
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
/// leaves the foreign records and their TTLs as they were. A single foreign value is never a
/// reason to delete anything.
#[tokio::test]
async fn yandex_360_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "TXT", "foreign-1", 600);
    control.insert_record("example.org", NAME, "TXT", "foreign-2", 900);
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
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.records(), original);
    // Only the record with our value was named by a request.
    let deletes = mock.log().matching(Some("DELETE"), RECORD);
    assert_eq!(deletes.len(), 1);

    // A single foreign value: nothing is deleted.
    let other = "_acme-challenge.www.example.org";
    control.insert_record("example.org", other, "TXT", "foreign", 60);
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
async fn yandex_360_other_types_at_the_name_are_untouched() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "A", "192.0.2.1", 300);
    control.insert_record("example.org", NAME, "CNAME", "AAA", 300);
    control.insert_record("example.org", "other.example.org", "TXT", "AAA", 300);
    let original = control.records();
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(control.records(), original);

    // A record of another type that carries our value in its `text`: it is not a TXT record.
    mock.faults().push(Fault::on("GET", RECORDS).respond(
        200,
        r#"{"records":[{"recordId":1,"type":"A","name":"_acme-challenge","text":"AAA","ttl":300}],"page":1,"pages":1,"perPage":50,"total":1}"#,
    ));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

#[tokio::test]
async fn yandex_360_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().records().is_empty());
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1);
}

#[tokio::test]
async fn yandex_360_remove_is_idempotent() {
    let (mock, client) = setup().await;
    // No record at all.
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
async fn yandex_360_remove_deletes_every_copy_of_the_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "TXT", "AAA", 300);
    control.insert_record("example.org", NAME, "TXT", "foreign", 300);
    control.insert_record("example.org", NAME, "TXT", "AAA", 300);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.txt_values(NAME), ["foreign"]);
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 2);
}

/// Two clients sharing a `Context` add to one name at once, the first write delayed: the second
/// waits for the lock and sees the first one's record. Without the name lock both would read "no
/// record" and both report `Created`.
#[tokio::test]
async fn yandex_360_concurrent_adds_are_serialized() {
    let mock = Yandex360Mock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, TOKEN, &ctx);
    let b = client_with(&mock, TOKEN, &ctx);
    mock.faults()
        .push(Fault::on("POST", RECORDS).delay(Duration::from_millis(300)));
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
async fn yandex_360_foreign_value_added_between_read_and_write_survives() {
    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", RECORDS).run(move || {
        hook.insert_record("example.org", NAME, "TXT", "foreign", 600);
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
    assert_eq!(mock.control().records()[0].ttl, 600);
}

/// The record is deleted by someone else, or the domain is deleted and created again, between
/// the read and the delete: the delete is answered 404, and the removal never reports success
/// for a value that is still published. A record that is gone for another reason is a success.
#[tokio::test]
async fn yandex_360_delete_not_found_reads_again() {
    let (mock, client) = setup().await;
    let control = mock.control();
    add(&client, "AAA").await.unwrap();
    let id = control.records()[0].id;
    let hook = control.clone();
    mock.faults().push(Fault::on("DELETE", RECORD).run(move || {
        hook.delete_record(id);
    }));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.records().is_empty());

    add(&client, "AAA").await.unwrap();
    let hook = control.clone();
    mock.faults().push(Fault::on("DELETE", RECORD).run(move || {
        hook.recreate_domain("example.org");
    }));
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

/// Retry behavior: a create is sent once whatever happens (a 502, a 429 and a 401 are the
/// operation's error, and the repeat starts with a read); a repeated create could add a second
/// copy of the value.
#[tokio::test]
async fn yandex_360_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let posts = || mock.log().count(Some("POST"), RECORDS);

    mock.faults().push(Fault::on("POST", RECORDS).status(502));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(posts(), 1);
    assert!(mock.control().records().is_empty());

    mock.faults()
        .push(Fault::on("POST", RECORDS).rate_limited("1"));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(posts(), 2);

    mock.faults().push(Fault::on("POST", RECORDS).status(401));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert_eq!(posts(), 3);
    assert!(mock.control().records().is_empty());

    // The create is answered 502 but was applied: the repeat finds the value instead of
    // adding a second copy.
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("POST", RECORDS)
            .run(move || {
                hook.insert_record("example.org", NAME, "TXT", "AAA", 300);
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
    mock.faults().push(Fault::on("POST", RECORDS).respond(
        400,
        r#"{"code":400,"message":"ttl is too low","details":[]}"#,
    ));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(posts(), 5);
}

/// The delete of one record by its identifier is the one write that is repeated: a 502 is
/// retried, and a retry that finds the record gone is a success. A rate limit with a long wait
/// and a rejected token are not repeated.
#[tokio::test]
async fn yandex_360_delete_by_id_is_retried() {
    let (mock, client) = setup().await;
    let deletes = || mock.log().count(Some("DELETE"), RECORD);
    add(&client, "AAA").await.unwrap();
    mock.faults().push(Fault::on("DELETE", RECORD).status(502));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(deletes(), 2);
    assert!(mock.control().records().is_empty());

    // The first delete is applied and its answer lost; the retry is answered 404, and the
    // new read finds the value gone.
    add(&client, "AAA").await.unwrap();
    let hook = mock.control().clone();
    let id = mock.control().records()[0].id;
    mock.faults().push(
        Fault::on("DELETE", RECORD)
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
        .push(Fault::on("DELETE", RECORD).rate_limited("120"));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), Some(Duration::from_secs(120)));
    assert_eq!(deletes(), 5);
    mock.faults().push(Fault::on("DELETE", RECORD).status(401));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert_eq!(deletes(), 6);
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
}

// ---- Requests, names and TTLs ------------------------------------------------------------------

/// The requests as the documentation and lego describe them: the token in `Authorization` with
/// the `OAuth` prefix, the organization in the path, the listing's paging, the create's four
/// fields with the name relative to the zone, the delete by identifier.
#[tokio::test]
async fn yandex_360_request_shapes() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    let log = mock.log();
    let list = log.matching(Some("GET"), RECORDS).pop().unwrap();
    assert_eq!(
        list.path,
        "/directory/v1/org/7654321/domains/example.org/dns"
    );
    assert_eq!(list.query.as_deref(), Some("page=1&perPage=1000"));
    assert_eq!(list.header("authorization"), Some("OAuth test-only-token"));
    let post = log.matching(Some("POST"), RECORDS).pop().unwrap();
    assert_eq!(
        post.path,
        "/directory/v1/org/7654321/domains/example.org/dns"
    );
    assert_eq!(post.header("authorization"), Some("OAuth test-only-token"));
    assert_eq!(
        post.body_json().unwrap(),
        serde_json::json!({
            "type": "TXT", "name": "_acme-challenge", "text": "AAA", "ttl": 300
        })
    );
    // A deeper name is written relative to the zone, all its labels.
    let deep = dn("_acme-challenge.www.example.org");
    client
        .add_txt_value(&zone(), &deep, &txt("BBB"), None)
        .await
        .unwrap();
    let post = log.matching(Some("POST"), RECORDS).pop().unwrap();
    assert_eq!(post.body_json().unwrap()["name"], "_acme-challenge.www");

    let id = mock.control().records()[0].id;
    remove(&client, "AAA").await.unwrap();
    let delete = log.matching(Some("DELETE"), RECORD).pop().unwrap();
    assert_eq!(
        delete.path,
        format!("/directory/v1/org/7654321/domains/example.org/dns/{id}")
    );
    assert_eq!(
        delete.header("authorization"),
        Some("OAuth test-only-token")
    );
    assert!(delete.body.is_empty());
}

/// Names are written relative to the zone and read back in that form, the one the live API
/// lists.
#[tokio::test]
async fn yandex_360_names_are_relative_to_the_zone() {
    let (mock, client) = setup().await;
    for (owner, stored) in [
        (dn("_acme-challenge.www.example.org"), "_acme-challenge.www"),
        (name(), "_acme-challenge"),
        (dn("UPPER.example.org"), "upper"),
        (dn("*.w.example.org"), "*.w"),
    ] {
        let add = |value: &'static str| {
            let (client, owner) = (&client, owner.clone());
            async move {
                client
                    .add_txt_value(&zone(), &owner, &txt(value), None)
                    .await
                    .unwrap()
            }
        };
        assert_eq!(add("AAA").await, AddOutcome::Created, "{owner}");
        assert_eq!(add("AAA").await, AddOutcome::AlreadyPresent, "{owner}");
        assert_eq!(add("BBB").await, AddOutcome::Appended, "{owner}");
        assert!(
            mock.control()
                .records()
                .iter()
                .any(|r| r.name == stored && r.text == "AAA"),
            "{owner}: {:?}",
            mock.control().records()
        );
        assert_eq!(
            client
                .remove_txt_value(&zone(), &owner, &txt("AAA"))
                .await
                .unwrap(),
            RemoveOutcome::Removed
        );
    }
    assert_eq!(mock.control().records().len(), 4);

    // A listing that stated the full name with a trailing dot, which the API was not seen to
    // do, is read as that absolute name.
    mock.faults().push(Fault::on("GET", RECORDS).respond(
        200,
        r#"{"records":[{"recordId":1,"type":"TXT","name":"_acme-challenge.example.org.","text":"AAA","ttl":300}],"page":1,"pages":1,"perPage":1000,"total":1}"#,
    ));
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
}

/// The zone's own name: the value operations write nothing there, and the add is refused before
/// any request (design section 3.1), whether or not the value is there already; a value found
/// there, listed as `@`, can be removed.
#[tokio::test]
async fn yandex_360_apex_is_read_but_not_written() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", "example.org", "TXT", "foreign", 300);
    let add_at_apex = |value: &'static str| {
        let client = &client;
        async move {
            client
                .add_txt_value(&zone(), &zone(), &txt(value), None)
                .await
        }
    };
    for value in ["foreign", "new"] {
        let e = add_at_apex(value).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value}: {e:?}");
    }
    assert!(mock.log().is_empty());
    assert_eq!(
        client
            .remove_txt_value(&zone(), &zone(), &txt("foreign"))
            .await
            .unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.records().is_empty());
}

/// Names that merely look like ours are skipped: a neighbor below the name, a name with ours as
/// its tail, and a name that is ours only in the other spelling of a deeper name.
#[tokio::test]
async fn yandex_360_exact_name_match() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", "x._acme-challenge", "TXT", "AAA", 300);
    control.insert_record("example.org", "_acme-challenge.sub", "TXT", "AAA", 300);
    control.insert_record(
        "example.org",
        "_acme-challenge.example.org.sub",
        "TXT",
        "AAA",
        300,
    );
    control.insert_record("example.org", "acme-challenge", "TXT", "AAA", 300);
    let original = control.records();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(control.txt_values(NAME), ["AAA"]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(control.records(), original);
}

/// The TTL of a new record is the caller's, else the configured one; a value added to an
/// existing set gets the set's TTL as read (the smallest), whatever the caller asks.
#[tokio::test]
async fn yandex_360_ttl_policy() {
    let mock = Yandex360Mock::start(Seed::standard()).await;
    let mut config = settings(mock.base_url());
    config.ttl = RrsetTtl::from_secs(90).unwrap();
    let client = Yandex360::new(config, credentials(TOKEN), &context()).unwrap();
    let ttl = |name: &str| mock.control().txt_records(name)[0].ttl;
    let other = dn("a.example.org");
    let third = dn("b.example.org");
    client
        .add_txt_value(&zone(), &other, &txt("v"), None)
        .await
        .unwrap();
    assert_eq!(ttl("a.example.org"), 90);
    client
        .add_txt_value(
            &zone(),
            &third,
            &txt("v"),
            Some(RrsetTtl::from_secs(120).unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(ttl("b.example.org"), 120);

    let control = mock.control();
    control.insert_record("example.org", NAME, "TXT", "foreign-1", 900);
    control.insert_record("example.org", NAME, "TXT", "foreign-2", 600);
    client
        .add_txt_value(
            &zone(),
            &name(),
            &txt("ours"),
            Some(RrsetTtl::from_secs(3000).unwrap()),
        )
        .await
        .unwrap();
    let ours = control
        .txt_records(NAME)
        .into_iter()
        .find(|r| r.text == "ours")
        .unwrap();
    assert_eq!(ours.ttl, 600);
}

/// The API requires a TTL: a record whose TTL the listing does not state joins the name with the
/// configured one.
#[tokio::test]
async fn yandex_360_unreported_ttl_is_the_configured_one() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("GET", RECORDS).respond(
        200,
        r#"{"records":[{"recordId":1,"type":"TXT","name":"_acme-challenge","text":"foreign"}],"page":1,"pages":1,"perPage":50,"total":1}"#,
    ));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);
    let post = mock.log().matching(Some("POST"), RECORDS).pop().unwrap();
    assert_eq!(post.body_json().unwrap()["ttl"], 300);
}

// ---- Listings ----------------------------------------------------------------------------------

/// Pages are fetched by number until the last one. A value on the last page is found.
#[tokio::test]
async fn yandex_360_listing_pages_by_number() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_page_cap(1);
    control.insert_record("example.org", NAME, "TXT", "foreign-1", 300);
    control.insert_record("example.org", NAME, "TXT", "foreign-2", 300);
    control.insert_record("example.org", NAME, "TXT", "AAA", 300);
    control.insert_record("example.org", "other.example.org", "TXT", "AAA", 300);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    let gets = mock.log().matching(Some("GET"), RECORDS);
    let queries: Vec<_> = gets.iter().map(|r| r.query.clone().unwrap()).collect();
    assert_eq!(
        queries,
        [
            "page=1&perPage=1000",
            "page=2&perPage=1000",
            "page=3&perPage=1000",
            "page=4&perPage=1000"
        ]
    );
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.txt_values(NAME), ["foreign-1", "foreign-2"]);
}

/// A listing that lacks the counts or the list, or has an empty page before its end, is an
/// error at once; one that holds fewer records than it states is read again, three times in
/// all, and is then an error. Never a shorter result, and nothing is written after it.
#[tokio::test]
async fn yandex_360_truncated_listing_is_protocol() {
    let (mock, client) = setup().await;
    let record =
        r#"{"recordId":1,"type":"TXT","name":"_acme-challenge","text":"foreign","ttl":300}"#;
    for body in [
        // No total, no page count.
        format!(r#"{{"records":[{record}],"page":1,"pages":1}}"#),
        format!(r#"{{"records":[{record}],"page":1,"total":1}}"#),
        // No list.
        r#"{"page":1,"pages":1,"total":0}"#.to_owned(),
        r#"{"records":null,"page":1,"pages":1,"total":0}"#.to_owned(),
        // An empty page before the last.
        r#"{"records":[],"page":1,"pages":2,"total":1}"#.to_owned(),
        // Not JSON.
        "<html>oops</html>".to_owned(),
    ] {
        mock.log().clear();
        mock.faults()
            .push(Fault::on("GET", RECORDS).respond(200, body.clone()));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
        mock.faults()
            .push(Fault::on("GET", RECORDS).respond(200, body.clone()));
        let e = remove(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
        // Read once each: such an answer is not read again.
        assert_eq!(mock.log().count(Some("GET"), RECORDS), 2, "{body}");
    }
    // Ends before the total, on every attempt.
    let short = format!(r#"{{"records":[{record}],"page":1,"pages":1,"perPage":50,"total":3}}"#);
    for attempt in 0..2 {
        mock.log().clear();
        mock.faults().push(
            Fault::on("GET", RECORDS)
                .times(3)
                .respond(200, short.clone()),
        );
        let e = if attempt == 0 {
            add(&client, "AAA").await.unwrap_err()
        } else {
            remove(&client, "AAA").await.unwrap_err()
        };
        assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
        assert_eq!(mock.log().count(Some("GET"), RECORDS), 3);
    }
    // A second page that ends short of the total, on every attempt.
    mock.log().clear();
    for _ in 0..3 {
        mock.faults().push(Fault::on("GET", RECORDS).respond(
            200,
            format!(r#"{{"records":[{record}],"page":1,"pages":2,"perPage":1,"total":2}}"#),
        ));
        mock.faults().push(Fault::on("GET", RECORDS).respond(
            200,
            r#"{"records":[],"page":2,"pages":2,"perPage":1,"total":2}"#,
        ));
    }
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 6);
    assert_eq!(writes(&mock), 0);
    let zones = r#"{"domains":[{"name":"example.org","delegated":true}],"page":1,"pages":1,"perPage":10,"total":3}"#;
    mock.faults()
        .push(Fault::on("GET", DOMAINS).times(3).respond(200, zones));
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), DOMAINS), 3);
    mock.faults()
        .push(Fault::on("GET", DOMAINS).respond(200, r#"{"page":1,"pages":1,"total":0}"#));
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

/// The pages of one listing are checked against each other: a record that comes twice, with
/// another one missing for it, makes the client read the whole listing again, and a listing
/// that agrees on the second attempt is the result. One that never agrees is an error.
#[tokio::test]
async fn yandex_360_listing_pages_that_disagree_are_read_again() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for (index, owner) in ["a", "b", "c", "d"].into_iter().enumerate() {
        control.insert_fields(
            "example.org",
            owner,
            "A",
            serde_json::json!({ "address": format!("192.0.2.{index}") }),
            300,
        );
    }
    control.set_page_cap(2);
    let record = |id: u32, name: &str| {
        format!(r#"{{"recordId":{id},"type":"A","name":"{name}","address":"192.0.2.9","ttl":300}}"#)
    };
    // The second page repeats the last record of the first; the fourth record is on no page.
    let first = format!(
        r#"{{"records":[{},{}],"page":1,"pages":2,"perPage":2,"total":4}}"#,
        record(1, "a"),
        record(2, "b")
    );
    let second = format!(
        r#"{{"records":[{},{}],"page":2,"pages":2,"perPage":2,"total":4}}"#,
        record(2, "b"),
        record(3, "c")
    );
    let repeat = |times: usize| {
        for _ in 0..times {
            mock.faults()
                .push(Fault::on("GET", RECORDS).respond(200, first.clone()));
            mock.faults()
                .push(Fault::on("GET", RECORDS).respond(200, second.clone()));
        }
    };

    // Once: the second attempt reads the mock's own four records.
    repeat(1);
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets.len(), 4, "{:?}", listing.rrsets);
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 4);

    // On every attempt: an error, after three readings of two pages.
    mock.log().clear();
    repeat(3);
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 6);
    // The same before a write: nothing is written.
    repeat(3);
    let set = rr("d.example.org", RecordType::A, None, &["192.0.2.77"]);
    let e = client
        .set_rrset(&zone(), &set, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(record_writes(&mock), 0);
}

/// Fourteen records in pages of two, as the live API was seen to give them on 2026-12-06: seven
/// pages, every record once.
#[tokio::test]
async fn yandex_360_fourteen_records_in_seven_pages() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for index in 0..14 {
        control.insert_fields(
            "example.org",
            &format!("p{index}"),
            "A",
            serde_json::json!({ "address": format!("192.0.2.{index}") }),
            300,
        );
    }
    control.set_page_cap(2);
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets.len(), 14);
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 7);
}

/// Domains come ten to a page at most (the documented maximum); the ones not delegated to Yandex
/// are not zones the client can manage.
#[tokio::test]
async fn yandex_360_list_zones_pages_and_skips_undelegated() {
    let (mock, client) = setup().await;
    mock.control().insert_domain("other.test", true);
    mock.control().insert_domain("parked.test", false);
    mock.control().insert_domain("third.test", true);
    mock.control().set_page_cap(1);
    let zones = client.list_zones().await.unwrap();
    let names: Vec<_> = zones
        .iter()
        .map(|z| z.name.without_dot().to_owned())
        .collect();
    assert_eq!(names, ["example.org", "other.test", "third.test"]);
    let gets = mock.log().matching(Some("GET"), DOMAINS);
    assert_eq!(gets.len(), 4);
    assert_eq!(gets[0].query.as_deref(), Some("page=1&perPage=10"));

    // A domain whose `delegated` is not stated is not taken for a delegated one.
    mock.faults().push(Fault::on("GET", DOMAINS).respond(
        200,
        r#"{"domains":[{"name":"example.org"}],"page":1,"pages":1,"perPage":10,"total":1}"#,
    ));
    assert!(client.list_zones().await.unwrap().is_empty());
}

// ---- check -------------------------------------------------------------------------------------

/// `check` reads the domain listing on every call, so a token revoked in between is noticed, and
/// reads the records of every zone afresh.
#[tokio::test]
async fn yandex_360_check_exercises_the_credentials() {
    let (mock, client) = setup().await;
    let report = client.check(&[zone(), dn("missing.test")]).await.unwrap();
    assert!(report.credentials_verified);
    assert!(report.zones[0].found && report.zones[0].detail.is_none());
    assert!(!report.zones[1].found && report.zones[1].detail.is_none());
    client.check(&[]).await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), DOMAINS), 2);
    // The zone that exists is read; the one the organization lacks is not asked for.
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 1);
    assert_eq!(
        mock.log().matching(Some("GET"), RECORDS)[0]
            .query
            .as_deref(),
        Some("page=1&perPage=1")
    );

    // The domain listing is refused: the credentials are not accepted, and no zone is read.
    mock.faults().push(Fault::on("GET", DOMAINS).status(401));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    mock.faults().push(Fault::on("GET", DOMAINS).status(403));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    // Another refusal is the provider's refusal with its message, not an answer in an
    // unexpected form.
    mock.faults().push(
        Fault::on("GET", DOMAINS).respond(400, r#"{"code":400,"message":"refused","details":[]}"#),
    );
    let e = client.check(&[zone()]).await.unwrap_err();
    match &e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(*status, Some(400));
            assert_eq!(detail.as_str(), "refused");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 1);

    // The token may read domains but not manage DNS: the record read says so.
    mock.faults().push(Fault::on("GET", RECORDS).status(403));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    // The domain is gone between the two reads.
    mock.faults().push(Fault::on("GET", RECORDS).status(404));
    let report = client.check(&[zone()]).await.unwrap();
    assert!(!report.zones[0].found);
    // An answer that is not a listing.
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(200, r#"{"page":1}"#));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");

    let wrong = client_with(&mock, "wrong-token", &context());
    let e = wrong.check(&[]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert!(!format!("{e} {e:?} {wrong:?}").contains("wrong-token"));

    // Another organization's ID: the provider refuses access.
    let mut config = settings(mock.base_url());
    config.org_id = "1111".into();
    let other = Yandex360::new(config, credentials(TOKEN), &context()).unwrap();
    let e = other.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
}

/// A domain that is not delegated to Yandex is reported as not found, with the reason, and its
/// records are not read.
#[tokio::test]
async fn yandex_360_check_reports_undelegated_domains() {
    let (mock, client) = setup().await;
    mock.control().insert_domain("parked.test", false);
    let report = client.check(&[dn("parked.test"), zone()]).await.unwrap();
    assert!(!report.zones[0].found);
    let detail = report.zones[0].detail.as_ref().unwrap();
    assert!(detail.as_str().contains("not delegated"), "{detail:?}");
    assert!(report.zones[1].found);
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 1);
    // A domain whose `delegated` is not stated is not taken for a delegated one.
    mock.faults().push(Fault::on("GET", DOMAINS).respond(
        200,
        r#"{"domains":[{"name":"example.org"}],"page":1,"pages":1,"perPage":10,"total":1}"#,
    ));
    let report = client.check(&[zone()]).await.unwrap();
    assert!(!report.zones[0].found);
}

// ---- Errors ------------------------------------------------------------------------------------

#[tokio::test]
async fn yandex_360_zone_not_found() {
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
    // The domain is deleted between the read and the create.
    mock.faults().push(Fault::on("POST", RECORDS).status(404));
    let e = add(&client, "AAA").await.unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
}

#[tokio::test]
async fn yandex_360_rate_limit() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", RECORDS).rate_limited("1"));
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 2);
    mock.faults()
        .push(Fault::on("GET", RECORDS).rate_limited("120"));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), Some(Duration::from_secs(120)));
}

/// A 5xx on a read is retried; three in a row are `Transient`, which is retryable.
#[tokio::test]
async fn yandex_360_server_errors_are_retried_then_transient() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("GET", RECORDS).status(502));
    add(&client, "AAA").await.unwrap();
    mock.faults()
        .push(Fault::on("GET", RECORDS).times(3).status(503));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 5);
}

/// The provider's refusals are `Rejected` with the status and its message; a status the client
/// cannot interpret is `Protocol`.
#[tokio::test]
async fn yandex_360_refusals_are_rejected() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", RECORDS).respond(
        400,
        r#"{"code":400,"message":"ttl is too low","details":[]}"#,
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    match e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(status, Some(400));
            assert_eq!(detail.as_str(), "ttl is too low");
        }
        other => panic!("{other:?}"),
    }
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(418, r#"{"message":"no"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(204, ""));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    // An answer to a create without the record it created.
    mock.faults()
        .push(Fault::on("POST", RECORDS).respond(200, "{}"));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn yandex_360_from_json_builds_the_client() {
    let mock = Yandex360Mock::start(Seed::standard()).await;
    let ctx = context();
    let client = AnyProvider::from_json(
        ProviderId::Yandex360,
        &settings_json(&mock),
        &SecretString::from(format!("{{\"oauth_token\": \"{TOKEN}\", \"other\": 1}}")),
        &ctx,
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::Yandex360);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

/// The smallest configuration the shared test support uses to build a client without a request.
#[test]
fn yandex_360_minimal_configuration_builds() {
    let client = AnyProvider::from_json(
        ProviderId::Yandex360,
        r#"{"org_id":"7654321","base_url":"http://127.0.0.1:9"}"#,
        &SecretString::from(r#"{"oauth_token":"test-only-token"}"#.to_owned()),
        &context(),
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::Yandex360);
    // The organization is required: a settings object without it is refused by name, not
    // read as an empty organization ID (design section 2.8).
    for settings in ["{}", r#"{"base_url":"http://127.0.0.1:9","ttl":300}"#] {
        let e = AnyProvider::from_json(
            ProviderId::Yandex360,
            settings,
            &SecretString::from(r#"{"oauth_token":"test-only-token"}"#.to_owned()),
            &context(),
        )
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config);
        assert_eq!(
            e.to_string(),
            "invalid provider configuration: the settings lack the required key org_id",
            "{settings}"
        );
    }
}

/// A token pasted with surrounding whitespace is sent without it.
#[tokio::test]
async fn yandex_360_token_is_trimmed() {
    let mock = Yandex360Mock::start(Seed::standard()).await;
    let client = client_with(&mock, &format!(" {TOKEN}\n"), &context());
    client.check(&[zone()]).await.unwrap();
}

/// Configuration errors are `Config`, name the key and never repeat a value.
#[test]
fn yandex_360_config_errors_name_no_value() {
    let ctx = context();
    let canary = "cfg-canary-91d2";
    let base = || serde_json::json!({ "base_url": "http://127.0.0.1:1", "org_id": "7654321" });
    let with = |key: &str, value: serde_json::Value| {
        let mut settings = base();
        settings[key] = value;
        settings
    };
    let token = serde_json::json!({"oauth_token": "tk"}).to_string();
    let cases = [
        // A TTL the record model does not hold is not a settings object at all.
        (
            with("ttl", serde_json::json!(2_147_483_648_u64)),
            token.clone(),
            "settings",
        ),
        (
            with("ttl", serde_json::json!(-1)),
            token.clone(),
            "settings",
        ),
        // The API has no default TTL of its own to ask for.
        (
            with("ttl", serde_json::json!("provider_default")),
            token.clone(),
            "ttl",
        ),
        (
            with("org_id", serde_json::json!("")),
            token.clone(),
            "org_id",
        ),
        (
            with("org_id", serde_json::json!(format!("1/../{canary}"))),
            token.clone(),
            "org_id",
        ),
        (
            with("org_id", serde_json::json!("12345678901234567890")),
            token.clone(),
            "org_id",
        ),
        (
            with(canary, serde_json::json!(canary)),
            token.clone(),
            "unknown keys",
        ),
        (
            with(
                "base_url",
                serde_json::json!(format!("http://example.com/{canary}")),
            ),
            token.clone(),
            "base_url",
        ),
        (
            with(
                "base_url",
                serde_json::json!(format!("https://u:{canary}@api.example.org")),
            ),
            token.clone(),
            "base_url",
        ),
        (
            base(),
            serde_json::json!({"oauth_token": 5, canary: canary}).to_string(),
            "oauth_token",
        ),
        (
            base(),
            serde_json::json!({"token": canary}).to_string(),
            "oauth_token",
        ),
        (
            base(),
            serde_json::json!({"oauth_token": ""}).to_string(),
            "oauth_token",
        ),
        (
            base(),
            serde_json::json!({"oauth_token": "  \n"}).to_string(),
            "oauth_token",
        ),
    ];
    for (settings, credentials, key) in cases {
        let e = AnyProvider::from_json(
            ProviderId::Yandex360,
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
    // A token with a character a header cannot carry is a configuration error.
    let e = Yandex360::new(
        Yandex360Config::new(ORG_ID),
        credentials("bad\u{1}token"),
        &ctx,
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config);
    assert!(!format!("{e}").contains("bad"));
}

/// Every key of the metadata is a key of the settings or of the credentials, and the other way
/// round; the defaults of the metadata are those of the settings type.
#[test]
fn yandex_360_config_keys_match_metadata() {
    let meta = ProviderId::Yandex360.meta();
    let settings = serde_json::to_value(Yandex360Config::new(ORG_ID)).unwrap();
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
    assert_eq!(secret, ["oauth_token"]);
    for field in meta.fields.iter().filter(|f| f.default.is_some()) {
        let value = &settings[field.key];
        let text = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        assert_eq!(Some(text.as_str()), field.default, "{}", field.key);
    }
    let required: Vec<&str> = meta
        .fields
        .iter()
        .filter(|f| f.required)
        .map(|f| f.key)
        .collect();
    assert_eq!(required, ["org_id", "oauth_token"]);
    let caps = &meta.capabilities;
    assert!(caps.list_zones && caps.add_txt_value && caps.remove_txt_value);
    assert!(caps.list_rrsets && caps.get_rrset && caps.set_rrset && caps.delete_rrset);
    // What the live API showed on 2026-12-06: TXT values beyond plain ones, NS by `target`,
    // and name servers that need more than the general five minutes.
    assert!(!caps.txt_plain_only);
    assert!(caps.can_write(RecordType::NS) && caps.can_write(RecordType::CAA));
    assert!(!caps.can_read(RecordType::TLSA));
    assert_eq!(
        meta.default_propagation_timeout,
        Some(Duration::from_secs(3360))
    );
    assert!(meta.verified);
    // The ends of the TTL range are accepted as the configured TTL too.
    for ttl in [0, 2_147_483_647] {
        let mut config = crate::settings("http://127.0.0.1:9".to_owned());
        config.ttl = RrsetTtl::from_secs(ttl).unwrap();
        Yandex360::new(config, credentials(TOKEN), &context()).unwrap();
    }
}

// ---- Record level (design sections 3.4, 3.6 and 12.3) ------------------------------------------

/// The TTL a new set gets when the caller gives none: the configured default.
const DEFAULT_TTL: u32 = 300;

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

/// `set` with the configured default TTL when it has none.
fn with_default_ttl(set: &RrSet) -> RrSet {
    set.clone().with_ttl(
        set.ttl()
            .or(Some(RrsetTtl::from_secs(DEFAULT_TTL).unwrap())),
    )
}

/// Number of record write requests: creates, edits and deletes.
fn record_writes(mock: &Yandex360Mock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), RECORDS)
        + log.count(Some("POST"), RECORD)
        + log.count(Some("DELETE"), RECORD)
}

/// Number of edit requests.
fn edits(mock: &Yandex360Mock) -> usize {
    mock.log().count(Some("POST"), RECORD)
}

/// The main field of each record of `rtype` at `owner` (`address`, `target`, `exchange`, `value`
/// or `text`), sorted.
fn stored(mock: &Yandex360Mock, owner: &str, rtype: &str) -> Vec<String> {
    let mut values: Vec<String> = mock
        .control()
        .records_at(owner, rtype)
        .into_iter()
        .map(|r| {
            ["address", "target", "exchange", "value"]
                .iter()
                .find_map(|key| r.field(key).map(str::to_owned))
                .unwrap_or(r.text)
        })
        .collect();
    values.sort();
    values
}

/// Every supported type through set, get and list with canonical equality: the apex (written
/// `@`), an IDN name, a wildcard, multi-value sets, an NS set below the zone, a TXT value of a
/// full character-string and TXT values with a space, a quote, a backslash and text outside
/// ASCII.
#[tokio::test]
async fn yandex_360_record_round_trips() {
    let (mock, client) = setup().await;
    let long = format!("\"{}\"", "x".repeat(255));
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
            Some(600),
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
            Some(3600),
            &[
                "0 issue \"letsencrypt.org\"",
                "128 iodef \"mailto:sec@example.org\"",
            ],
        ),
        rr("example.org", RecordType::TXT, None, &[&long, "\"v=1\""]),
        rr(
            "sub.example.org",
            RecordType::NS,
            None,
            &["ns1.example.net.", "ns2.example.net."],
        ),
        rr(
            "text.example.org",
            RecordType::TXT,
            None,
            &[
                "\"two words; in\\\"ner\"",
                "\"back\\\\slash\"",
                "\"\\209\\142\\208\\189\"",
            ],
        ),
    ];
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
        let got = client
            .get_rrset(&zone(), set.name(), set.rtype())
            .await
            .unwrap();
        assert_eq!(got.as_ref(), Some(&with_default_ttl(set)), "{label}");
        assert!(got.unwrap().records().iter().all(RecordData::is_canonical));
        // A repeat changes nothing.
        let before = record_writes(&mock);
        assert_eq!(
            client.set_rrset(&zone(), set, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged,
            "{label}"
        );
        assert_eq!(record_writes(&mock), before, "{label}");
    }
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
    assert_eq!(listing.rrsets.len(), sets.len());
    for set in &sets {
        let expected = with_default_ttl(set);
        assert!(listing.rrsets.contains(&expected), "{expected:?}");
    }

    // The fields the API stores.
    let control = mock.control();
    let apex: Vec<_> = control
        .records()
        .into_iter()
        .filter(|r| r.name == "@")
        .map(|r| r.rtype)
        .collect();
    assert_eq!(apex.len(), 8, "{apex:?}");
    let mx = control.records_at("example.org", "MX");
    assert!(
        mx.iter()
            .any(|r| r.field("exchange") == Some("mail.example.org.")
                && r.number("preference") == Some(10))
    );
    let srv = control.records_at("_sip._tcp.example.org", "SRV");
    assert!(
        srv.iter()
            .any(|r| r.field("target") == Some("sip.example.org.")
                && r.number("priority") == Some(1)
                && r.number("weight") == Some(5)
                && r.number("port") == Some(5060))
    );
    let caa = control.records_at("example.org", "CAA");
    assert!(
        caa.iter()
            .any(|r| r.field("value") == Some("letsencrypt.org")
                && r.number("flag") == Some(0)
                && r.field("tag") == Some("issue")
                && r.ttl == 3600)
    );
    assert_eq!(
        stored(&mock, "www.example.org", "CNAME"),
        ["target.example.net."]
    );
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
    assert!(
        control
            .records()
            .iter()
            .any(|r| r.rtype == "TXT" && r.text == "x".repeat(255))
    );
    assert_eq!(
        stored(&mock, "sub.example.org", "NS"),
        ["ns1.example.net.", "ns2.example.net."]
    );
    // The TXT values as they are stored and published: the octets themselves.
    assert_eq!(
        stored(&mock, "text.example.org", "TXT"),
        ["back\\slash", "two words; in\"ner", "юн"]
    );

    // A host name stated without its trailing dot by another writer reads as the same value.
    control.insert_fields(
        "example.org",
        "other",
        "MX",
        serde_json::json!({"exchange": "Mail.Example.org", "preference": 10}),
        600,
    );
    let other = rr(
        "other.example.org",
        RecordType::MX,
        None,
        &["10 mail.example.org."],
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &dn("other.example.org"), RecordType::MX)
            .await
            .unwrap(),
        Some(
            other
                .clone()
                .with_ttl(Some(RrsetTtl::from_secs(600).unwrap()))
        )
    );
    let before = record_writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &other, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(record_writes(&mock), before);
}

/// `Expect::Absent` on an existing set and `Expect::Matches` on a different or missing one are
/// `PreconditionFailed` and write nothing; an expectation that holds lets the write through.
#[tokio::test]
async fn yandex_360_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_fields(
        "example.org",
        www,
        "A",
        serde_json::json!({"address": "192.0.2.1"}),
        600,
    );
    let original = control.records();
    let wanted = rr(www, RecordType::A, None, &["192.0.2.7"]);
    let other = rr(www, RecordType::A, None, &["192.0.2.2"]);
    let more = rr(www, RecordType::A, None, &["192.0.2.1", "192.0.2.2"]);
    let ttl = rr(www, RecordType::A, Some(300), &["192.0.2.1"]);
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
    let txt = rr(www, RecordType::TXT, None, &["\"v\""]);
    let e = client
        .set_rrset(&zone(), &txt, Expect::Matches(&txt))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    let e = client
        .delete_rrset(&zone(), &dn(www), RecordType::TXT, Expect::Matches(&txt))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    assert_eq!(record_writes(&mock), 0);
    assert_eq!(control.records(), original);

    // The expectation holds, with the TTL and without one.
    let current = rr(www, RecordType::A, Some(600), &["192.0.2.1"]);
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

/// `Any` replaces whatever is there; an equal set is `Unchanged` without a write; a TTL change
/// alone edits the records in place, keeping their values; a delete removes every record and a
/// repeat is `NotPresent`.
#[tokio::test]
async fn yandex_360_set_any_replaces_and_delete_converges() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    for address in ["192.0.2.1", "192.0.2.2"] {
        control.insert_fields(
            "example.org",
            www,
            "A",
            serde_json::json!({ "address": address }),
            600,
        );
    }
    let replaced = rr(www, RecordType::A, None, &["192.0.2.2", "192.0.2.3"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &replaced, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.2", "192.0.2.3"]);
    // The record that stays is not touched: one create, one delete, no edit.
    let log = mock.log();
    assert_eq!(log.count(Some("POST"), RECORDS), 1);
    assert_eq!(log.count(Some("DELETE"), RECORD), 1);
    assert_eq!(edits(&mock), 0);
    // The new record got the set's TTL as read.
    assert!(control.records_at(www, "A").iter().all(|r| r.ttl == 600));

    let before = record_writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &replaced, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(record_writes(&mock), before);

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
    assert_eq!(edits(&mock), 2);
    assert!(control.records_at(www, "A").iter().all(|r| r.ttl == 900));
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.2", "192.0.2.3"]);

    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(control.records_at(www, "A").is_empty());
    let before = record_writes(&mock);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
    assert_eq!(record_writes(&mock), before);
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(www), RecordType::A)
            .await
            .unwrap(),
        None
    );
}

/// Refusals before any request: SOA and every type outside the list are
/// `UnsupportedRecordType`; the NS set at the apex, a request for a provider default TTL and an
/// expectation about another name or type are `InvalidInput`; a name outside the zone is
/// `NameOutsideZone`.
#[tokio::test]
async fn yandex_360_record_refusals_send_nothing() {
    let (mock, client) = setup().await;
    let soa = rr(
        "example.org",
        RecordType::SOA,
        None,
        &["dns1.yandex.net. hostmaster.example.org. 1 10800 3600 604800 1800"],
    );
    let apex_ns = rr("example.org", RecordType::NS, None, &["dns1.yandex.net."]);
    let tlsa = rr(
        "_443._tcp.example.org",
        RecordType::TLSA,
        None,
        &["3 1 1 0a1b"],
    );
    for set in [&soa, &tlsa] {
        let e = client
            .set_rrset(&zone(), set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{set:?}: {e:?}");
    }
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
    for rtype in [
        RecordType::SOA,
        RecordType::TLSA,
        RecordType::PTR,
        RecordType::from_code(43),
    ] {
        let e = client.get_rrset(&zone(), &zone(), rtype).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{rtype}: {e:?}");
        let e = client
            .delete_rrset(&zone(), &zone(), rtype, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{rtype}: {e:?}");
    }

    let set = rr("www.example.org", RecordType::A, None, &["192.0.2.1"])
        .with_ttl(Some(RrsetTtl::ProviderDefault));
    let e = client
        .set_rrset(&zone(), &set, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    let a = rr("www.example.org", RecordType::A, None, &["192.0.2.1"]);
    let txt = rr("www.example.org", RecordType::TXT, None, &["\"v\""]);
    let e = client
        .set_rrset(&zone(), &a, Expect::Matches(&txt))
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
            .delete_rrset(&dn(zone), &dn(owner), RecordType::A, Expect::Any)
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

    // The ends of the range are accepted.
    for ttl in [0, 2_147_483_647] {
        let set = rr("www.example.org", RecordType::A, Some(ttl), &["192.0.2.1"]);
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
        assert_eq!(
            mock.control().records_at("www.example.org", "A")[0].ttl,
            ttl
        );
    }
}

/// Values the API would change, or whose encoding at this API nothing establishes, are refused
/// after the read and nothing is written; a value already at the provider is kept as it is.
#[tokio::test]
async fn yandex_360_values_without_an_encoding_are_refused() {
    let (mock, client) = setup().await;
    for set in [
        rr("www.example.org", RecordType::TXT, None, &["\" lead\""]),
        rr("www.example.org", RecordType::TXT, None, &["\"trail \""]),
        rr(
            "www.example.org",
            RecordType::TXT,
            None,
            &["\"ends with a quote\\\"\""],
        ),
        rr("sub.example.org", RecordType::NS, None, &["."]),
        // The root only in the observed null MX and SRV "no service".
        rr("www.example.org", RecordType::MX, None, &["10 ."]),
        rr(
            "_sip._tcp.example.org",
            RecordType::SRV,
            None,
            &["1 0 5060 ."],
        ),
        rr("www.example.org", RecordType::TXT, None, &["\"\\001lead\""]),
        rr(
            "www.example.org",
            RecordType::CAA,
            None,
            &["0 issue \"ab\\\"\""],
        ),
        rr("www.example.org", RecordType::CAA, None, &["0 issue \"\""]),
    ] {
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
    }
    assert_eq!(record_writes(&mock), 0);

    // An SPF value with spaces written by someone else: listed, kept, and a value joins it.
    mock.control().insert_record(
        "example.org",
        "www.example.org",
        "TXT",
        "v=spf1 mx -all",
        300,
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
        ["plain", "v=spf1 mx -all"]
    );
}

/// A TTL change of CAA records that stay edits each of them, its `flag`, `tag` and `value`
/// restated, as the live API was seen to take it on 2026-12-07; the values stay. A CAA record
/// listed with a quote in its value (another writer's: the API keeps the quotes as part of it)
/// cannot be restated, and the change is `InvalidInput` with nothing written. Replacing the
/// values creates and deletes; the value is sent without quotes around it.
#[tokio::test]
async fn yandex_360_caa_ttl_change_is_an_edit() {
    let (mock, client) = setup().await;
    let caa = rr(
        "example.org",
        RecordType::CAA,
        None,
        &[
            "0 issue \"ca.example.net\"",
            "128 iodef \"mailto:security@example.net\"",
        ],
    );
    client
        .set_rrset(&zone(), &caa, Expect::Absent)
        .await
        .unwrap();
    let retuned = caa
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(900).unwrap()));
    assert_eq!(
        client
            .set_rrset(&zone(), &retuned, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(edits(&mock), 2);
    assert_eq!(
        client
            .get_rrset(&zone(), &zone(), RecordType::CAA)
            .await
            .unwrap(),
        Some(retuned.clone())
    );

    let next = rr(
        "example.org",
        RecordType::CAA,
        None,
        &[
            "0 issue \"other.example.net\"",
            "0 issue \"pki.example.net\"",
        ],
    );
    assert_eq!(
        client.set_rrset(&zone(), &next, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        stored(&mock, "example.org", "CAA"),
        ["other.example.net", "pki.example.net"]
    );
    assert_eq!(edits(&mock), 2);
    assert_eq!(
        client
            .delete_rrset(&zone(), &zone(), RecordType::CAA, Expect::Matches(&next))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(mock.control().records().is_empty());

    // Another writer's value with quotes in it cannot be stated back in an edit.
    let quoted = raw_create(
        &mock,
        serde_json::json!({
            "type": "CAA", "name": "q", "flag": 0, "tag": "issue",
            "value": "\"ca.example.net\"", "ttl": 300
        }),
    )
    .await;
    assert_eq!(quoted.status, 200);
    let name = dn("q.example.org");
    let current = client
        .get_rrset(&zone(), &name, RecordType::CAA)
        .await
        .unwrap()
        .unwrap();
    let before = record_writes(&mock);
    let e = client
        .set_rrset(
            &zone(),
            &current.with_ttl(Some(RrsetTtl::from_secs(900).unwrap())),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(record_writes(&mock), before);
}

/// The CAA values and tags the live API refused on 2026-12-07 are refused before any write:
/// a value with a space, and a tag other than `issue`, `issuewild` and `iodef`.
#[tokio::test]
async fn yandex_360_caa_refused_by_the_api_is_refused_before_a_request() {
    let (mock, client) = setup().await;
    for text in [
        "0 issue \"ca.example.net; account=zw\"",
        "0 issue \"ca.example.net zw\"",
        "128 issuewild \"ca.example.net; account=zw\"",
        "0 tbs \"zw\"",
    ] {
        let set = rr("caa.example.org", RecordType::CAA, None, &[text]);
        let before = record_writes(&mock);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{text}: {e:?}");
        assert_eq!(record_writes(&mock), before, "{text}");
    }
    // What the API took is written: `;` and `=` without a space, the flag 128, `iodef`.
    let taken = rr(
        "caa.example.org",
        RecordType::CAA,
        None,
        &[
            "0 issue \";\"",
            "0 issue \"ca.example.net;account=zw\"",
            "128 issuewild \"ca.example.net\"",
            "0 iodef \"mailto:security@example.net\"",
        ],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &taken, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
}

/// The listing reports every rrset of the domain with the smallest TTL of each, the NS set at
/// the apex among them; a type the model does not know, a name it cannot hold and two CNAME
/// records at one name are in `skipped`; an unparseable value is non-canonical data.
#[tokio::test]
async fn yandex_360_listing_reports_skipped_sets() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let a = |owner: &str, address: &str, ttl: u32| {
        control.insert_fields(
            "example.org",
            owner,
            "A",
            serde_json::json!({ "address": address }),
            ttl,
        )
    };
    a("www", "192.0.2.1", 600);
    a("www", "192.0.2.2", 300);
    a("odd", "not an address", 300);
    a("bad name", "192.0.2.9", 300);
    for ns in ["dns1.yandex.net.", "dns2.yandex.net."] {
        control.insert_fields(
            "example.org",
            "@",
            "NS",
            serde_json::json!({ "target": ns }),
            3600,
        );
    }
    control.insert_record("example.org", "x", "WEIRD", "whatever", 300);
    for target in ["a.example.net.", "b.example.net."] {
        control.insert_fields(
            "example.org",
            "two",
            "CNAME",
            serde_json::json!({ "target": target }),
            300,
        );
    }
    control.insert_record(
        "example.org",
        "@",
        "TXT",
        "v=spf1 redirect=_spf.yandex.net",
        300,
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
            Some(300),
            &["192.0.2.1", "192.0.2.2"]
        ))
    );
    let odd = get("odd.example.org", RecordType::A).unwrap();
    assert!(!odd.records()[0].is_canonical());
    assert_eq!(odd.records()[0].as_str(), "not an address");
    assert_eq!(
        get("example.org", RecordType::TXT),
        Some(rr(
            "example.org",
            RecordType::TXT,
            Some(300),
            &["\"v=spf1 redirect=_spf.yandex.net\""]
        ))
    );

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
    assert_eq!(listing.rrsets.len(), 4);
    assert_eq!(
        get("example.org", RecordType::NS),
        Some(rr(
            "example.org",
            RecordType::NS,
            Some(3600),
            &["dns1.yandex.net.", "dns2.yandex.net."]
        ))
    );

    // The listing reads every page by number.
    control.set_page_cap(2);
    let paged = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(paged.rrsets, listing.rrsets);
    let gets = mock.log().matching(Some("GET"), RECORDS);
    assert!(
        gets.iter()
            .all(|r| r.path == "/directory/v1/org/7654321/domains/example.org/dns")
    );
    assert_eq!(
        gets.last().unwrap().query.as_deref(),
        Some("page=5&perPage=1000")
    );
}

/// A listing or a read that stops short is an error, never a shorter result, and nothing is
/// written after a short read.
#[tokio::test]
async fn yandex_360_truncated_rrset_listing_is_protocol() {
    let (mock, client) = setup().await;
    let record = r#"{"recordId":1,"type":"A","name":"www","address":"192.0.2.1","ttl":300}"#;
    let body = format!(r#"{{"records":[{record}],"page":1,"pages":1,"perPage":50,"total":2}}"#);
    // On every one of the three attempts of a read.
    let short = || {
        Fault::on("GET", RECORDS)
            .times(3)
            .respond(200, body.clone())
    };
    mock.faults().push(short());
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults().push(short());
    let e = client
        .get_rrset(&zone(), &dn("www.example.org"), RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    let set = rr("www.example.org", RecordType::A, None, &["192.0.2.2"]);
    mock.faults().push(short());
    let e = client
        .set_rrset(&zone(), &set, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults().push(short());
    let e = client
        .delete_rrset(&zone(), &dn("www.example.org"), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(record_writes(&mock), 0);
}

/// Records at other names and other types at the same name are untouched by every operation:
/// a TXT and an AAAA at the name, a name below it, a relative name that repeats the zone, and
/// an A record at the apex next to an A set at a name.
#[tokio::test]
async fn yandex_360_record_operations_touch_only_their_rrset() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record("example.org", "www", "TXT", "foreign", 300);
    control.insert_fields(
        "example.org",
        "www",
        "AAAA",
        serde_json::json!({"address": "2001:db8::1"}),
        300,
    );
    for owner in ["x.www", "www.example.org.sub", "@", "ww"] {
        control.insert_fields(
            "example.org",
            owner,
            "A",
            serde_json::json!({"address": "192.0.2.1"}),
            300,
        );
    }
    // A relative name that repeats the zone: the name below it.
    control.insert_relative(
        "example.org",
        "www.example.org",
        "A",
        serde_json::json!({"address": "192.0.2.1"}),
        300,
    );
    let others = control.records();

    let set = rr(www, RecordType::A, None, &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let set = rr(www, RecordType::A, None, &["192.0.2.5", "192.0.2.6"]);
    client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
    let set = set.with_ttl(Some(RrsetTtl::from_secs(60).unwrap()));
    client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(www), RecordType::A)
            .await
            .unwrap(),
        Some(set.clone())
    );
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert_eq!(control.records(), others);
}

/// A replacement creates the missing records before it deletes the surplus ones. A failure part
/// way leaves a superset of the old values, never a subset, and a repeat sends only the rest.
#[tokio::test]
async fn yandex_360_replacement_creates_before_it_deletes() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    for address in ["192.0.2.1", "192.0.2.2"] {
        control.insert_fields(
            "example.org",
            www,
            "A",
            serde_json::json!({ "address": address }),
            300,
        );
    }
    let wanted = rr(www, RecordType::A, None, &["192.0.2.3", "192.0.2.4"]);

    // The second create fails: the old values are all there, with the first new one.
    mock.faults()
        .push(Fault::on("POST", RECORDS).skip(1).status(502));
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(
        stored(&mock, www, "A"),
        ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    );
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 0);

    // The first delete fails (not repeated): every wanted value is published, one old one too.
    mock.faults().push(Fault::on("DELETE", RECORD).status(401));
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert_eq!(
        stored(&mock, www, "A"),
        ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]
    );

    // The repeat converges, then nothing is left to do.
    mock.log().clear();
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.3", "192.0.2.4"]);
    assert_eq!(mock.log().count(Some("POST"), RECORDS), 0);
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 2);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );

    // The order of the requests of one replacement.
    mock.log().clear();
    let next = rr(www, RecordType::A, None, &["192.0.2.5"]);
    client.set_rrset(&zone(), &next, Expect::Any).await.unwrap();
    let methods: Vec<String> = mock
        .log()
        .entries()
        .into_iter()
        .filter(|r| r.method != "GET")
        .map(|r| format!("{} {}", r.method, r.path.matches('/').count()))
        .collect();
    assert_eq!(methods, ["POST 7", "DELETE 8", "DELETE 8"]);
}

/// A CNAME is replaced in place by one edit, never by a second record next to the first; a
/// record that went away before the edit is `Conflict`, and the repeat creates it.
#[tokio::test]
async fn yandex_360_cname_is_replaced_in_place() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let id = control.insert_fields(
        "example.org",
        "www",
        "CNAME",
        serde_json::json!({"target": "old.example.net."}),
        600,
    );
    let new = rr(www, RecordType::CNAME, None, &["new.example.net."]);
    assert_eq!(
        client.set_rrset(&zone(), &new, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    let records = control.records_at(www, "CNAME");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].id, id);
    assert_eq!(records[0].field("target"), Some("new.example.net."));
    assert_eq!(records[0].ttl, 600);
    let edit = mock.log().matching(Some("POST"), RECORD).pop().unwrap();
    assert_eq!(
        edit.path,
        format!("/directory/v1/org/7654321/domains/example.org/dns/{id}")
    );
    assert_eq!(
        edit.body_json().unwrap(),
        serde_json::json!({
            "type": "CNAME", "name": "www", "ttl": 600, "target": "new.example.net."
        })
    );
    assert_eq!(mock.log().count(Some("POST"), RECORDS), 0);
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 0);

    let hook = control.clone();
    mock.faults()
        .push(Fault::on("POST", RECORD).run(move || hook.delete_record(id)));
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
    assert_eq!(stored(&mock, www, "CNAME"), ["other.example.net."]);
}

/// Per-record TTLs (design section 3.6): a set whose records disagree reads with the smallest;
/// a value added without a TTL gets it and the others keep theirs; a requested TTL is set on
/// every record that lacks it by an edit that sends the record's own value; a delete of a record
/// already gone counts as done.
#[tokio::test]
async fn yandex_360_record_ttls() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    for (address, ttl) in [("192.0.2.1", 600), ("192.0.2.2", 300)] {
        control.insert_fields(
            "example.org",
            "www",
            "A",
            serde_json::json!({ "address": address }),
            ttl,
        );
    }
    let read = client
        .get_rrset(&zone(), &dn(www), RecordType::A)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.ttl(), Some(RrsetTtl::from_secs(300).unwrap()));

    let three = rr(
        www,
        RecordType::A,
        None,
        &["192.0.2.1", "192.0.2.2", "192.0.2.3"],
    );
    client
        .set_rrset(&zone(), &three, Expect::Any)
        .await
        .unwrap();
    let ttls = |control: &zonewright_mock::yandex_360::Control| {
        let mut t: Vec<(String, u32)> = control
            .records_at(www, "A")
            .into_iter()
            .map(|r| (r.field("address").unwrap().to_owned(), r.ttl))
            .collect();
        t.sort();
        t
    };
    assert_eq!(
        ttls(control),
        [
            ("192.0.2.1".to_owned(), 600),
            ("192.0.2.2".to_owned(), 300),
            ("192.0.2.3".to_owned(), 300)
        ]
    );
    // Equal members without a TTL: unchanged, the disagreeing TTLs stay.
    let before = record_writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &three, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(record_writes(&mock), before);

    // A requested TTL: one edit, for the record that lacks it, with its own value.
    let uniform = three
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(300).unwrap()));
    mock.log().clear();
    assert_eq!(
        client
            .set_rrset(&zone(), &uniform, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let edits = mock.log().matching(Some("POST"), RECORD);
    assert_eq!(edits.len(), 1);
    assert_eq!(
        edits[0].body_json().unwrap(),
        serde_json::json!({"type": "A", "name": "www", "ttl": 300, "address": "192.0.2.1"})
    );
    assert!(ttls(control).iter().all(|(_, ttl)| *ttl == 300));
    assert_eq!(
        client
            .set_rrset(&zone(), &uniform, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );

    // A record deleted by someone else between the read and the delete.
    let id = control.records_at(www, "A")[0].id;
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("DELETE", RECORD).run(move || hook.delete_record(id)));
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(control.records_at(www, "A").is_empty());
}

/// The domain is deleted and created again, with the records under new identifiers, between
/// the read and the delete of an rrset: the delete is answered 404 while the values are still
/// published, so the result is `Conflict`, not `Deleted` (design sections 3.5 and 3.8). The
/// repeat reads the new identifiers and deletes. The same holds for the surplus record of a
/// replacement.
#[tokio::test]
async fn yandex_360_record_delete_not_found_reads_again() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let set = rr(www, RecordType::A, None, &["192.0.2.1", "192.0.2.2"]);
    client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();

    let hook = control.clone();
    mock.faults()
        .push(Fault::on("DELETE", RECORD).run(move || hook.recreate_domain("example.org")));
    let e = client
        .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.1", "192.0.2.2"]);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(stored(&mock, www, "A").is_empty());

    // A replacement whose surplus delete meets the recreated domain.
    client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("DELETE", RECORD).run(move || hook.recreate_domain("example.org")));
    let fewer = rr(www, RecordType::A, None, &["192.0.2.1"]);
    let e = client
        .set_rrset(&zone(), &fewer, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.1", "192.0.2.2"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &fewer, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.1"]);
}

/// The domain's listing shows every record at the name, so a CNAME next to other data, or other
/// data next to a CNAME, is refused after the read and before any write (RFC 1034 section
/// 3.6.2). Data at other names does not count, and an unchanged CNAME is not a write.
#[tokio::test]
async fn yandex_360_cname_next_to_other_data_is_refused() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", "www", "A", "192.0.2.1", 300);
    control.insert_record("example.org", "alias", "CNAME", "target.example.net.", 300);
    let before = control.records();

    let cname = rr(
        "www.example.org",
        RecordType::CNAME,
        None,
        &["target.example.net."],
    );
    let e = client
        .set_rrset(&zone(), &cname, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    let a = rr("alias.example.org", RecordType::A, None, &["192.0.2.2"]);
    let e = client
        .set_rrset(&zone(), &a, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(record_writes(&mock), 0);
    assert_eq!(control.records(), before);

    // At names without the other kind of data the same writes go through.
    let cname = rr(
        "new.example.org",
        RecordType::CNAME,
        None,
        &["target.example.net."],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &cname, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let a = rr("www2.example.org", RecordType::A, None, &["192.0.2.2"]);
    assert_eq!(
        client.set_rrset(&zone(), &a, Expect::Any).await.unwrap(),
        SetOutcome::Created
    );
}

/// Two clients sharing a `Context` write one name at once, the first create delayed: the
/// second reads after the first wrote, so its `Expect::Absent` fails.
#[tokio::test]
async fn yandex_360_concurrent_record_writes_are_serialized() {
    let mock = Yandex360Mock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, TOKEN, &ctx);
    let b = client_with(&mock, TOKEN, &ctx);
    mock.faults()
        .push(Fault::on("POST", RECORDS).delay(Duration::from_millis(300)));
    let first = rr("www.example.org", RecordType::A, None, &["192.0.2.1"]);
    let second = rr("www.example.org", RecordType::A, None, &["192.0.2.2"]);
    let zone = zone();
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
    assert_eq!(mock.control().records_at("www.example.org", "A").len(), 1);
}

/// Creates and edits are sent once whatever the answer (502, 429, 401); the delete of one
/// record by its identifier is repeated after a 502 only.
#[tokio::test]
async fn yandex_360_record_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let set = rr(www, RecordType::A, None, &["192.0.2.1"]);
    for (fault, kind) in [
        (Fault::on("POST", RECORDS).status(502), ErrorKind::Transient),
        (
            Fault::on("POST", RECORDS).rate_limited("1"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("POST", RECORDS).status(401), ErrorKind::Auth),
    ] {
        mock.log().clear();
        mock.faults().push(fault);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(mock.log().count(Some("POST"), RECORDS), 1);
        assert!(control.records().is_empty());
    }
    client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
    let retuned = set
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(600).unwrap()));
    for (fault, kind) in [
        (Fault::on("POST", RECORD).status(502), ErrorKind::Transient),
        (
            Fault::on("POST", RECORD).rate_limited("1"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("POST", RECORD).status(401), ErrorKind::Auth),
    ] {
        mock.log().clear();
        mock.faults().push(fault);
        let e = client
            .set_rrset(&zone(), &retuned, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(edits(&mock), 1);
    }
    for (fault, kind) in [
        (
            Fault::on("DELETE", RECORD).rate_limited("120"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("DELETE", RECORD).status(401), ErrorKind::Auth),
    ] {
        mock.log().clear();
        mock.faults().push(fault);
        let e = client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1);
    }
    mock.log().clear();
    mock.faults().push(Fault::on("DELETE", RECORD).status(502));
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 2);
}

/// The record-level requests as the sources describe them: the listing's paging, the create with
/// the type's fields and the name relative to the domain, `@` for the apex, an IDN name in
/// Punycode.
#[tokio::test]
async fn yandex_360_record_request_shapes() {
    let (mock, client) = setup().await;
    let posted = |set: RrSet| {
        let (client, mock) = (&client, &mock);
        async move {
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap();
            let post = mock.log().matching(Some("POST"), RECORDS).pop().unwrap();
            assert_eq!(
                post.path,
                "/directory/v1/org/7654321/domains/example.org/dns"
            );
            assert_eq!(post.header("authorization"), Some("OAuth test-only-token"));
            post.body_json().unwrap()
        }
    };
    use serde_json::json;
    assert_eq!(
        posted(rr(
            "example.org",
            RecordType::MX,
            None,
            &["10 mail.example.org."]
        ))
        .await,
        json!({
            "type": "MX", "name": "@", "ttl": 300, "exchange": "mail.example.org.",
            "preference": 10
        })
    );
    let get = mock.log().matching(Some("GET"), RECORDS).pop().unwrap();
    assert_eq!(get.query.as_deref(), Some("page=1&perPage=1000"));
    assert_eq!(
        posted(rr(
            "example.org",
            RecordType::CAA,
            Some(3600),
            &["0 issue \"ca.example.net\""]
        ))
        .await,
        json!({
            "type": "CAA", "name": "@", "ttl": 3600, "flag": 0, "tag": "issue",
            "value": "ca.example.net"
        })
    );
    // NS by `target`, as the live API took it on 2026-12-06.
    assert_eq!(
        posted(rr(
            "sub.example.org",
            RecordType::NS,
            None,
            &["ns.example.net."]
        ))
        .await,
        json!({"type": "NS", "name": "sub", "ttl": 300, "target": "ns.example.net."})
    );
    assert_eq!(
        posted(rr(
            "alias.example.org",
            RecordType::CNAME,
            None,
            &["target.example.net."]
        ))
        .await,
        json!({"type": "CNAME", "name": "alias", "ttl": 300, "target": "target.example.net."})
    );
    // A TXT value is sent as it is, whatever it holds.
    assert_eq!(
        posted(rr(
            "text.example.org",
            RecordType::TXT,
            None,
            &["\"semi; in\\\"ner back\\\\slash \\209\\142\""]
        ))
        .await,
        json!({
            "type": "TXT", "name": "text", "ttl": 300, "text": "semi; in\"ner back\\slash ю"
        })
    );
    assert_eq!(
        posted(rr(
            "_sip._udp.example.org",
            RecordType::SRV,
            None,
            &["1 2 3 sip.example.org."]
        ))
        .await,
        json!({
            "type": "SRV", "name": "_sip._udp", "ttl": 300, "target": "sip.example.org.",
            "priority": 1, "weight": 2, "port": 3
        })
    );
    assert_eq!(
        posted(rr(
            "bücher.example.org",
            RecordType::AAAA,
            None,
            &["2001:db8::5"]
        ))
        .await,
        json!({"type": "AAAA", "name": "xn--bcher-kva", "ttl": 300, "address": "2001:db8::5"})
    );
    assert_eq!(
        posted(rr("example.org", RecordType::TXT, None, &["\"v=1\""])).await,
        json!({"type": "TXT", "name": "@", "ttl": 300, "text": "v=1"})
    );
}

/// What the echo answers for each record-level request kind.
#[derive(Clone, Copy, Debug)]
enum RecordWrite {
    /// A create: no record at the name.
    Create,
    /// An edit in place: a CNAME at the name.
    Update,
    /// A delete: a TXT record at the name.
    Delete,
    /// The domain's record listing itself is the echo.
    List,
}

/// The record-level requests against an echo, for every dialect: the create, the edit, the
/// delete and the listing. No canary in any error or `Debug`, and the error shows the
/// redaction.
#[tokio::test]
async fn yandex_360_secret_echo_record_level() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    for dialect in dialects() {
        for (kind, statuses) in [
            (RecordWrite::Create, [400, 401, 403, 500].as_slice()),
            (RecordWrite::Update, [400, 401, 403, 500].as_slice()),
            // A 5xx to these idempotent requests is retried with real back-off sleeps; the 5xx
            // body is covered by the create and the edit.
            (RecordWrite::Delete, [400, 401, 403].as_slice()),
            (RecordWrite::List, [400, 401, 403].as_slice()),
        ] {
            for &status in statuses {
                let label = format!("{} {:?} {status} {kind:?}", dialect.name, dialect.spelling);
                let existing = match kind {
                    RecordWrite::Create | RecordWrite::List => Existing::Nothing,
                    RecordWrite::Update => Existing::Cname,
                    RecordWrite::Delete => Existing::Ours,
                };
                let mut config = dialect.echo(status);
                if !matches!(kind, RecordWrite::List) {
                    config = config.render_under(
                        "/directory",
                        listings_then(dialect.render.clone(), existing),
                    );
                }
                echo.reset(config);
                let client = echo_client(&echo, &ctx);
                let result = match kind {
                    RecordWrite::Create => {
                        let set = rr(NAME, RecordType::A, None, &["192.0.2.1"]);
                        client
                            .set_rrset(&zone(), &set, Expect::Any)
                            .await
                            .map(|o| format!("{o:?}"))
                    }
                    RecordWrite::Update => {
                        let set = rr(NAME, RecordType::CNAME, None, &["new.example.net."]);
                        client
                            .set_rrset(&zone(), &set, Expect::Any)
                            .await
                            .map(|o| format!("{o:?}"))
                    }
                    RecordWrite::Delete => client
                        .delete_rrset(&zone(), &name(), RecordType::TXT, Expect::Any)
                        .await
                        .map(|o| format!("{o:?}")),
                    RecordWrite::List => client
                        .list_rrsets(&zone())
                        .await
                        .map(|l| format!("{} rrsets", l.rrsets.len())),
                };
                let text = match result {
                    Ok(outcome) => panic!("{label}: the echo accepted the request: {outcome}"),
                    Err(e) => format!("{e} | {e:?} | {client:?}"),
                };
                assert!(
                    text.contains(REDACTED),
                    "{label}: the echo did not reach the error: {text}"
                );
                assert_clean(&label, &text, &[CANARY_TOKEN]);
                let (method, path) = match kind {
                    RecordWrite::Create => ("POST", RECORDS),
                    RecordWrite::Update => ("POST", RECORD),
                    RecordWrite::Delete => ("DELETE", RECORD),
                    RecordWrite::List => ("GET", RECORDS),
                };
                let reached = echo.log().count(Some(method), path);
                if matches!(kind, RecordWrite::List) {
                    assert!(reached >= 1, "{label}: the request did not reach the echo");
                } else {
                    assert_eq!(reached, 1, "{label}: the write did not reach the echo once");
                }
            }
        }
    }
}

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------

/// The connection check and the listings; writes nothing (`common::live::read_only`). Four
/// requests and no name-server wait: under 15 s on 2026-12-07. NOT APPLICABLE: nothing; NOT
/// COVERED: nothing.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_yandex_360_read_only() {
    common::live::read_only(ProviderId::Yandex360).await;
}

/// A zone the account does not hold, an AAAA and an NS set, the bounds of the TTL
/// (`common::live::probes`). Writes and deletes its sets below a generated label; asks no name
/// server (the assumptions test does). 22 requests and no name-server wait: under 15 s on
/// 2026-12-07. Leaves nothing behind by design. NOT APPLICABLE: nothing; NOT COVERED: nothing.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_yandex_360_probes() {
    common::live::probes(ProviderId::Yandex360).await;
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

/// Check both values in one answer at every required source. This test owns the whole name,
/// so also keep the exact-set check on the authoritative answers.
#[cfg(feature = "inspector")]
#[allow(clippy::print_stderr)]
async fn live_txt_ready(zone: &DomainName, name: &DomainName, values: Vec<RecordData>) {
    use zonewright::inspector::{Answer, Condition, Expectation, Inspector, Question, WaitOptions};

    if std::env::var("ZONEWRIGHT_LIVE_DNS").is_ok_and(|v| v == "off") {
        eprintln!("live: dns: SKIPPED TXT readiness (ZONEWRIGHT_LIVE_DNS=off)");
        return;
    }
    let meta = ProviderId::Yandex360.meta();
    let timeout = std::env::var("ZONEWRIGHT_LIVE_DNS_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_secs)
        .unwrap_or_else(|| meta.default_propagation_timeout.unwrap());
    let expectation = Expectation::new(
        Question::new(name.clone(), RecordType::TXT),
        Condition::Present(values.clone()),
    );
    let policy = meta.recommended_readiness();
    let report = Inspector::new(live_inspector_config())
        .unwrap()
        .wait_ready(
            zone,
            &expectation,
            name,
            &policy,
            &WaitOptions::new(timeout),
        )
        .await
        .unwrap();
    let readiness = report.readiness.as_ref().unwrap();
    eprintln!(
        "live: readiness: elapsed={:?} rounds={} first={:?} confirmed={:?} resets={} resolvers={}",
        report.elapsed,
        report.rounds,
        readiness.first_agreement_after,
        readiness.confirmed_for,
        readiness.resets,
        readiness.resolvers.len()
    );
    assert!(readiness.confirmed_for >= policy.stable_for);
    assert_eq!(readiness.resolvers.len(), policy.required_resolvers);
    assert!(readiness.resolvers.iter().all(|row| row.satisfied));
    for row in &report.servers {
        eprintln!(
            "live: dns: {:?} first satisfied after {:?}",
            row.server.name, row.first_satisfied_after
        );
        assert!(row.satisfied);
        assert!(
            matches!(row.answers.as_slice(), [Answer::Records { records, .. }]
            if records.len() == values.len() && values.iter().all(|v| records.contains(v)))
        );
    }
}

/// Adds and removes two values under a generated label in the zone the maintainer names, and
/// removes exactly the values it added afterwards, also when the body failed. The zone must be
/// delegated to Yandex. The values are written with TTL 0, the smallest the API takes, since
/// they are removed again. About 20 requests and two waits for the name servers (after the
/// adds, after the removals), each up to the provider's propagation timeout of 3360 s. The first
/// wait also asks the two recommended recursive witnesses and checks the stability window.
/// Leaves nothing behind by design. NOT APPLICABLE: nothing; NOT COVERED: nothing.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_yandex_360_add_and_remove() {
    common::live::log();
    let settings = live_env("ZONEWRIGHT_LIVE_YANDEX_360_SETTINGS");
    let credentials = live_env("ZONEWRIGHT_LIVE_YANDEX_360_CREDENTIALS");
    let zone = dn(&live_env("ZONEWRIGHT_LIVE_YANDEX_360_ZONE"));
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = Arc::new(
        AnyProvider::from_json(
            ProviderId::Yandex360,
            &settings,
            &SecretString::from(credentials),
            &ctx,
        )
        .unwrap(),
    );
    let tag = random_u64();
    let name = zone.prepend(&format!("_zw-live-{tag:016x}")).unwrap();
    let ttl = Some(RrsetTtl::from_secs(0).unwrap());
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
            assert_eq!(
                common::live::settle_value(
                    "add_and_remove",
                    "add",
                    &client,
                    &zone,
                    &name,
                    a,
                    true,
                    AddOutcome::Created,
                    || { client.add_txt_value(&zone, &name, a, ttl) }
                )
                .await
                .unwrap(),
                AddOutcome::Created
            );
            assert_eq!(
                common::live::settle_value(
                    "add_and_remove",
                    "add",
                    &client,
                    &zone,
                    &name,
                    b,
                    true,
                    AddOutcome::Appended,
                    || { client.add_txt_value(&zone, &name, b, ttl) }
                )
                .await
                .unwrap(),
                AddOutcome::Appended
            );
            common::live::stop_if_rate_refused("add_and_remove");
            assert_eq!(
                client.add_txt_value(&zone, &name, b, ttl).await.unwrap(),
                AddOutcome::AlreadyPresent
            );
            // What the API accepted is what the name servers serve.
            let served = values.iter().map(|v| v.to_data().unwrap()).collect();
            #[cfg(feature = "inspector")]
            live_txt_ready(&zone, &name, served).await;
            #[cfg(not(feature = "inspector"))]
            common::live::dns(
                ProviderId::Yandex360,
                &zone,
                &name,
                RecordType::TXT,
                Dns::Exact(served),
            )
            .await;
            assert_eq!(
                common::live::settle_value(
                    "add_and_remove",
                    "removal",
                    &client,
                    &zone,
                    &name,
                    a,
                    false,
                    RemoveOutcome::Removed,
                    || { client.remove_txt_value(&zone, &name, a) }
                )
                .await
                .unwrap(),
                RemoveOutcome::Removed
            );
            common::live::stop_if_rate_refused("add_and_remove");
            assert_eq!(
                client.remove_txt_value(&zone, &name, a).await.unwrap(),
                RemoveOutcome::NotPresent
            );
            assert_eq!(
                common::live::settle_value(
                    "add_and_remove",
                    "removal",
                    &client,
                    &zone,
                    &name,
                    b,
                    false,
                    RemoveOutcome::RrsetDeleted,
                    || { client.remove_txt_value(&zone, &name, b) }
                )
                .await
                .unwrap(),
                RemoveOutcome::RrsetDeleted
            );
            common::live::dns(
                ProviderId::Yandex360,
                &zone,
                &name,
                RecordType::TXT,
                Dns::Exact(vec![]),
            )
            .await;
        })
    };
    let outcome = common::live::body_ended("add_and_remove", &[&name], body.await);

    // Cleanup: exactly the values this test added, with the value operations.
    let mut cleanup = Vec::new();
    for value in &values {
        if !common::live::cleanup_may_send(&mut cleanup, &format!("{name} TXT {value:?}")) {
            continue;
        }
        if let Err(e) = client.remove_txt_value(&zone, &name, value).await {
            common::live::note(&e);
            cleanup.push(format!("{name} TXT {value:?}: {e}"));
        }
    }
    common::live::report_cleanup("add_and_remove", &cleanup);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}

/// A record-level round trip on a name it creates under a generated label in the zone the
/// maintainer names: create, read, list, replace, change the TTL, delete, for an A set and an MX
/// set (which shows whether the API takes an exchange with its trailing dot). The name servers
/// are asked after the creates (both sets), after the replacement and the change of the TTL (the
/// A set), and after the deletes (both sets gone). Afterwards it deletes the A and MX rrsets at
/// that name, which only this test wrote, also when the body failed. The zone must be delegated
/// to Yandex.
///
/// The sets are written with TTL 0, the smallest the API takes, since they change; the change of
/// the TTL alone raises it to 60. About 40 requests and five questions to the name servers,
/// three of which wait for a change to reach them, each up to the provider's propagation
/// timeout of 3360 s: 302 s and 887 s on 2026-12-07. Leaves nothing behind by design. NOT APPLICABLE:
/// nothing; NOT COVERED: nothing.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_yandex_360_record_round_trip() {
    common::live::log();
    let settings = live_env("ZONEWRIGHT_LIVE_YANDEX_360_SETTINGS");
    let credentials = live_env("ZONEWRIGHT_LIVE_YANDEX_360_CREDENTIALS");
    let zone = dn(&live_env("ZONEWRIGHT_LIVE_YANDEX_360_ZONE"));
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = Arc::new(
        AnyProvider::from_json(
            ProviderId::Yandex360,
            &settings,
            &SecretString::from(credentials),
            &ctx,
        )
        .unwrap(),
    );
    let tag = random_u64();
    let name = zone.prepend(&format!("zw-live-{tag:016x}")).unwrap();
    let set = |rtype: RecordType, ttl: Option<u32>, texts: &[&str]| {
        RrSet::new(
            name.clone(),
            rtype,
            ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
            texts.iter().map(|t| rdata(rtype, t)),
        )
        .unwrap()
    };
    let first = set(RecordType::A, Some(0), &["192.0.2.1", "192.0.2.2"]);
    let second = set(RecordType::A, None, &["192.0.2.2", "192.0.2.3"]);
    let third = set(RecordType::A, Some(60), &["192.0.2.2", "192.0.2.3"]);
    let exchange = format!("10 mail.{}", zone.as_str());
    let mx = set(RecordType::MX, Some(0), &[&exchange]);

    common::live::announce("record_round_trip", &[&name]);
    let body = {
        let (client, zone, name, mx) = (client.clone(), zone.clone(), name.clone(), mx.clone());
        tokio::spawn(async move {
            let served = |rtype: RecordType, records: &[RecordData]| {
                common::live::dns(
                    ProviderId::Yandex360,
                    &zone,
                    &name,
                    rtype,
                    Dns::Exact(records.to_vec()),
                )
            };
            assert_eq!(
                common::live::settle_set(
                    "record_round_trip",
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
            assert_eq!(
                common::live::settle_set(
                    "record_round_trip",
                    "create",
                    &client,
                    &zone,
                    &mx,
                    SetOutcome::Created,
                    || { client.set_rrset(&zone, &mx, Expect::Absent) }
                )
                .await
                .unwrap(),
                SetOutcome::Created
            );
            // What the API accepted is what the name servers serve. Both sets were written
            // before the first question, so the second is answered without a wait of its own.
            served(RecordType::A, first.records()).await;
            served(RecordType::MX, mx.records()).await;
            let read = client.get_rrset(&zone, &name, RecordType::A).await.unwrap();
            assert_eq!(read.as_ref(), Some(&first));
            let listing = client.list_rrsets(&zone).await.unwrap();
            assert!(listing.rrsets.contains(&first), "{listing:?}");
            assert!(listing.rrsets.contains(&mx), "{listing:?}");
            assert_eq!(
                client
                    .get_rrset(&zone, &name, RecordType::MX)
                    .await
                    .unwrap(),
                Some(mx.clone())
            );
            assert_eq!(
                common::live::settle_set(
                    "record_round_trip",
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
            common::live::stop_if_rate_refused("record_round_trip");
            assert_eq!(
                client.set_rrset(&zone, &second, Expect::Any).await.unwrap(),
                SetOutcome::Unchanged
            );
            assert_eq!(
                common::live::settle(
                    "record_round_trip",
                    "change of the TTL",
                    &client,
                    &zone,
                    &name,
                    RecordType::A,
                    |read| read == Some(&third),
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
            served(RecordType::A, third.records()).await;
            assert_eq!(
                common::live::settle_delete(
                    "record_round_trip",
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
                common::live::settle_delete(
                    "record_round_trip",
                    "delete",
                    &client,
                    &zone,
                    &name,
                    RecordType::MX,
                    DeleteOutcome::Deleted,
                    || { client.delete_rrset(&zone, &name, RecordType::MX, Expect::Matches(&mx)) }
                )
                .await
                .unwrap(),
                DeleteOutcome::Deleted
            );
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                None
            );
            assert_eq!(
                client
                    .get_rrset(&zone, &name, RecordType::MX)
                    .await
                    .unwrap(),
                None
            );
            served(RecordType::A, &[]).await;
            served(RecordType::MX, &[]).await;
        })
    };
    let outcome = common::live::body_ended("record_round_trip", &[&name], body.await);

    // Cleanup: the A and MX rrsets at the generated name, which nothing but this test wrote.
    let mut cleanup = Vec::new();
    for rtype in [RecordType::A, RecordType::MX] {
        if !common::live::cleanup_may_send(&mut cleanup, &format!("{name} {rtype}")) {
            continue;
        }
        if let Err(e) = client.delete_rrset(&zone, &name, rtype, Expect::Any).await {
            common::live::note(&e);
            cleanup.push(format!("{name} {rtype}: {e}"));
        }
    }
    common::live::report_cleanup("record_round_trip", &cleanup);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}

/// Where a step of the assumptions test finds the requests the clients sent: the record of a
/// live run, or the request log of the mock the steps are rehearsed against.
#[derive(Clone)]
enum Requests {
    Live(&'static common::live::RequestLog),
    Mock(zonewright_mock::RequestLog),
}

impl Requests {
    /// A position in the record, to read from later.
    fn mark(&self) -> usize {
        match self {
            Requests::Live(log) => log.mark(),
            Requests::Mock(log) => log.len(),
        }
    }

    /// The method and the status of every request since `mark`.
    fn since(&self, mark: usize) -> Vec<(String, Option<u16>)> {
        match self {
            Requests::Live(log) => log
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

    /// The requests since `mark`, for the record of the run.
    fn sent(&self, mark: usize) -> String {
        let sent: Vec<String> = self
            .since(mark)
            .iter()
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

/// The TTL of every set of the assumptions test that will change: the smallest the client and
/// the API take. Observed against the live API of Yandex 360 on 2026-12-07 (the `ttl` probe of
/// plain requests): an A record with TTL 0 was stored, listed and served with TTL 0.
const LIVE_TTL: u32 = 0;

/// The TTL the changes of the TTL alone ask for.
const LIVE_RAISED_TTL: u32 = 60;

/// Everything one run of the assumptions test works with.
struct Run {
    /// The client of every step but the second writer of the steps of two writers at once.
    client: Arc<AnyProvider>,
    /// A second client with a context, and so name locks, of its own.
    other: Arc<AnyProvider>,
    zone: DomainName,
    /// `<prefix>-<16 hex digits>` below the zone: every name of the steps is this or below it.
    base: DomainName,
    /// A second generated label, for the experiment of the last item.
    experiment: DomainName,
    tag: String,
    requests: Requests,
    /// False against the mock: the name servers are not asked.
    dns: bool,
}

impl Run {
    /// `labels` below the base; the base itself for no labels.
    fn owner(&self, labels: &str) -> DomainName {
        if labels.is_empty() {
            return self.base.clone();
        }
        labels.rsplit('.').fold(self.base.clone(), |name, label| {
            name.prepend(label).unwrap()
        })
    }

    /// A set at `labels` with the TTL `ttl`.
    fn set(&self, labels: &str, rtype: RecordType, ttl: Option<u32>, texts: &[String]) -> RrSet {
        RrSet::new(
            self.owner(labels),
            rtype,
            ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
            texts.iter().map(|t| rdata(rtype, t)),
        )
        .unwrap()
    }

    /// A TXT set at `labels` with the values `values`.
    fn txt_set(&self, labels: &str, ttl: Option<u32>, values: &[Txt]) -> RrSet {
        RrSet::new(
            self.owner(labels),
            RecordType::TXT,
            ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
            values.iter().map(|v| v.to_data().unwrap()),
        )
        .unwrap()
    }

    /// The values of the record-level TXT set, one of each class the client writes after the
    /// probe of 2026-12-06 but the one of 255 octets, which has a set of its own: spaces and a
    /// double quote inside, a backslash, text outside ASCII, `;` with a space.
    fn txt_values(&self) -> Vec<Txt> {
        let tag = &self.tag;
        vec![
            txt(&format!("zw-live {tag} say \"hi\" there")),
            txt(&format!("zw-live-{tag}-back\\slash")),
            txt(&format!("zw-live-{tag}-юникод-café")),
            txt(&format!("zw-live-{tag}; semi colon")),
            txt(&format!("zw-live-{tag}\ttab-inside")),
        ]
    }

    /// The record-level sets, in the order of their creates: the address of the targets inside
    /// the zone first.
    fn sets(&self) -> Vec<RrSet> {
        let zone = self.zone.to_string();
        let host = self.owner("host").to_string();
        let ttl = Some(LIVE_TTL);
        let s = |text: &str| text.to_owned();
        vec![
            self.set(
                "host",
                RecordType::A,
                ttl,
                &[s("192.0.2.1"), s("192.0.2.2")],
            ),
            // The one set without a TTL: it gets the configured one.
            self.set("*", RecordType::A, None, &[s("192.0.2.20")]),
            self.set(
                "v6",
                RecordType::AAAA,
                ttl,
                &[s("2001:db8::10"), s("2001:db8::11")],
            ),
            // The tags and flags the live API took on 2026-12-07.
            self.set(
                "",
                RecordType::CAA,
                ttl,
                &[
                    s("0 issue \"letsencrypt.org\""),
                    s("128 issuewild \"ca.example.net\""),
                ],
            ),
            self.set(
                "caa-param",
                RecordType::CAA,
                ttl,
                &[
                    s("0 iodef \"mailto:security@example.net\""),
                    s("0 issue \"ca.example.net;account=zwlive\""),
                    s("2 issue \"ca\\\\zw\\\"live\""),
                ],
            ),
            self.set("alias", RecordType::CNAME, ttl, &[s("target.example.net.")]),
            self.set(
                "alias-in",
                RecordType::CNAME,
                ttl,
                std::slice::from_ref(&host),
            ),
            self.set(
                "alias-apex",
                RecordType::CNAME,
                ttl,
                std::slice::from_ref(&zone),
            ),
            self.set(
                "mx",
                RecordType::MX,
                ttl,
                &[format!("10 {host}"), s("20 mx.example.net.")],
            ),
            self.set("mx-apex", RecordType::MX, ttl, &[format!("10 {zone}")]),
            self.set(
                "sub",
                RecordType::NS,
                ttl,
                &[host.clone(), s("ns.zw-live.example.net.")],
            ),
            self.set("sub-apex", RecordType::NS, ttl, std::slice::from_ref(&zone)),
            self.set(
                "_svc._tcp",
                RecordType::SRV,
                ttl,
                &[
                    format!("10 20 5060 {host}"),
                    s("20 0 5061 sip.example.net."),
                ],
            ),
            self.set(
                "_apex._tcp",
                RecordType::SRV,
                ttl,
                &[format!("10 20 5060 {zone}")],
            ),
            // The root as a target, which the live API took on 2026-12-07: a null MX, an SRV
            // "no service" and a CNAME.
            self.set("mx-null", RecordType::MX, ttl, &[s("0 .")]),
            self.set("_none._tcp", RecordType::SRV, ttl, &[s("0 0 0 .")]),
            self.set("alias-root", RecordType::CNAME, ttl, &[s(".")]),
            self.txt_set("txt", ttl, &self.txt_values()),
            // The longest value the client sends (`records::MAX_TEXT`).
            self.txt_set("txt-long", ttl, &[txt(&"z".repeat(255))]),
        ]
    }

    /// Replacements without a TTL, which keep the set's.
    fn replacements(&self) -> Vec<RrSet> {
        let host = self.owner("host").to_string();
        let s = |text: &str| text.to_owned();
        let mut changed = self.txt_values();
        changed[0] = txt(&format!("zw-live-{}-changed", self.tag));
        vec![
            // One member stays, one leaves, one joins.
            self.set(
                "host",
                RecordType::A,
                None,
                &[s("192.0.2.2"), s("192.0.2.3")],
            ),
            // The target moves from outside the zone to inside it (one edit in place).
            self.set(
                "alias",
                RecordType::CNAME,
                None,
                std::slice::from_ref(&host),
            ),
            // One exchange changes only its priority.
            self.set(
                "mx",
                RecordType::MX,
                None,
                &[format!("30 {host}"), s("20 mx.example.net.")],
            ),
            // One target changes only its port.
            self.set(
                "_svc._tcp",
                RecordType::SRV,
                None,
                &[
                    format!("10 20 5070 {host}"),
                    s("20 0 5061 sip.example.net."),
                ],
            ),
            // One TXT value changes.
            self.txt_set("txt", None, &changed),
            // One AAAA address stays, one leaves, one joins.
            self.set(
                "v6",
                RecordType::AAAA,
                None,
                &[s("2001:db8::11"), s("2001:db8::12")],
            ),
            // One CAA value changes (a create and a delete: CAA values are not edited in place).
            self.set(
                "",
                RecordType::CAA,
                None,
                &[
                    s("0 issue \"letsencrypt.org\""),
                    s("128 issuewild \"pki.example.net\""),
                ],
            ),
            // One NS target changes.
            self.set(
                "sub",
                RecordType::NS,
                None,
                &[host.clone(), s("ns2.zw-live.example.net.")],
            ),
        ]
    }

    /// The TXT values the client refuses before any write, each with what it shows.
    fn refused_values(&self) -> Vec<(&'static str, Txt)> {
        let tag = &self.tag;
        vec![
            (
                "a TXT value with a space at the start",
                txt(&format!(" zw-live-{tag}-lead")),
            ),
            (
                "a TXT value with a space at the end",
                txt(&format!("zw-live-{tag}-trail ")),
            ),
            (
                "a TXT value that ends with a double quote",
                txt(&format!("zw-live-{tag}-\"quoted\"")),
            ),
            (
                "a TXT value wrapped in double quotes",
                txt(&format!("\"zw-live-{tag}\"")),
            ),
            (
                "a TXT value with U+0000, a control character not tried",
                txt(&format!("zw-live-{tag}\u{0}nul")),
            ),
            ("a TXT value of 256 octets", txt(&"z".repeat(256))),
            ("an empty TXT value", txt("")),
        ]
    }

    /// The other sets the client refuses before any write, each with what it shows.
    fn refused_sets(&self) -> Vec<(&'static str, RrSet)> {
        let s = |text: &str| text.to_owned();
        let at = "refused";
        vec![
            (
                "an NS set whose target is the root (not tried)",
                self.set(at, RecordType::NS, None, &[s(".")]),
            ),
            (
                "a CAA value with a space (the API: \"value invalid\")",
                self.set(
                    at,
                    RecordType::CAA,
                    None,
                    &[s("0 issue \"ca.example.net; account=zwlive\"")],
                ),
            ),
            (
                "a CAA tag other than issue, issuewild and iodef (the API: \"tag invalid\")",
                self.set(at, RecordType::CAA, None, &[s("0 tbs \"zwlive\"")]),
            ),
            (
                "a CAA value that ends with a double quote (the listing drops it)",
                self.set(at, RecordType::CAA, None, &[s("0 issue \"ca.zwlive\\\"\"")]),
            ),
        ]
    }

    /// The two sets of the experiment.
    fn experiment_sets(&self) -> [RrSet; 2] {
        let set = |label: &str, address: &str| {
            RrSet::new(
                self.experiment.prepend(label).unwrap(),
                RecordType::A,
                Some(RrsetTtl::from_secs(LIVE_TTL).unwrap()),
                [rdata(RecordType::A, address)],
            )
            .unwrap()
        };
        [set("asked-first", "192.0.2.30"), set("*", "192.0.2.31")]
    }

    /// Every name and type a run may write at: what the cleanup deletes. The inputs of the
    /// refusals are not here: the client never writes them.
    fn names(&self) -> Vec<(DomainName, RecordType)> {
        let mut names: Vec<(DomainName, RecordType)> = self
            .sets()
            .iter()
            .chain(&self.experiment_sets())
            .map(|s| (s.name().clone(), s.rtype()))
            .collect();
        names.push((self.owner("txt-values"), RecordType::TXT));
        names
    }
}

/// A rate refusal: the run stops without another request.
struct Stopped;

/// True for a rate refusal, which is also noted (`common::live::note`), so that the cleanup
/// sends nothing after it.
fn rate_refused<T>(result: &Result<T, Error>) -> bool {
    match result {
        Err(e) if e.kind() == ErrorKind::RateLimited => {
            common::live::note(e);
            true
        }
        _ => false,
    }
}

/// Failed waits for the name servers after which the remaining questions are not asked.
const DNS_FAILURES: usize = 2;

/// A set the name servers are asked for: its name, its type and every record it must hold.
type Asked = (DomainName, RecordType, Vec<RecordData>);

/// What the name servers are asked for a set.
fn asked(set: &RrSet) -> Asked {
    (set.name().clone(), set.rtype(), set.records().to_vec())
}

/// What the steps met that the client does not assume; the run goes on.
#[derive(Default)]
struct Notes {
    failed: Vec<String>,
    /// Waits for the name servers that failed. Each lasts the whole propagation timeout, so
    /// after [`DNS_FAILURES`] the remaining questions are not asked.
    dns_failures: usize,
}

impl Notes {
    /// Records `what` when `ok` is false; returns `ok`.
    #[allow(clippy::print_stderr)]
    fn note(&mut self, ok: bool, what: String) -> bool {
        if !ok {
            eprintln!("live: assumptions: FAILED: {what}");
            self.failed.push(what);
        }
        ok
    }

    /// `Err(Stopped)` after a rate refusal, which is recorded.
    fn go_on<T>(&mut self, what: &str, result: &Result<T, Error>) -> Result<(), Stopped> {
        if rate_refused(result) {
            self.note(
                false,
                format!("{what}: a rate refusal; the run stops without another request"),
            );
            return Err(Stopped);
        }
        Ok(())
    }

    /// Asks every name server for exactly each set of one phase, in one wait
    /// ([`served_all`]). An NS set below the zone is a delegation, answered with a referral:
    /// printed as NOT APPLICABLE and not asked.
    #[allow(clippy::print_stderr)]
    async fn ask_all(&mut self, run: &Run, sets: Vec<Asked>, what: &str) {
        let mut questions = Vec::new();
        for (name, rtype, records) in sets {
            if rtype == RecordType::NS && name != run.zone {
                eprintln!(
                    "live: assumptions: NOT APPLICABLE: {name} {rtype} at the name servers: a \
                     delegation is answered with a referral; read through the API only"
                );
            } else {
                questions.push((name, rtype, records));
            }
        }
        if questions.is_empty() {
            return;
        }
        if self.dns_failures >= DNS_FAILURES {
            for (name, rtype, _) in &questions {
                eprintln!("live: dns: NOT ASKED: {name} {rtype} {what}: two waits failed before");
            }
            self.note(
                false,
                format!("the sets {what} were not asked: two waits failed"),
            );
            return;
        }
        if !run.dns {
            eprintln!(
                "live: dns: not asked for {} sets {what} (a rehearsal against the mock)",
                questions.len()
            );
            return;
        }
        if let Err(e) = served_all(&run.zone, &questions).await {
            self.dns_failures += 1;
            self.note(
                false,
                format!("the name servers do not serve the sets {what}: {e}"),
            );
        }
    }
}

/// The inspector of the assumptions test's waits and observations: the defaults, and a
/// SERVFAIL repeated up to the ceiling (3) inside a round.
// Observed against the live API of Yandex 360 on 2026-12-07 (`live_yandex_360_assumptions`, the
// wait for 15 deleted sets): from about 13 minutes after the deletes on, both name servers
// answered every question NXDOMAIN or SERVFAIL, SERVFAIL to about one question in six, for the
// remaining 7 minutes of the wait. A wait holds when every server satisfies every expectation in
// one round; of the last 84 rounds, one server answered all 15 questions so in 19 and the other in
// 5, never both in the same round, and the wait of 1200 s ended unsatisfied. A repeat inside the
// round turns such a SERVFAIL into the server's next answer; the condition stays the exact set at
// every server.
#[cfg(feature = "inspector")]
fn live_inspector_config() -> zonewright::inspector::InspectorConfig {
    let mut config = zonewright::inspector::InspectorConfig::default();
    config.servfail_retries = zonewright::inspector::InspectorConfig::SERVFAIL_RETRIES_CEILING;
    config
}

/// Waits until every authoritative name server of `zone` serves exactly each of `sets`, in waits
/// of at most 32 questions (the inspector's default per wait), each up to the provider's
/// propagation timeout (`ZONEWRIGHT_LIVE_DNS_TIMEOUT_SECS` overrides it), and prints what every
/// server answered and when. Returns the sets of a wait that did not hold in time.
/// `ZONEWRIGHT_LIVE_DNS=off` skips it, printed.
#[cfg(feature = "inspector")]
#[allow(clippy::print_stderr)]
async fn served_all(zone: &DomainName, sets: &[Asked]) -> Result<(), String> {
    use zonewright::inspector::{
        Condition, Expectation, Inspector, InspectorError, Question, Report, WaitOptions,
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
        .or(ProviderId::Yandex360.meta().default_propagation_timeout)
        .unwrap_or(Duration::from_secs(300));
    let inspector = Inspector::new(live_inspector_config()).map_err(|e| format!("{e:?}"))?;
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
                    "live: dns: NOT served exactly at every name server within {timeout:?}: {}",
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
#[allow(clippy::print_stderr)]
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
        Condition, Expectation, Inspector, InspectorError, Question, Report, WaitOptions,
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
    let inspector = match Inspector::new(live_inspector_config()) {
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

/// The index of the set at `name` and `rtype` in `state`.
fn position(state: &[RrSet], name: &DomainName, rtype: RecordType) -> Option<usize> {
    state
        .iter()
        .position(|s| s.name() == name && s.rtype() == rtype)
}

/// The items of `live_yandex_360_assumptions`, in the order its documentation gives. `state` is
/// what the zone holds below the label as far as the items know: every write that held.
#[allow(clippy::print_stderr, clippy::too_many_lines)]
async fn assumptions_steps(run: &Run, notes: &mut Notes) -> Result<(), Stopped> {
    const TEST: &str = "assumptions";
    let (client, other, zone, requests) = (&run.client, &run.other, &run.zone, &run.requests);
    let start = requests.mark();
    let id = ProviderId::Yandex360;
    let capabilities = id.meta().capabilities;
    let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
        panic!("the client's record types are not a list");
    };
    let writable: Vec<RecordType> = types
        .iter()
        .copied()
        .filter(|t| capabilities.can_write(*t))
        .collect();
    let timeout = id
        .meta()
        .default_propagation_timeout
        .unwrap_or(Duration::from_secs(300));
    let secs = |n: u32| Some(RrsetTtl::from_secs(n).unwrap());
    let sets = run.sets();
    for rtype in &writable {
        assert!(
            sets.iter().any(|s| s.rtype() == *rtype),
            "no set of type {rtype}"
        );
    }

    // 1. The zone itself, read only; its NS rrset at the name servers is an observation.
    let mark = requests.mark();
    let report = client.check([zone]).await;
    eprintln!(
        "live: {TEST}: check: {:?}, sent {}",
        report
            .as_ref()
            .map(|r| (r.credentials_verified, r.zones.first().map(|z| z.found))),
        requests.sent(mark)
    );
    notes.go_on("check", &report)?;
    notes.note(
        matches!(&report, Ok(r) if r.credentials_verified
            && r.zones.first().is_some_and(|z| z.found)),
        format!("check of the zone: {report:?}"),
    );
    let mark = requests.mark();
    let soa = client.get_rrset(zone, zone, RecordType::SOA).await;
    eprintln!(
        "live: {TEST}: the zone's SOA as the client reads it: {:?}, sent {} (the API lists no \
         SOA record, so the client offers none)",
        soa.as_ref().map_err(Error::kind),
        requests.sent(mark)
    );
    notes.go_on("SOA", &soa)?;
    notes.note(
        !matches!(soa, Ok(Some(_))),
        "the client reads an SOA rrset the API was not seen to list".to_owned(),
    );
    let mark = requests.mark();
    let apex_ns = client.get_rrset(zone, zone, RecordType::NS).await;
    eprintln!(
        "live: {TEST}: the zone's NS rrset reads as {apex_ns:?}, sent {}",
        requests.sent(mark)
    );
    notes.go_on("the zone's NS", &apex_ns)?;
    let listed_ns = match &apex_ns {
        Ok(Some(ns)) => {
            notes.note(
                ns.records().iter().all(RecordData::is_canonical),
                "the zone's NS rrset holds non-canonical data".to_owned(),
            );
            ns.records().to_vec()
        }
        Ok(None) => {
            // Observed on 2026-12-06 and 2026-12-07: the listing holds no NS record at the
            // domain; the provider's two name servers serve their own names there.
            eprintln!(
                "live: {TEST}: the API lists no NS rrset at the domain; the name servers are \
                 asked for the provider's two"
            );
            vec![
                rdata(RecordType::NS, "dns1.yandex.net."),
                rdata(RecordType::NS, "dns2.yandex.net."),
            ]
        }
        Err(e) => {
            notes.note(false, format!("the zone's NS rrset cannot be read: {e:?}"));
            Vec::new()
        }
    };
    if run.dns && !listed_ns.is_empty() {
        live_observe(
            zone,
            zone,
            RecordType::NS,
            listed_ns,
            Duration::from_secs(2),
        )
        .await;
    }

    // 2. Every set: created, read back equal and canonical, unchanged on a repeat.
    let mut state: Vec<RrSet> = Vec::new();
    for set in &sets {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        let outcome = common::live::settle_set(
            TEST,
            "create",
            client,
            zone,
            set,
            SetOutcome::Created,
            || client.set_rrset(zone, set, Expect::Absent),
        )
        .await;
        eprintln!(
            "live: {TEST}: create {name} {rtype} TTL {:?} {:?}: {outcome:?}, sent {}",
            set.ttl(),
            set.records(),
            requests.sent(mark)
        );
        notes.go_on("create", &outcome)?;
        if !notes.note(
            matches!(outcome, Ok(SetOutcome::Created)),
            format!("create {name} {rtype}: {outcome:?}"),
        ) {
            eprintln!("live: dns: NOT ASKED: {name} {rtype} as written: the create failed");
            continue;
        }
        state.push(set.clone());
        let mark = requests.mark();
        let read = client.get_rrset(zone, name, rtype).await;
        eprintln!(
            "live: {TEST}: read {name} {rtype}: {read:?}, sent {}",
            requests.sent(mark)
        );
        notes.go_on("read", &read)?;
        let equal = matches!(&read, Ok(Some(read)) if read.same_records(set)
            && read.records().iter().all(RecordData::is_canonical));
        notes.note(
            equal,
            format!("{name} {rtype} does not read back as written: {read:?}"),
        );
        if let Ok(Some(read)) = &read {
            // Written without a TTL: the configured one (the API has none of its own).
            let wanted = set.ttl().or_else(|| secs(DEFAULT_TTL));
            notes.note(
                read.ttl() == wanted,
                format!(
                    "{name} {rtype} written with TTL {:?} reads {:?}, {wanted:?} expected",
                    set.ttl(),
                    read.ttl()
                ),
            );
        }
        if !equal {
            continue;
        }
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let repeat = client.set_rrset(zone, set, Expect::Any).await;
        eprintln!(
            "live: {TEST}: repeat {name} {rtype}: {repeat:?}, sent {}",
            requests.sent(mark)
        );
        notes.go_on("repeat", &repeat)?;
        notes.note(
            matches!(repeat, Ok(SetOutcome::Unchanged)) && !requests.wrote(mark),
            format!("a repeat of {name} {rtype} is not unchanged: {repeat:?}"),
        );
    }

    // 3. The listing of the zone.
    let base = &run.base;
    let below_base =
        |name: &DomainName| name == base || name.as_str().ends_with(&format!(".{}", base.as_str()));
    let mark = requests.mark();
    let listing = client.list_rrsets(zone).await;
    eprintln!(
        "live: {TEST}: the listing: {:?}, sent {}",
        listing
            .as_ref()
            .map(|l| (l.rrsets.len(), l.skipped.len()))
            .map_err(ToString::to_string),
        requests.sent(mark)
    );
    notes.go_on("listing", &listing)?;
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
                .filter(|l| below_base(l.name()))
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
            for set in &state {
                let listed = below.iter().find(|listed| listed.same_records(set));
                notes.note(
                    listed.is_some(),
                    format!(
                        "{} {} is not in the listing as written",
                        set.name(),
                        set.rtype()
                    ),
                );
                if let (Some(listed), Some(asked)) = (listed, set.ttl()) {
                    notes.note(
                        listed.ttl() == Some(asked),
                        format!(
                            "{} {} is listed with TTL {:?}, written with {asked:?}",
                            set.name(),
                            set.rtype(),
                            listed.ttl()
                        ),
                    );
                }
            }
            notes.note(
                below.len() == state.len(),
                format!(
                    "the listing holds {} rrsets under the label, {} were written",
                    below.len(),
                    state.len()
                ),
            );
        }
        Err(e) => {
            notes.note(false, format!("the listing failed: {e:?}"));
        }
    }

    // 4. The name servers, after the creates: one wait.
    notes
        .ask_all(run, state.iter().map(asked).collect(), "as written")
        .await;

    // The phase "the changes" (items 5, 6 and 8): what it leaves, asked in one wait after it.
    let mut changed: Vec<RrSet> = Vec::new();
    let mut track = |state: &mut Vec<RrSet>, now: RrSet| {
        if let Some(index) = position(state, now.name(), now.rtype()) {
            state[index] = now.clone();
        }
        if let Some(index) = position(&changed, now.name(), now.rtype()) {
            changed.remove(index);
        }
        changed.push(now);
    };

    // 5. Replacements without a TTL, each read back; one of every writable type.
    let mut replaced_types = Vec::new();
    for after in run.replacements() {
        let (name, rtype) = (after.name().clone(), after.rtype());
        if position(&state, &name, rtype).is_none() {
            continue;
        }
        let mark = requests.mark();
        let outcome = common::live::settle_set(
            TEST,
            "replacement",
            client,
            zone,
            &after,
            SetOutcome::Replaced,
            || client.set_rrset(zone, &after, Expect::Any),
        )
        .await;
        eprintln!(
            "live: {TEST}: replace {name} {rtype} with {:?}: {outcome:?}, sent {}",
            after.records(),
            requests.sent(mark)
        );
        notes.go_on("replace", &outcome)?;
        let read = client.get_rrset(zone, &name, rtype).await;
        notes.go_on("read", &read)?;
        eprintln!("live: {TEST}: after the replacement {name} {rtype} reads {read:?}");
        let held = notes.note(
            matches!(outcome, Ok(SetOutcome::Replaced))
                && matches!(&read, Ok(Some(read)) if read.same_records(&after)),
            format!("the replacement of {name} {rtype} did not hold"),
        );
        if let Ok(Some(read)) = &read {
            notes.note(
                read.ttl() == secs(LIVE_TTL),
                format!(
                    "{name} {rtype} replaced without a TTL reads {:?}, the set had {LIVE_TTL}",
                    read.ttl()
                ),
            );
        }
        if held {
            replaced_types.push(rtype);
            track(&mut state, after.with_ttl(secs(LIVE_TTL)));
        } else {
            eprintln!("live: dns: NOT ASKED: {name} {rtype} as replaced: the replacement failed");
        }
    }

    for rtype in &writable {
        notes.note(
            replaced_types.contains(rtype),
            format!("no replacement of a set of type {rtype} held"),
        );
    }

    // 6. A change of the TTL alone, on one set of every writable type.
    let mut retuned_types = Vec::new();
    for (labels, rtype) in [
        ("host", RecordType::A),
        ("v6", RecordType::AAAA),
        ("", RecordType::CAA),
        ("alias", RecordType::CNAME),
        ("mx", RecordType::MX),
        ("sub", RecordType::NS),
        ("_svc._tcp", RecordType::SRV),
        ("txt", RecordType::TXT),
    ] {
        let name = run.owner(labels);
        let Some(index) = position(&state, &name, rtype) else {
            continue;
        };
        let retuned = state[index].clone().with_ttl(secs(LIVE_RAISED_TTL));
        let mark = requests.mark();
        // Settled when the set reads with its records and the new TTL.
        let outcome = common::live::settle(
            TEST,
            "change of the TTL",
            client,
            zone,
            &name,
            rtype,
            |read| read == Some(&retuned),
            SetOutcome::Replaced,
            || client.set_rrset(zone, &retuned, Expect::Any),
        )
        .await;
        eprintln!(
            "live: {TEST}: TTL alone on {name} {rtype}: {outcome:?}, sent {}",
            requests.sent(mark)
        );
        notes.go_on("TTL alone", &outcome)?;
        let read = client.get_rrset(zone, &name, rtype).await;
        notes.go_on("read", &read)?;
        eprintln!("live: {TEST}: after the TTL change {name} {rtype} reads {read:?}");
        let held = notes.note(
            matches!(outcome, Ok(SetOutcome::Replaced))
                && matches!(&read, Ok(Some(read)) if read == &retuned),
            format!(
                "a TTL change of {name} {rtype} did not leave the set with its values and the \
                 new TTL"
            ),
        );
        if held {
            retuned_types.push(rtype);
            track(&mut state, retuned);
        } else {
            eprintln!("live: dns: NOT ASKED: {name} {rtype} as retuned: the change failed");
        }
    }
    for rtype in &writable {
        notes.note(
            retuned_types.contains(rtype),
            format!("no TTL change of a set of type {rtype} held"),
        );
    }

    // 8. TXT value operations: two clients add one value at once at a name of their own, the
    // others are added one by one; a value joins and leaves the record-level TXT set.
    let values_name = run.owner("txt-values");
    let values = run.txt_values();
    let data: Vec<RecordData> = values.iter().map(|v| v.to_data().unwrap()).collect();
    let mut added_all = true;
    if let Some((first, rest)) = values.split_first() {
        let mark = requests.mark();
        let (a, b) = tokio::join!(
            common::live::settle_value(
                TEST,
                "add",
                client,
                zone,
                &values_name,
                first,
                true,
                AddOutcome::Created,
                || { client.add_txt_value(zone, &values_name, first, None) }
            ),
            common::live::settle_value(
                TEST,
                "add",
                other,
                zone,
                &values_name,
                first,
                true,
                AddOutcome::Created,
                || { other.add_txt_value(zone, &values_name, first, None) }
            ),
        );
        notes.go_on("add at once", &a)?;
        notes.go_on("add at once", &b)?;
        let read = client.get_rrset(zone, &values_name, RecordType::TXT).await;
        notes.go_on("read", &read)?;
        let copies = read.as_ref().ok().and_then(Option::as_ref).map_or(0, |r| {
            r.records()
                .iter()
                .filter(|d| Some(*d) == data.first())
                .count()
        });
        eprintln!(
            "live: {TEST}: two clients add one value at {values_name} at once: {a:?} and {b:?}, \
             sent {}; a read finds {copies} copies",
            requests.sent(mark)
        );
        added_all &= notes.note(
            a.is_ok() && b.is_ok() && copies == 1,
            format!("two adds of one value at once: {a:?} and {b:?}, {copies} copies"),
        );
        for (index, value) in rest.iter().enumerate() {
            let added = common::live::settle_value(
                TEST,
                "add",
                client,
                zone,
                &values_name,
                value,
                true,
                AddOutcome::Appended,
                || client.add_txt_value(zone, &values_name, value, None),
            )
            .await;
            notes.go_on("add", &added)?;
            eprintln!(
                "live: {TEST}: add value {} at {values_name}: {added:?}",
                index + 1
            );
            added_all &= notes.note(
                matches!(added, Ok(AddOutcome::Appended)),
                format!("add value {} at {values_name}: {added:?}", index + 1),
            );
            common::live::stop_if_rate_refused(TEST);
            let again = client.add_txt_value(zone, &values_name, value, None).await;
            notes.go_on("add again", &again)?;
            notes.note(
                matches!(again, Ok(AddOutcome::AlreadyPresent)),
                format!("add value {} again at {values_name}: {again:?}", index + 1),
            );
        }
    }
    let read = client.get_rrset(zone, &values_name, RecordType::TXT).await;
    notes.go_on("read", &read)?;
    eprintln!("live: {TEST}: the values at {values_name} read {read:?}");
    added_all &= notes.note(
        matches!(&read, Ok(Some(read)) if read.records().len() == data.len()
            && data.iter().all(|d| read.contains(d))),
        format!("the values at {values_name} do not read back as added, once each"),
    );
    if added_all {
        changed.push(RrSet::new(values_name.clone(), RecordType::TXT, None, data.clone()).unwrap());
    } else {
        eprintln!("live: dns: NOT ASKED: {values_name} TXT as added: an add failed");
    }
    let txt_name = run.owner("txt");
    if let Some(index) = position(&state, &txt_name, RecordType::TXT) {
        let txt_set = state[index].clone();
        let joined = txt(&format!("zw-live-{}-joined", run.tag));
        let mark = requests.mark();
        let added = common::live::settle_value(
            TEST,
            "add",
            client,
            zone,
            &txt_name,
            &joined,
            true,
            AddOutcome::Appended,
            || client.add_txt_value(zone, &txt_name, &joined, None),
        )
        .await;
        notes.go_on("join", &added)?;
        eprintln!(
            "live: {TEST}: a value added to {txt_name} TXT: {added:?}, sent {}",
            requests.sent(mark)
        );
        notes.note(
            matches!(added, Ok(AddOutcome::Appended)),
            format!("a value added to the TXT set: {added:?}"),
        );
        let read = client.get_rrset(zone, &txt_name, RecordType::TXT).await;
        notes.go_on("read", &read)?;
        eprintln!("live: {TEST}: with the value {txt_name} TXT reads {read:?}");
        notes.note(
            matches!(&read, Ok(Some(read))
                if read.records().len() == txt_set.records().len() + 1
                && read.contains(&joined.to_data().unwrap())
                && txt_set.records().iter().all(|r| read.contains(r))),
            "the TXT set does not hold its values and the added one".to_owned(),
        );
        let mark = requests.mark();
        let removed = common::live::settle_value(
            TEST,
            "removal",
            client,
            zone,
            &txt_name,
            &joined,
            false,
            RemoveOutcome::Removed,
            || client.remove_txt_value(zone, &txt_name, &joined),
        )
        .await;
        notes.go_on("leave", &removed)?;
        eprintln!(
            "live: {TEST}: the value removed from {txt_name} TXT: {removed:?}, sent {}",
            requests.sent(mark)
        );
        notes.note(
            matches!(removed, Ok(RemoveOutcome::Removed)),
            format!("the value removed from the TXT set: {removed:?}"),
        );
        let read = client.get_rrset(zone, &txt_name, RecordType::TXT).await;
        notes.go_on("read", &read)?;
        notes.note(
            matches!(&read, Ok(Some(read)) if read == &txt_set),
            format!("after the removal the TXT set reads {read:?}"),
        );
    }

    // The name servers, after the changes: one wait.
    notes
        .ask_all(run, changed.iter().map(asked).collect(), "as changed")
        .await;

    // 7. Refusals before any write.
    let refused_at = run.owner("refused");
    for (what, value) in run.refused_values() {
        let set = RrSet::new(
            refused_at.clone(),
            RecordType::TXT,
            None,
            [value.to_data().unwrap()],
        )
        .unwrap();
        for through in ["set_rrset", "add_txt_value"] {
            let mark = requests.mark();
            let outcome = if through == "set_rrset" {
                common::live::stop_if_rate_refused(TEST);
                client.set_rrset(zone, &set, Expect::Any).await.map(|_| ())
            } else {
                common::live::stop_if_rate_refused(TEST);
                client
                    .add_txt_value(zone, &refused_at, &value, None)
                    .await
                    .map(|_| ())
            };
            notes.go_on("refusal", &outcome)?;
            eprintln!(
                "live: {TEST}: refused? {what} through {through}: {:?}, sent {}",
                outcome.as_ref().map_err(Error::kind),
                requests.sent(mark)
            );
            notes.note(
                matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
                    && !requests.wrote(mark),
                format!("{what} was not refused before a write by {through}: {outcome:?}"),
            );
        }
    }
    for (what, set) in run.refused_sets() {
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(zone, &set, Expect::Any).await;
        notes.go_on("refusal", &outcome)?;
        eprintln!(
            "live: {TEST}: refused? {what}: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        notes.note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
                && !requests.wrote(mark),
            format!("{what} was not refused before a write: {outcome:?}"),
        );
    }
    {
        let outside = RrSet::new(
            dn(&format!("zw-live-{}.example.net", run.tag)),
            RecordType::A,
            None,
            [rdata(RecordType::A, "192.0.2.40")],
        )
        .unwrap();
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(zone, &outside, Expect::Any).await;
        notes.go_on("refusal", &outcome)?;
        eprintln!(
            "live: {TEST}: refused? a set at {} outside the zone: {:?}, sent {}",
            outside.name(),
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        notes.note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::NameOutsideZone)
                && !requests.wrote(mark),
            format!("a name outside the zone was not refused before a write: {outcome:?}"),
        );
    }
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a TTL below or above the bounds: the API takes 0 to \
         2147483647, and the record model holds no TTL outside that range"
    );
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a type the client reads but does not write: it writes \
         every type it reads"
    );

    // 11. The experiment, first half: `asked-first` is asked for before it exists, then both
    // sets are created; they are observed during the wait of item 9.
    let experiment = run.experiment_sets();
    let [asked_first, wildcard] = &experiment;
    if run.dns {
        eprintln!(
            "live: {TEST}: experiment: {} A asked for before it exists",
            asked_first.name()
        );
        live_observe(
            zone,
            asked_first.name(),
            RecordType::A,
            Vec::new(),
            Duration::from_secs(2),
        )
        .await;
    }
    let mut experimented = Vec::new();
    for set in &experiment {
        let outcome = common::live::settle_set(
            TEST,
            "create",
            client,
            zone,
            set,
            SetOutcome::Created,
            || client.set_rrset(zone, set, Expect::Absent),
        )
        .await;
        notes.go_on("experiment: create", &outcome)?;
        eprintln!(
            "live: {TEST}: experiment: create {} A: {outcome:?}",
            set.name()
        );
        if notes.note(
            matches!(outcome, Ok(SetOutcome::Created)),
            format!("experiment: create {} A: {outcome:?}", set.name()),
        ) {
            experimented.push(set.clone());
        }
    }

    // 9. Deletes, and a read at once after each: the values one by one, the record-level TXT
    // set by two clients at once, every other set by one client with `Expect::Matches`.
    let mut deleted: Vec<Asked> = Vec::new();
    if added_all {
        let mut held = true;
        for (index, value) in values.iter().enumerate() {
            let expected = if index + 1 == values.len() {
                RemoveOutcome::RrsetDeleted
            } else {
                RemoveOutcome::Removed
            };
            let removed = common::live::settle_value(
                TEST,
                "removal",
                client,
                zone,
                &values_name,
                value,
                false,
                expected,
                || client.remove_txt_value(zone, &values_name, value),
            )
            .await;
            notes.go_on("remove a value", &removed)?;
            held &= notes.note(
                matches!(&removed, Ok(outcome) if *outcome == expected),
                format!("remove value {index} at {values_name}: {removed:?}"),
            );
        }
        let read = client.get_rrset(zone, &values_name, RecordType::TXT).await;
        notes.go_on("read", &read)?;
        let gone = notes.note(
            matches!(read, Ok(None)),
            format!("after the removals {values_name} TXT reads {read:?}"),
        );
        if held && gone {
            deleted.push((values_name.clone(), RecordType::TXT, Vec::new()));
        } else {
            eprintln!("live: dns: NOT ASKED: {values_name} TXT as deleted: a removal failed");
        }
    }
    for set in &state {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        let held = if rtype == RecordType::TXT && name == &txt_name {
            // Two clients that do not share a lock: both read the records, both delete them,
            // and the slower one is answered that a record is not there, which it confirms by a
            // read.
            let (a, b) = tokio::join!(
                common::live::settle_delete(
                    TEST,
                    "delete",
                    client,
                    zone,
                    name,
                    rtype,
                    DeleteOutcome::Deleted,
                    || { client.delete_rrset(zone, name, rtype, Expect::Any) }
                ),
                common::live::settle_delete(
                    TEST,
                    "delete",
                    other,
                    zone,
                    name,
                    rtype,
                    DeleteOutcome::Deleted,
                    || { other.delete_rrset(zone, name, rtype, Expect::Any) }
                ),
            );
            notes.go_on("delete at once", &a)?;
            notes.go_on("delete at once", &b)?;
            eprintln!(
                "live: {TEST}: two deletes of {name} {rtype} at once: {a:?} and {b:?}, sent {}",
                requests.sent(mark)
            );
            let done = |o: &Result<DeleteOutcome, Error>| {
                matches!(o, Ok(DeleteOutcome::Deleted | DeleteOutcome::NotPresent))
            };
            notes.note(
                done(&a) && done(&b),
                format!("two deletes of {name} {rtype} at once: {a:?} and {b:?}"),
            )
        } else {
            // Whatever TTL the items above left: an expectation without one.
            let expected = set.clone().with_ttl(None);
            let outcome = common::live::settle_delete(
                TEST,
                "delete",
                client,
                zone,
                name,
                rtype,
                DeleteOutcome::Deleted,
                || client.delete_rrset(zone, name, rtype, Expect::Matches(&expected)),
            )
            .await;
            notes.go_on("delete", &outcome)?;
            eprintln!(
                "live: {TEST}: delete {name} {rtype}: {outcome:?}, sent {}",
                requests.sent(mark)
            );
            notes.note(
                matches!(outcome, Ok(DeleteOutcome::Deleted)),
                format!("delete {name} {rtype}: {outcome:?}"),
            )
        };
        let read = client.get_rrset(zone, name, rtype).await;
        notes.go_on("read after the delete", &read)?;
        let gone = notes.note(
            matches!(read, Ok(None)),
            format!("a read at once after the delete of {name} {rtype}: {read:?}"),
        );
        if held && gone {
            deleted.push((name.clone(), rtype, Vec::new()));
        } else {
            eprintln!("live: dns: NOT ASKED: {name} {rtype} as deleted: the delete failed");
        }
    }
    eprintln!("live: {TEST}: a read at once after each delete found nothing, unless noted above");
    // The wait for the absences, and the experiment observed during it.
    let observed = async {
        if !run.dns || experimented.len() != experiment.len() {
            return;
        }
        eprintln!(
            "live: {TEST}: experiment: {} A (asked for before it existed) and {} A (never \
             asked for, next to it), observed during the wait for the deletes",
            asked_first.name(),
            wildcard.name()
        );
        tokio::join!(
            live_observe(
                zone,
                asked_first.name(),
                RecordType::A,
                asked_first.records().to_vec(),
                timeout,
            ),
            live_observe(
                zone,
                wildcard.name(),
                RecordType::A,
                wildcard.records().to_vec(),
                timeout,
            ),
        );
    };
    tokio::join!(observed, notes.ask_all(run, deleted, "as deleted"));

    // 11. The experiment, second half: its sets are deleted; their removal is not waited for.
    for set in &experimented {
        let outcome = common::live::settle_delete(
            TEST,
            "delete",
            client,
            zone,
            set.name(),
            set.rtype(),
            DeleteOutcome::Deleted,
            || client.delete_rrset(zone, set.name(), set.rtype(), Expect::Any),
        )
        .await;
        notes.go_on("experiment: delete", &outcome)?;
        notes.note(
            matches!(outcome, Ok(DeleteOutcome::Deleted)),
            format!("experiment: delete {} A: {outcome:?}", set.name()),
        );
    }
    eprintln!(
        "live: {TEST}: {} requests in all",
        requests.since(start).len()
    );
    Ok(())
}

/// Runs the items, then the cleanup, and fails with the list of what did not hold. After a
/// rate refusal nothing more is sent, not even the cleanup: the names to remove once the
/// refusal has ended are printed.
#[allow(clippy::print_stderr)]
async fn assumptions(run: Run) {
    const TEST: &str = "assumptions";
    let names = run.names();
    common::live::announce(
        TEST,
        &names.iter().map(|(name, _)| name).collect::<Vec<_>>(),
    );
    let run = Arc::new(run);
    let body = tokio::spawn({
        let run = run.clone();
        async move {
            let mut notes = Notes::default();
            // A rate refusal ends the items early (`Stopped`); it is noted (`rate_refused`), so
            // `common::live::body_ended` keeps the cleanup from sending.
            let _ = assumptions_steps(&run, &mut notes).await;
            notes
        }
    })
    .await;
    let body = common::live::body_ended(
        TEST,
        &names.iter().map(|(name, _)| name).collect::<Vec<_>>(),
        body,
    );
    let mut left = Vec::new();
    for (name, rtype) in &names {
        if !common::live::cleanup_may_send(&mut left, &format!("{name} {rtype}")) {
            continue;
        }
        if let Err(e) = run
            .client
            .delete_rrset(&run.zone, name, *rtype, Expect::Any)
            .await
        {
            common::live::note(&e);
            left.push(format!("{name} {rtype}: {e}"));
        }
    }
    common::live::report_cleanup(TEST, &left);
    let notes = match body {
        Ok(notes) => notes,
        Err(e) => std::panic::resume_unwind(e),
    };
    assert!(left.is_empty(), "cleanup failed: {left:?}");
    assert!(
        notes.failed.is_empty(),
        "{} assumptions did not hold:\n{}",
        notes.failed.len(),
        notes.failed.join("\n")
    );
}

/// Exercises what the client assumes and the provider's documentation does not show (design
/// section 13, item 17, and the comments that say "not observed" in
/// `src/providers/yandex_360/`), in the zone `ZONEWRIGHT_LIVE_YANDEX_360_ZONE` under one
/// generated label `<ZONEWRIGHT_LIVE_YANDEX_360_PREFIX>-<16 hex digits>`, by the procedure of
/// `TESTING_PROVIDERS.md` (section 6); it writes nothing at the zone itself. Every item prints
/// what it met (`live: assumptions: ...`); a check that does not hold is recorded as `FAILED`
/// and the run goes on, and the test fails at its end with the list. The items are
/// `assumptions_steps`, which `yandex_360_assumptions_steps_hold_against_the_mock` runs against
/// the mock without the name servers.
///
/// Every set that will change is written with TTL 0, the smallest the API takes and its name
/// servers serve (2026-12-07); the one set written without a TTL gets the configured TTL (300 by
/// default; the API has none of its own). The provider's propagation timeout is above five
/// minutes, so the name servers are asked once per phase: after the creates, after the changes
/// (items 5, 6 and 8), after the deletes. Every question is repeated after a SERVFAIL up to three
/// times within its round (`InspectorConfig::servfail_retries`): the servers answer SERVFAIL to
/// about one question in six, and a batch of 15 sets otherwise found no round in which both agreed
/// (`live_inspector_config`).
///
/// 1. The zone itself, read only: SOA (the client offers none for the zone: the API lists
///    none) and the NS rrset through `get_rrset` (the API lists none at the domain); the
///    provider's two name servers at the zone's name servers, as an observation of one round.
/// 2. One set or more of every writable type (A, AAAA, CAA, CNAME, MX, NS, SRV, TXT), each
///    created with `Expect::Absent`, read back equal and canonical with `get_rrset` with the
///    TTL it was written with, and `Unchanged` without a write when set again. Names: the label
///    itself (CAA), names below it, a wildcard (A), `_svc._tcp` and `_apex._tcp` (SRV). Two
///    members for A, AAAA, CAA, MX, NS and SRV, four for TXT. CNAME, MX, NS and SRV targets
///    outside the zone, inside it (`host`, written first) and the zone itself. CAA with
///    `issue`, `issuewild` and `iodef`, flags 0 and 128, and a value with `;` and `=`. TXT,
///    every class the client writes: spaces and a double quote inside, a backslash, text
///    outside ASCII, `;` with a space, and exactly 255 octets.
/// 3. `list_rrsets` holds every one of those sets with the same records, and the same TTL where
///    one was written, and nothing else under the label; what it skipped and its requests are
///    printed.
/// 4. Every name server serves exactly each set, in one wait, the wildcard asked by its own
///    name.
/// 5. Replacements without a TTL, which keep it, each read back, one of every writable type: an
///    A and an AAAA set that keep one member and lose another, a CNAME target that moves inside
///    the zone (one edit in place), an MX priority alone, an SRV port alone, one TXT value, one
///    CAA value, one NS target.
/// 6. A change of the TTL alone, to 60, on a set of every writable type: the edit restates each
///    record's value (for CAA its `flag`, `tag` and `value`, observed 2026-12-07), which must
///    read back as before.
/// 8. TXT value operations: one value added by two clients of different contexts at once at a
///    name of their own (each answer printed, and the number of copies a read finds: one), the
///    other values one by one; a value joins the record-level TXT set and leaves it, and the
///    others stay. Then one wait for every set items 5, 6 and 8 changed.
/// 7. Refused before any write, each `InvalidInput` with no write request: TXT values with a
///    space at the start or the end, ending with a double quote, wrapped in double quotes, with
///    a control character, of 256 octets, and empty, each through `set_rrset` and
///    `add_txt_value`; a null MX, an SRV with the root as target, a CAA value with a space, a
///    CAA tag other than the three, a CAA value with a double quote; a name outside the zone
///    (`NameOutsideZone`).
/// 9. Deletes: the values one by one, the record-level TXT set by two clients of different
///    contexts at once (one may be answered that a record is gone, which its read confirms),
///    every other set by one client with `Expect::Matches`; a read at once afterwards finds
///    nothing; then one wait for the absence of every set whose delete held.
/// 10. The unobserved assumptions of the client are checks above, or NOT COVERED below.
/// 11. The experiment, an observation under a second generated label: `asked-first` A is asked
///     for before it exists; it and a wildcard next to it are created and observed during the
///     wait of item 9, for up to the propagation timeout, with each server's time printed
///     (`live: observe: ...`); both are deleted and their removal is not waited for.
///
/// NOT APPLICABLE: NS rrsets below the zone at the name servers (delegations, answered with a
/// referral: read through the API only); a TTL outside the bounds (the API takes 0 to
/// 2147483647, and the record model holds nothing else); a type read but not written (none).
///
/// NOT COVERED, because an ordinary account cannot show it or the client never sends it: a
/// record at the domain itself (never written by a test, so a create with the name `@` stays
/// unobserved); an edit answered `404`; a listing of more than 1000 records, and a page before
/// the last without records; a listed TXT text with an escape of another character than `"` and
/// `\`; a CAA flag other than 0, 1 and 128 (sent; the API's answer is not known); a rate-limit
/// answer (none within 1600 reads in 213 s, 2026-12-07); a refused or expired token.
///
/// About 330 requests. Three waits for the name servers (as written, as changed, as deleted,
/// the experiment observed during the last), each up to the provider's propagation timeout of
/// 3360 s. On 2026-12-07 the first run (four waits then, the experiment on its own) took 1512 s;
/// the second took 1767 s and failed when the wait for the deleted sets reached the timeout of
/// 600 s then (434 s and 562 s for the waits before it); the third took 2808 s and failed when
/// the same wait reached 1200 s (585 s and 828 s for the waits before it), the deleted sets gone
/// from both servers after about 13 minutes but never agreed on in one round for SERVFAIL
/// answers; the two runs after it passed in about 45 minutes (waits up to 656 s and 666 s).
/// Expected: 30 to 50 minutes, up to an hour and a half when a wait runs to the timeout. A rate refusal ends the run at once without the cleanup; the names it
/// announced are then removed by hand once the refusal has ended. Otherwise everything it
/// created is deleted afterwards by name and type, also when an item failed; it touches nothing
/// else and leaves nothing behind by design.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_yandex_360_assumptions() {
    let id = ProviderId::Yandex360;
    let (client, zone) = common::live::client(id);
    let (other, _) = common::live::client(id);
    let prefix = common::live::env("ZONEWRIGHT_LIVE_YANDEX_360_PREFIX");
    let tag = format!("{:016x}", random_u64());
    let base = zone.prepend(&format!("{prefix}-{tag}")).unwrap();
    let experiment = zone
        .prepend(&format!("{prefix}-{:016x}", random_u64()))
        .unwrap();
    assert!(base != zone && experiment != base);
    assumptions(Run {
        client,
        other,
        zone,
        base,
        experiment,
        tag,
        requests: Requests::Live(common::live::log()),
        dns: true,
    })
    .await;
}

/// The items of `live_yandex_360_assumptions` rehearsed against the mock, without the name
/// servers: every item holds, and the cleanup leaves nothing under the labels.
#[tokio::test]
async fn yandex_360_assumptions_steps_hold_against_the_mock() {
    let mock = Yandex360Mock::start(Seed::standard()).await;
    let build = || {
        Arc::new(
            AnyProvider::from_json(
                ProviderId::Yandex360,
                &settings_json(&mock),
                &SecretString::from(format!("{{\"oauth_token\": \"{TOKEN}\"}}")),
                &context(),
            )
            .unwrap(),
        )
    };
    let zone = zone();
    let base = zone.prepend("zw-live-0123456789abcdef").unwrap();
    let experiment = zone.prepend("zw-live-fedcba9876543210").unwrap();
    assumptions(Run {
        client: build(),
        other: build(),
        zone: zone.clone(),
        base,
        experiment,
        tag: "0123456789abcdef".to_owned(),
        requests: Requests::Mock(mock.log().clone()),
        dns: false,
    })
    .await;
    let left: Vec<_> = mock
        .control()
        .records()
        .into_iter()
        .filter(|r| r.name.contains("zw-live-"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

// ---- Names that repeat the zone ------------------------------------------------------------------

/// An A record whose relative name repeats the zone (owner `www.example.org.example.org`), next
/// to an MX record stated as `@`, as the live API lists the records at a domain itself. Returns
/// the lookalike's identifier.
fn lookalike_in_relative_listing(mock: &Yandex360Mock) -> u64 {
    let control = mock.control();
    control.insert_fields(
        "example.org",
        "@",
        "MX",
        serde_json::json!({"exchange": "mx.example.net.", "preference": 10}),
        300,
    );
    control.insert_relative(
        "example.org",
        "www.example.org",
        "A",
        serde_json::json!({"address": "192.0.2.9"}),
        300,
    )
}

/// The listing states names relative to the zone, so a record whose name repeats the zone
/// belongs to the name below it: get, set, delete and the zone listing at `www.example.org`
/// neither see nor touch it, and it is read back at its own name.
#[tokio::test]
async fn yandex_360_lookalike_name_is_its_own_rrset() {
    let (mock, client) = setup().await;
    let lookalike = lookalike_in_relative_listing(&mock);
    let www = dn("www.example.org");
    let deep = dn("www.example.org.example.org");
    assert_eq!(
        client
            .get_rrset(&zone(), &www, RecordType::A)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &deep, RecordType::A)
            .await
            .unwrap(),
        Some(rr(
            &deep.to_string(),
            RecordType::A,
            Some(300),
            &["192.0.2.9"]
        ))
    );
    assert_eq!(
        client
            .delete_rrset(&zone(), &www, RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
    assert_eq!(record_writes(&mock), 0);
    let set = rr("www.example.org", RecordType::A, Some(300), &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
    assert!(listing.rrsets.contains(&set), "{:?}", listing.rrsets);
    let theirs = rr(&deep.to_string(), RecordType::A, Some(300), &["192.0.2.9"]);
    assert!(listing.rrsets.contains(&theirs), "{:?}", listing.rrsets);
    assert_eq!(
        client
            .delete_rrset(&zone(), &www, RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    let left: Vec<u64> = mock
        .control()
        .records()
        .iter()
        .filter(|r| r.rtype == "A")
        .map(|r| r.id)
        .collect();
    assert_eq!(left, [lookalike]);
}

/// The TXT value operations follow the same rule: a TXT record whose relative name repeats the
/// zone, holding our value, is not ours; the add creates our own, and the removes never delete
/// the lookalike.
#[tokio::test]
async fn yandex_360_txt_lookalike_name_is_not_ours() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_fields(
        "example.org",
        "@",
        "MX",
        serde_json::json!({"exchange": "mx.example.net.", "preference": 10}),
        300,
    );
    let lookalike = control.insert_relative(
        "example.org",
        "_acme-challenge.example.org",
        "TXT",
        serde_json::json!({"text": "AAA"}),
        300,
    );
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 0);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    let txt: Vec<u64> = control
        .records()
        .iter()
        .filter(|r| r.rtype == "TXT")
        .map(|r| r.id)
        .collect();
    assert_eq!(txt, [lookalike]);
}

/// A record whose stated name repeats the zone is the name below it also when nothing else in
/// the listing shows the relative form: the live API listed such a name exactly as it was sent,
/// next to names that were plainly relative. The record is read and listed at the deeper name,
/// and operations on the shorter one neither see nor touch it.
#[tokio::test]
async fn yandex_360_a_name_that_repeats_the_zone_is_below_it() {
    let (mock, client) = setup().await;
    let lookalike = mock.control().insert_relative(
        "example.org",
        "www.example.org",
        "A",
        serde_json::json!({"address": "192.0.2.9"}),
        300,
    );
    let www = dn("www.example.org");
    let deep = dn("www.example.org.example.org");
    let theirs = rr(&deep.to_string(), RecordType::A, Some(300), &["192.0.2.9"]);
    assert_eq!(
        client
            .get_rrset(&zone(), &www, RecordType::A)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &deep, RecordType::A)
            .await
            .unwrap(),
        Some(theirs.clone())
    );
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
    assert_eq!(listing.rrsets, std::slice::from_ref(&theirs));
    assert_eq!(
        client
            .delete_rrset(&zone(), &www, RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
    assert_eq!(record_writes(&mock), 0);

    // The client writes the deeper name the way it reads it, and the shorter one next to it.
    let more = rr(
        &deep.to_string(),
        RecordType::A,
        Some(300),
        &["192.0.2.9", "192.0.2.10"],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &more, Expect::Matches(&theirs))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let post = mock.log().matching(Some("POST"), RECORDS).pop().unwrap();
    assert_eq!(post.body_json().unwrap()["name"], "www.example.org");
    let set = rr("www.example.org", RecordType::A, Some(300), &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let post = mock.log().matching(Some("POST"), RECORDS).pop().unwrap();
    assert_eq!(post.body_json().unwrap()["name"], "www");
    assert_eq!(
        client
            .delete_rrset(&zone(), &www, RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(mock.control().records().iter().any(|r| r.id == lookalike));
    assert_eq!(
        client
            .get_rrset(&zone(), &deep, RecordType::A)
            .await
            .unwrap(),
        Some(more)
    );
}

/// A listing whose `total` changes between pages may have passed over a record: it is read
/// again, and one that changes on every attempt is an error, not a shorter listing.
#[tokio::test]
async fn yandex_360_listing_whose_total_changes_is_protocol() {
    let (mock, client) = setup().await;
    let record = |id: u32, name: &str| {
        format!(r#"{{"recordId":{id},"type":"A","name":"{name}","address":"192.0.2.1","ttl":300}}"#)
    };
    let first = format!(
        r#"{{"records":[{},{}],"page":1,"pages":2,"perPage":2,"total":3}}"#,
        record(1, "a"),
        record(2, "b")
    );
    let second = r#"{"records":[],"page":2,"pages":2,"perPage":2,"total":2}"#;
    for _ in 0..3 {
        mock.faults()
            .push(Fault::on("GET", RECORDS).respond(200, first.clone()));
        mock.faults()
            .push(Fault::on("GET", RECORDS).respond(200, second));
    }
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 6);
}

// ---- The mock's own answers (as observed at the live API on 2026-12-06) -----------------------

/// One answer of the mock to a request sent as plain HTTP.
struct Raw {
    status: u16,
    body: String,
}

impl Raw {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {}", self.body))
    }

    /// The `code` and the `message` of an error body, after a check of its shape.
    fn error(&self) -> (u64, String) {
        let body = self.json();
        assert!(
            body["details"][0]["requestId"].is_string(),
            "no request identifier: {body}"
        );
        (
            body["code"].as_u64().unwrap(),
            body["message"].as_str().unwrap().to_owned(),
        )
    }
}

/// Sends one HTTP/1.1 request to the mock, outside the client: for requests the client never
/// sends. `path` starts with `/` and carries the query.
async fn raw(
    mock: &Yandex360Mock,
    method: &str,
    path: &str,
    token: &str,
    body: Option<serde_json::Value>,
) -> Raw {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let base = mock.base_url();
    let host = base
        .strip_prefix("http://")
        .unwrap()
        .trim_end_matches('/')
        .to_owned();
    let body = body.map(|b| b.to_string());
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\
         Authorization: OAuth {token}\r\n"
    );
    if let Some(body) = &body {
        request.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    request.push_str("\r\n");
    request.push_str(body.as_deref().unwrap_or(""));
    let mut stream = tokio::net::TcpStream::connect(&host).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.unwrap();
    let answer = String::from_utf8(answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    assert!(
        !head.to_ascii_lowercase().contains("transfer-encoding"),
        "the helper reads no chunked body"
    );
    Raw {
        status: head.split(' ').nth(1).unwrap().parse().unwrap(),
        body: body.to_owned(),
    }
}

/// The path of the record listing of the standard seed's domain.
const DNS: &str = "/directory/v1/org/7654321/domains/example.org/dns";

/// Creates a record through the mock's API; the answer.
async fn raw_create(mock: &Yandex360Mock, body: serde_json::Value) -> Raw {
    raw(mock, "POST", DNS, TOKEN, Some(body)).await
}

const GENERIC: &str = "Некорректный запрос.";

/// Names as the live API took them: stored in lower case and listed as sent, `@` for the
/// domain itself; a trailing dot is refused; a full name without the dot is stored as sent.
#[tokio::test]
async fn yandex_360_mock_names_as_observed() {
    use serde_json::json;
    let (mock, client) = setup().await;
    let a = |name: &str| json!({"type": "A", "name": name, "address": "192.0.2.1", "ttl": 300});
    let created = raw_create(&mock, a("UP.label")).await;
    assert_eq!(created.status, 200);
    assert_eq!(created.json()["name"], "up.label");
    assert!(created.json()["recordId"].is_u64());
    let refused = raw_create(&mock, a("dot.label.example.org.")).await;
    assert_eq!(refused.status, 400);
    assert_eq!(refused.error(), (3, GENERIC.to_owned()));
    let full = raw_create(&mock, a("full.label.example.org")).await;
    assert_eq!(full.status, 200);
    assert_eq!(full.json()["name"], "full.label.example.org");
    for name in ["*.w.label", "_u.label", "@"] {
        let created = raw_create(&mock, a(name)).await;
        assert_eq!(created.status, 200, "{name}");
        assert_eq!(created.json()["name"], name);
    }
    // The client reads them where the API put them.
    let listing = client.list_rrsets(&zone()).await.unwrap();
    let mut names: Vec<String> = listing
        .rrsets
        .iter()
        .map(|s| s.name().to_string())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "*.w.label.example.org.",
            "_u.label.example.org.",
            "example.org.",
            "full.label.example.org.example.org.",
            "up.label.example.org.",
        ]
    );
}

/// TXT texts as the live API took them: the listed form, the trimmed spaces, the refused
/// length and the refused duplicate; and what the client reads of each.
#[tokio::test]
async fn yandex_360_mock_txt_text_as_observed() {
    use serde_json::json;
    let (mock, client) = setup().await;
    let txt_record =
        |name: &str, text: &str| json!({"type": "TXT", "name": name, "text": text, "ttl": 300});
    for (index, (sent, listed)) in [
        ("plain", "plain"),
        ("two words", "two words"),
        ("semi; colon", "semi; colon"),
        ("\"quoted\"", "\\\"quoted\\"),
        ("in\"ner", "in\\\"ner"),
        ("back\\slash", "back\\\\slash"),
        (
            "юникод",
            "\\209\\142\\208\\189\\208\\184\\208\\186\\208\\190\\208\\180",
        ),
        (" lead and trail ", "lead and trail"),
        ("a  b", "a  b"),
    ]
    .into_iter()
    .enumerate()
    {
        let owner = format!("t{index}");
        let created = raw_create(&mock, txt_record(&owner, sent)).await;
        assert_eq!(created.status, 200, "{sent}");
        assert_eq!(created.json()["text"], listed, "{sent}");
        // What the client reads is what the name servers serve: the text as sent, apart from
        // the spaces the API removed and the text whose listed form lost its last quote.
        let read = client
            .get_rrset(
                &zone(),
                &dn(&format!("{owner}.example.org")),
                RecordType::TXT,
            )
            .await
            .unwrap()
            .unwrap();
        let value = &read.records()[0];
        match sent {
            "\"quoted\"" => assert!(!value.is_canonical(), "{value:?}"),
            _ => assert_eq!(
                value,
                &txt(sent.trim_matches(' ')).to_data().unwrap(),
                "{sent}"
            ),
        }
    }
    let long = raw_create(&mock, txt_record("t-long", &"a".repeat(300))).await;
    assert_eq!(long.status, 400);
    assert_eq!(long.error(), (3, GENERIC.to_owned()));
    // The same text twice at one name is refused; another text there is accepted.
    assert_eq!(
        raw_create(&mock, txt_record("tdup", "same")).await.status,
        200
    );
    let again = raw_create(&mock, txt_record("tdup", "same")).await;
    assert_eq!(again.status, 400);
    assert_eq!(again.error(), (3, GENERIC.to_owned()));
    assert_eq!(
        raw_create(&mock, txt_record("tdup", "other")).await.status,
        200
    );
    assert_eq!(
        mock.control().txt_values("tdup.example.org"),
        ["same", "other"]
    );
}

/// Values of the other types as the live API took them: the dot appended to a host name sent
/// without one, NS by `target`, the CAA fields, SRV, AAAA, and the refusals of a type outside
/// the enum, a missing TTL and an address that is none.
#[tokio::test]
async fn yandex_360_mock_values_as_observed() {
    use serde_json::json;
    let (mock, client) = setup().await;
    for (body, field, stored) in [
        (
            json!({"type": "CNAME", "name": "c-dot", "target": "target.example.net.", "ttl": 300}),
            "target",
            "target.example.net.",
        ),
        (
            json!({"type": "CNAME", "name": "c-nodot", "target": "target.example.net", "ttl": 300}),
            "target",
            "target.example.net.",
        ),
        (
            json!({"type": "CNAME", "name": "c-rel", "target": "www", "ttl": 300}),
            "target",
            "www.",
        ),
        (
            json!({"type": "MX", "name": "m-nodot", "exchange": "mx.example.net", "preference": 10, "ttl": 300}),
            "exchange",
            "mx.example.net.",
        ),
        (
            json!({"type": "NS", "name": "ns-target", "target": "ns.example.net.", "ttl": 300}),
            "target",
            "ns.example.net.",
        ),
        (
            json!({"type": "CAA", "name": "caa", "flag": 0, "tag": "issue", "value": "letsencrypt.org", "ttl": 300}),
            "value",
            "letsencrypt.org",
        ),
        (
            json!({"type": "AAAA", "name": "v6", "address": "2001:db8::1", "ttl": 300}),
            "address",
            "2001:db8::1",
        ),
        (
            json!({"type": "SRV", "name": "_sip._tcp", "target": "sip.example.net.", "port": 5060, "priority": 10, "weight": 20, "ttl": 300}),
            "target",
            "sip.example.net.",
        ),
    ] {
        let created = raw_create(&mock, body.clone()).await;
        assert_eq!(created.status, 200, "{body}");
        assert_eq!(created.json()[field], stored, "{body}");
    }
    for (body, message) in [
        (
            json!({"type": "NS", "name": "ns-nsdname", "nsdname": "ns.example.net.", "ttl": 300}),
            "target missing",
        ),
        (
            json!({"type": "NS", "name": "ns-bare", "ttl": 300}),
            "target missing",
        ),
        (
            json!({"type": "TLSA", "name": "tlsa", "ttl": 300}),
            "invalid type",
        ),
        (
            json!({"type": "A", "name": "nottl", "address": "192.0.2.61"}),
            "invalid ttl",
        ),
        (
            json!({"type": "A", "name": "bad", "address": "not-an-address", "ttl": 300}),
            GENERIC,
        ),
    ] {
        let refused = raw_create(&mock, body.clone()).await;
        assert_eq!(refused.status, 400, "{body}");
        assert_eq!(refused.error(), (3, message.to_owned()), "{body}");
    }
    // The client reads every one of them as the value the name servers served.
    for (owner, rtype, text) in [
        ("c-nodot", RecordType::CNAME, "target.example.net."),
        ("c-rel", RecordType::CNAME, "www."),
        ("m-nodot", RecordType::MX, "10 mx.example.net."),
        ("ns-target", RecordType::NS, "ns.example.net."),
        ("caa", RecordType::CAA, "0 issue \"letsencrypt.org\""),
        ("v6", RecordType::AAAA, "2001:db8::1"),
        ("_sip._tcp", RecordType::SRV, "10 20 5060 sip.example.net."),
    ] {
        let read = client
            .get_rrset(&zone(), &dn(&format!("{owner}.example.org")), rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.records(), [rdata(rtype, text)], "{owner}");
    }
}

/// The answers the live API gave the probes of 2026-12-07 (`caa`, `ttl`, `forms`, `zone`): the
/// CAA tags and values it takes and refuses, a quoted CAA value, an edit of a CAA record with
/// and without its fields, the forms of a TTL, `@` and letter case in a value, and a domain with
/// a trailing dot or in upper case.
#[tokio::test]
async fn yandex_360_mock_probes_of_2026_12_07_as_observed() {
    use serde_json::json;
    let (mock, client) = setup().await;
    let caa = |name: &str, flag: u64, tag: &str, value: &str| json!({"type": "CAA", "name": name, "flag": flag, "tag": tag, "value": value, "ttl": 300});
    for body in [
        caa("c2", 0, "issuewild", "ca.example.net"),
        caa("c3", 0, "iodef", "mailto:security@example.net"),
        caa("c6", 1, "issue", "ca.example.net"),
        caa("c7", 128, "issue", "ca.example.net"),
        caa("c8", 0, "issue", ";"),
        caa("c9", 0, "issue", "ca.example.net=zw"),
        caa("c10", 0, "issue", "ca.example.net;account=zw"),
    ] {
        let created = raw_create(&mock, body.clone()).await;
        assert_eq!(created.status, 200, "{body}");
        assert_eq!(created.json()["value"], body["value"], "{body}");
    }
    for (body, message) in [
        (caa("c4", 0, "tbs", "zw"), "tag invalid"),
        (caa("c5", 0, "ISSUE", "ca.example.net"), "tag invalid"),
        (
            caa("c11", 0, "issue", "ca.example.net; account=zw"),
            "value invalid",
        ),
        (caa("c12", 0, "issue", "ca.example.net zw"), "value invalid"),
        (
            caa("c14", 128, "issuewild", "ca.example.net; account=zw"),
            "value invalid",
        ),
    ] {
        let refused = raw_create(&mock, body.clone()).await;
        assert_eq!(refused.status, 400, "{body}");
        assert_eq!(refused.error(), (3, message.to_owned()), "{body}");
    }
    // Quotes are part of the value: listed escaped without the last one, published whole.
    let quoted = raw_create(&mock, caa("c13", 0, "issue", "\"ca.example.net\"")).await;
    assert_eq!(quoted.status, 200);
    assert_eq!(quoted.json()["value"], "\\\"ca.example.net\\");
    let read = client
        .get_rrset(&zone(), &dn("c13.example.org"), RecordType::CAA)
        .await
        .unwrap()
        .unwrap();
    assert!(!read.records()[0].is_canonical(), "{read:?}");

    // An edit of a CAA record takes the three fields, and needs them.
    let created = raw_create(&mock, caa("edit", 0, "issue", "letsencrypt.org")).await;
    let id = created.json()["recordId"].as_u64().unwrap();
    let path = format!("{DNS}/{id}");
    let edited = raw(
        &mock,
        "POST",
        &path,
        TOKEN,
        Some(json!({"type": "CAA", "name": "edit", "flag": 0, "tag": "issue", "value": "letsencrypt.org", "ttl": 600})),
    )
    .await;
    assert_eq!(edited.status, 200);
    assert_eq!(
        (
            edited.json()["ttl"].as_u64(),
            edited.json()["value"].clone()
        ),
        (Some(600), json!("letsencrypt.org"))
    );
    let refused = raw(
        &mock,
        "POST",
        &path,
        TOKEN,
        Some(json!({"type": "CAA", "name": "edit", "ttl": 900})),
    )
    .await;
    assert_eq!(refused.status, 400);
    assert_eq!(refused.error(), (3, "flag invalid".to_owned()));

    // TTL forms: digits in a string taken; a fraction, -1 and a number above the maximum not.
    let a = |name: &str, ttl: serde_json::Value| json!({"type": "A", "name": name, "address": "192.0.2.70", "ttl": ttl});
    let string = raw_create(&mock, a("ttl-string", json!("300"))).await;
    assert_eq!(
        (string.status, string.json()["ttl"].as_u64()),
        (200, Some(300))
    );
    let fraction = raw_create(&mock, a("ttl-fraction", json!(1.5))).await;
    assert_eq!(fraction.status, 400);
    assert_eq!(
        fraction.error(),
        (
            3,
            "Ошибка проверки поля \"ttl\": Значение должно быть целым числом.".to_owned()
        )
    );
    let negative = raw_create(&mock, a("ttl-negative", json!(-1))).await;
    assert_eq!(negative.error(), (3, "invalid ttl".to_owned()));
    let before = mock.control().records().len();
    for ttl in [2_147_483_648_u64, 4_294_967_295] {
        let above = raw_create(&mock, a("ttl-above", json!(ttl))).await;
        assert_eq!(above.status, 500, "{ttl}");
        assert_eq!(above.error(), (13, "http error 500".to_owned()), "{ttl}");
    }
    assert_eq!(mock.control().records().len(), before);

    // `@` in a value is the root; host names and AAAA addresses are stored in lower case.
    for (body, field, stored) in [
        (
            json!({"type": "CNAME", "name": "c-at", "target": "@", "ttl": 300}),
            "target",
            ".",
        ),
        (
            json!({"type": "MX", "name": "m-at", "exchange": "@", "preference": 10, "ttl": 300}),
            "exchange",
            ".",
        ),
        (
            json!({"type": "CNAME", "name": "c-case", "target": "Target.Example.NET.", "ttl": 300}),
            "target",
            "target.example.net.",
        ),
        (
            json!({"type": "AAAA", "name": "upper.case", "address": "2001:DB8::A", "ttl": 300}),
            "address",
            "2001:db8::a",
        ),
    ] {
        let created = raw_create(&mock, body.clone()).await;
        assert_eq!(created.status, 200, "{body}");
        assert_eq!(created.json()[field], stored, "{body}");
    }

    // The domain in a path: with a trailing dot, and in upper case.
    let dot = raw(
        &mock,
        "GET",
        "/directory/v1/org/7654321/domains/example.org./dns?page=1&perPage=1",
        TOKEN,
        None,
    )
    .await;
    assert_eq!(dot.status, 400);
    assert_eq!(dot.error(), (3, "domain is not valid".to_owned()));
    let upper = raw(
        &mock,
        "GET",
        "/directory/v1/org/7654321/domains/EXAMPLE.ORG/dns?page=1&perPage=1",
        TOKEN,
        None,
    )
    .await;
    assert_eq!(upper.status, 404);
}

/// The answers the live API gave the `tails-txt`, `tails-values` and `tails-api` probes of
/// 2026-12-07 (evening): "text missing" for an empty text, a tab removed at the ends, control
/// characters stored and listed escaped, the limit of 255 octets, a CAA value with a backslash
/// listed escaped, a CAA flag of 256, roots and targets without their dot, a duplicate with
/// another TTL, out-of-range numbers and addresses, a `ttl` and a record id that are no
/// numbers.
#[tokio::test]
async fn yandex_360_mock_tails_probes_as_observed() {
    use serde_json::json;
    let (mock, _client) = setup().await;
    let text =
        |name: &str, value: &str| json!({"type": "TXT", "name": name, "text": value, "ttl": 300});
    for (body, message) in [
        (text("e", ""), "text missing"),
        (text("s", "   "), "text missing"),
        (text("len256", &"a".repeat(256)), GENERIC),
        (
            json!({"type": "CAA", "name": "f256", "flag": 256, "tag": "issue", "value": "ca.example.net", "ttl": 300}),
            "flag invalid",
        ),
        (
            json!({"type": "MX", "name": "mx-big", "exchange": "mx.example.net.", "preference": 65536, "ttl": 300}),
            GENERIC,
        ),
        (
            json!({"type": "SRV", "name": "_big._tcp", "target": "sip.example.net.", "port": 65536, "priority": 0, "weight": 0, "ttl": 300}),
            GENERIC,
        ),
        (
            json!({"type": "A", "name": "a6", "address": "::1", "ttl": 300}),
            GENERIC,
        ),
        (
            json!({"type": "AAAA", "name": "aaaa4", "address": "192.0.2.1", "ttl": 300}),
            GENERIC,
        ),
        (
            json!({"type": "A", "name": "ttl-abc", "address": "192.0.2.82", "ttl": "abc"}),
            "Ошибка проверки поля \"ttl\": Значение должно быть целым числом.",
        ),
    ] {
        let refused = raw_create(&mock, body.clone()).await;
        assert_eq!(refused.status, 400, "{body}");
        assert_eq!(refused.error(), (3, message.to_owned()), "{body}");
    }
    for (body, field, stored) in [
        (text("tab-start", "\tzwprobe"), "text", "zwprobe"),
        (text("tab-in", "zw\tprobe"), "text", "zw\\009probe"),
        (text("nl", "zw\nprobe"), "text", "zw\\010probe"),
        (text("ctl", "zw\u{1}probe"), "text", "zw\\001probe"),
        (text("qq", "zwprobe\"\""), "text", "zwprobe\\\"\\"),
        (
            text("two255", &format!("{}a", "é".repeat(127))),
            "text",
            &format!("{}a", "\\195\\169".repeat(127)),
        ),
        (
            json!({"type": "CAA", "name": "caa-bs", "flag": 0, "tag": "issue", "value": "ca\\zwprobe", "ttl": 300}),
            "value",
            "ca\\\\zwprobe",
        ),
        (
            json!({"type": "CAA", "name": "caa-f255", "flag": 255, "tag": "issue", "value": "ca.example.net", "ttl": 300}),
            "value",
            "ca.example.net",
        ),
        (
            json!({"type": "MX", "name": "mx-root", "exchange": ".", "preference": 0, "ttl": 300}),
            "exchange",
            ".",
        ),
        (
            json!({"type": "SRV", "name": "_nodot._tcp", "target": "sip.example.net", "port": 5060, "priority": 10, "weight": 20, "ttl": 300}),
            "target",
            "sip.example.net.",
        ),
        (
            json!({"type": "NS", "name": "ns-nodot", "target": "ns.example.net", "ttl": 300}),
            "target",
            "ns.example.net.",
        ),
    ] {
        let created = raw_create(&mock, body.clone()).await;
        assert_eq!(created.status, 200, "{body}");
        assert_eq!(created.json()[field], stored, "{body}");
    }
    // A duplicate with another TTL is refused.
    let a = |ttl: u64| json!({"type": "A", "name": "dup", "address": "192.0.2.81", "ttl": ttl});
    assert_eq!(raw_create(&mock, a(300)).await.status, 200);
    let duplicate = raw_create(&mock, a(600)).await;
    assert_eq!(duplicate.error(), (3, GENERIC.to_owned()));
    // A record identifier that is no number.
    let refused = raw(&mock, "DELETE", &format!("{DNS}/abc"), TOKEN, None).await;
    assert_eq!(refused.status, 400);
    assert_eq!(
        refused.error(),
        (
            3,
            "Ошибка проверки поля \"record_id\": Значение должно быть целым числом.".to_owned()
        )
    );
}

/// What the probes of 2026-12-07 (evening) showed the live API to take is written and reads
/// back: the root as an MX exchange (a null MX), an SRV target and a CNAME target; a tab, a
/// newline and U+0001 inside a TXT value; a quote and a backslash inside a CAA value, whose TTL
/// is then changed by an edit that restates the decoded value.
#[tokio::test]
async fn yandex_360_observed_values_are_written_and_read_back() {
    let (mock, client) = setup().await;
    for set in [
        rr("mx.example.org", RecordType::MX, Some(300), &["0 ."]),
        rr(
            "_none._tcp.example.org",
            RecordType::SRV,
            Some(300),
            &["0 0 0 ."],
        ),
        rr("alias.example.org", RecordType::CNAME, Some(300), &["."]),
        RrSet::new(
            dn("txt.example.org"),
            RecordType::TXT,
            Some(RrsetTtl::from_secs(300).unwrap()),
            ["zw\tprobe", "zw\nprobe", "zw\u{1}probe"].map(|v| txt(v).to_data().unwrap()),
        )
        .unwrap(),
        rr(
            "caa.example.org",
            RecordType::CAA,
            Some(300),
            &[
                "0 issue \"ca\\\\zw\\\"probe\"",
                "255 issue \"ca.example.net\"",
            ],
        ),
    ] {
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{set:?}"
        );
        let read = client
            .get_rrset(&zone(), set.name(), set.rtype())
            .await
            .unwrap();
        assert_eq!(read.as_ref(), Some(&set));
    }
    assert_eq!(
        stored(&mock, "caa.example.org", "CAA"),
        ["ca.example.net", "ca\\zw\"probe"]
    );
    let caa = client
        .get_rrset(&zone(), &dn("caa.example.org"), RecordType::CAA)
        .await
        .unwrap()
        .unwrap()
        .with_ttl(Some(RrsetTtl::from_secs(900).unwrap()));
    assert_eq!(
        client.set_rrset(&zone(), &caa, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &dn("caa.example.org"), RecordType::CAA)
            .await
            .unwrap(),
        Some(caa)
    );
    assert_eq!(
        stored(&mock, "caa.example.org", "CAA"),
        ["ca.example.net", "ca\\zw\"probe"]
    );
}

/// Paging and errors as the live API answered: ten records a page without `perPage`, any
/// `perPage` from 1 in the record listing and at most 10 in the domain listing, `400` for a
/// zero, an empty page past the end; `404`, `403` and `401` in the observed shape.
#[tokio::test]
async fn yandex_360_mock_paging_and_errors_as_observed() {
    let (mock, _client) = setup().await;
    for index in 0..14 {
        mock.control().insert_fields(
            "example.org",
            &format!("p{index}"),
            "A",
            serde_json::json!({ "address": format!("192.0.2.{index}") }),
            300,
        );
    }
    let get = |path: String| {
        let mock = &mock;
        async move { raw(mock, "GET", &path, TOKEN, None).await }
    };
    let counts = |answer: &Raw| {
        let body = answer.json();
        (
            body["records"].as_array().unwrap().len(),
            body["page"].as_u64().unwrap(),
            body["pages"].as_u64().unwrap(),
            body["perPage"].as_u64().unwrap(),
            body["total"].as_u64().unwrap(),
        )
    };
    assert_eq!(counts(&get(DNS.to_owned()).await), (10, 1, 2, 10, 14));
    let mut ids = Vec::new();
    for page in 1..=7 {
        let answer = get(format!("{DNS}?page={page}&perPage=2")).await;
        assert_eq!(counts(&answer), (2, page, 7, 2, 14));
        for record in answer.json()["records"].as_array().unwrap() {
            ids.push(record["recordId"].as_u64().unwrap());
        }
    }
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 14);
    for per_page in [50, 51, 100, 1000] {
        let answer = get(format!("{DNS}?perPage={per_page}")).await;
        assert_eq!(counts(&answer), (14, 1, 1, per_page, 14));
    }
    assert_eq!(
        counts(&get(format!("{DNS}?page=999&perPage=2")).await),
        (0, 999, 7, 2, 14)
    );
    for (query, parameter) in [("perPage=0", "perPage"), ("page=0&perPage=2", "page")] {
        let refused = get(format!("{DNS}?{query}")).await;
        assert_eq!(refused.status, 400, "{query}");
        assert_eq!(
            refused.error(),
            (
                3,
                format!(
                    "Ошибка проверки поля \"{parameter}\": Ошибка проверки поля \"\": invalid_value"
                )
            )
        );
    }
    let domains = "/directory/v1/org/7654321/domains";
    assert_eq!(get(format!("{domains}?page=1&perPage=1")).await.status, 200);
    let refused = get(format!("{domains}?page=1&perPage=11")).await;
    assert_eq!(refused.status, 400);
    assert_eq!(refused.error().0, 3);

    // Errors.
    let gone = raw(&mock, "DELETE", &format!("{DNS}/1"), TOKEN, None).await;
    assert_eq!(gone.status, 404);
    assert_eq!(gone.error(), (5, "Ресурс не найден.".to_owned()));
    let missing =
        get("/directory/v1/org/7654321/domains/nosuch.invalid/dns?page=1&perPage=2".to_owned())
            .await;
    assert_eq!(missing.status, 404);
    assert_eq!(missing.error(), (5, "Ресурс не найден.".to_owned()));
    let other =
        get("/directory/v1/org/1/domains/example.org/dns?page=1&perPage=2".to_owned()).await;
    assert_eq!(other.status, 403);
    assert_eq!(
        other.error(),
        (
            7,
            "Доступ запрещён. Возможно, у приложения недостаточно прав для данного действия."
                .to_owned()
        )
    );
    let denied = raw(
        &mock,
        "GET",
        &format!("{DNS}?page=1&perPage=2"),
        "wrong",
        None,
    )
    .await;
    assert_eq!(denied.status, 401);
    assert_eq!(denied.error(), (16, "Не авторизован.".to_owned()));
    let deleted = raw(
        &mock,
        "DELETE",
        &format!("{DNS}/{}", mock.control().records()[0].id),
        TOKEN,
        None,
    )
    .await;
    assert_eq!((deleted.status, deleted.body.as_str()), (200, "{}"));
}

/// The client's errors for the mock's answers in the observed shape: the provider's code and
/// message reach a refusal, and the statuses keep their kinds.
#[tokio::test]
async fn yandex_360_observed_errors_are_classified() {
    let (mock, client) = setup().await;
    // A domain that is not delegated (the mock's invention for the status) is refused with
    // the generic body.
    mock.control().insert_domain("parked.test", false);
    let e = client
        .get_rrset(&dn("parked.test"), &dn("www.parked.test"), RecordType::A)
        .await
        .unwrap_err();
    match &e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(*status, Some(400));
            assert_eq!(detail.as_str(), GENERIC);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("3"));
    // A domain the organization does not hold: `404`, the zone is not found.
    let e = client
        .get_rrset(
            &dn("nosuch.invalid"),
            &dn("www.nosuch.invalid"),
            RecordType::A,
        )
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    // Another organization, and a token the API does not accept.
    let mut config = settings(mock.base_url());
    config.org_id = "1".into();
    let other = Yandex360::new(config, credentials(TOKEN), &context()).unwrap();
    let e = other
        .get_rrset(&zone(), &dn("www.example.org"), RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    let wrong = client_with(&mock, "wrong-token", &context());
    let e = wrong
        .get_rrset(&zone(), &dn("www.example.org"), RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
}

// ---- Link to the DNS mock ----------------------------------------------------------------------

#[cfg(feature = "inspector")]
mod dns_link {
    use serde_json::json;
    use zonewright::{Expect, Provider, RecordType};
    use zonewright_mock::changes::ChangeSource;
    use zonewright_mock::dns::{DnsMock, Role};
    use zonewright_mock::link::{LinkOptions, link};

    use super::{NAME, add, rr, setup, zone};
    use crate::common::link::{ask, is_absent, rd, txt, txt_round_trip, values};

    /// A value written through the client is served over DNS; the single records of one name and
    /// type are served as one rrset.
    #[tokio::test]
    async fn yandex_360_txt_value_is_served_over_dns() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = txt_round_trip(&mock, &client, &dns).await;

        add(&client, "first").await.unwrap();
        add(&client, "second").await.unwrap();
        link.settled().await;
        assert_eq!(mock.control().txt_records(NAME).len(), 2);
        let mut served = values(ask(dns.addr(), NAME, RecordType::TXT).await);
        served.sort_by_key(ToString::to_string);
        assert_eq!(served, [txt("first"), txt("second")]);
        assert_eq!(link.skipped(), 0);
    }

    /// TXT values with a space, a semicolon, a quote, a backslash and text outside ASCII are
    /// served octet for octet, and what the client reads from the listing's escaped form is
    /// what the inspector's question sees.
    #[tokio::test]
    async fn yandex_360_txt_values_outside_plain_ascii_are_served_as_written() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        let written = [
            "two words",
            "semi; colon",
            "in\"ner",
            "back\\slash",
            "юникод",
        ];
        for value in written {
            add(&client, value).await.unwrap();
        }
        link.settled().await;
        assert_eq!(link.skipped(), 0);
        let mut served = values(ask(dns.addr(), NAME, RecordType::TXT).await);
        served.sort_by_key(ToString::to_string);
        let mut expected: Vec<_> = written
            .iter()
            .map(|v| super::txt(v).to_data().unwrap())
            .collect();
        expected.sort_by_key(ToString::to_string);
        assert_eq!(served, expected);
        let read = client
            .get_rrset(&zone(), &super::name(), RecordType::TXT)
            .await
            .unwrap()
            .unwrap();
        let mut read = read.records().to_vec();
        read.sort_by_key(ToString::to_string);
        assert_eq!(read, expected);
    }

    /// A CAA set written through the client, its value sent without quotes, is served as the
    /// property value.
    #[tokio::test]
    async fn yandex_360_caa_is_served_with_its_value_quoted() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        let caa = rr(
            "caa.example.org",
            RecordType::CAA,
            Some(300),
            &["0 issue \"letsencrypt.org\""],
        );
        client.set_rrset(&zone(), &caa, Expect::Any).await.unwrap();
        link.settled().await;
        assert_eq!(link.skipped(), 0);
        assert_eq!(
            values(ask(dns.addr(), "caa.example.org", RecordType::CAA).await),
            [rd(RecordType::CAA, "0 issue \"letsencrypt.org\"")]
        );
    }

    /// Host names, stored with or without the trailing dot, are served fully qualified; a domain
    /// that is not delegated, and a record that lacks the field of its type, are not published.
    #[tokio::test]
    async fn yandex_360_names_in_values_are_served_fully_qualified() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        for set in [
            rr(
                "alias.example.org",
                RecordType::CNAME,
                Some(300),
                &["target.example.net."],
            ),
            rr(
                "example.org",
                RecordType::MX,
                Some(300),
                &["10 mx.example.org."],
            ),
        ] {
            client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
        }
        let control = mock.control();
        control.insert_fields(
            "example.org",
            "www",
            "CNAME",
            json!({"target": "web.example.net"}),
            300,
        );
        control.insert_fields(
            "example.org",
            "mail",
            "MX",
            json!({"exchange": "mx2.example.org", "preference": 20}),
            300,
        );
        control.insert_record("example.org", "sub", "NS", "ns1.example.net.", 300);
        control.insert_domain("parked.example.net", false);
        control.insert_record("parked.example.net", "www", "TXT", "hidden", 300);
        link.settled().await;
        assert_eq!(link.skipped(), 0);
        for (name, rtype, text) in [
            (
                "alias.example.org",
                RecordType::CNAME,
                "target.example.net.",
            ),
            ("example.org", RecordType::MX, "10 mx.example.org."),
            ("www.example.org", RecordType::CNAME, "web.example.net."),
            ("mail.example.org", RecordType::MX, "20 mx2.example.org."),
        ] {
            assert_eq!(
                values(ask(dns.addr(), name, rtype).await),
                [rd(rtype, text)],
                "{name} {rtype}"
            );
        }
        let published = mock.published();
        assert_eq!(published.zones, ["example.org"]);
        assert!(published.rrsets.iter().all(|c| c.rtype != "NS"));
    }

    /// `reset` returns the mock to its seed: the record is gone from the mock and from DNS, the
    /// request log is empty, and the client works again.
    #[tokio::test]
    async fn yandex_360_reset_returns_the_mock_to_its_seed() {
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
        assert!(mock.control().records().is_empty());
        assert!(mock.log().is_empty());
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

// ---- What is not offered ------------------------------------------------------------------------

/// What Yandex 360 does not offer is `Unsupported` before any request (a TXT record is the value
/// itself, one string, and the SOA is not a type of its API): the kept reading of TXT (with the
/// part `TxtBoundariesKept` where the operation itself is offered), `get_soa`, `update_soa`, and a
/// write of the NS rrset at the zone apex (with the part `ApexNs` where NS can be written,
/// `UnsupportedRecordType` where it cannot).
#[tokio::test]
async fn yandex_360_extras_not_offered_send_nothing() {
    use zonewright::{Operation, OperationPart, TxtBoundaries};
    let (mock, client) = setup().await;
    let caps = &zonewright::ProviderId::Yandex360.meta().capabilities;
    assert!(!caps.keeps_txt_boundaries());
    assert!(!caps.get_soa && !caps.update_soa && caps.soa_fields.is_empty());
    assert!(!caps.apex_ns.is_writable());
    let zone = zone();
    let name = zone.prepend("kept").unwrap();
    let kept_part = |op: Operation| {
        caps.supports(op)
            .then_some(OperationPart::TxtBoundariesKept)
    };
    let e = client
        .get_rrset_with(
            &zone,
            &name,
            zonewright::RecordType::TXT,
            TxtBoundaries::Kept,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
    assert_eq!(e.unsupported_part(), kept_part(Operation::GetRrset));
    let e = client
        .list_rrsets_with(&zone, TxtBoundaries::Kept)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
    assert_eq!(e.unsupported_part(), kept_part(Operation::ListRrsets));
    let kept = zonewright::RrSet::new_txt_kept(
        name.clone(),
        None,
        [zonewright::CharacterStrings::new(["a", "b"]).unwrap()],
    )
    .unwrap();
    if caps.set_rrset && caps.can_write(zonewright::RecordType::TXT) {
        let e = client
            .set_rrset(&zone, &kept, zonewright::Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.unsupported_part(), Some(OperationPart::TxtBoundariesKept));
    }
    if caps.delete_rrset && caps.can_write(zonewright::RecordType::TXT) {
        let e = client
            .delete_rrset(
                &zone,
                &name,
                zonewright::RecordType::TXT,
                zonewright::Expect::Matches(&kept),
            )
            .await
            .unwrap_err();
        assert_eq!(e.unsupported_part(), Some(OperationPart::TxtBoundariesKept));
    }
    let e = client.get_soa(&zone).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
    assert_eq!(e.unsupported_part(), None);
    let update = zonewright::SoaFields {
        minimum: Some(300),
        ..zonewright::SoaFields::default()
    };
    let e = client.update_soa(&zone, &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
    assert_eq!(e.unsupported_part(), None);
    if caps.set_rrset {
        let apex = zonewright::RrSet::new(
            zone.clone(),
            zonewright::RecordType::NS,
            None,
            [
                zonewright::RecordData::parse(zonewright::RecordType::NS, "ns1.example.net.")
                    .unwrap(),
            ],
        )
        .unwrap();
        let e = client
            .set_rrset(&zone, &apex, zonewright::Expect::Matches(&apex))
            .await
            .unwrap_err();
        if caps.can_write(zonewright::RecordType::NS) {
            assert_eq!(e.unsupported_part(), Some(OperationPart::ApexNs), "{e:?}");
        } else {
            assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{e:?}");
        }
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}
