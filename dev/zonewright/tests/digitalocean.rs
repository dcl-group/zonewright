//! Tests of the DigitalOcean client (`digitalocean`) against its mock.
#![cfg(feature = "digitalocean")]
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
use zonewright::providers::digitalocean::{
    DigitalOcean, DigitalOceanConfig, DigitalOceanCredentials,
};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome,
    SkipReason, SoaField, SoaFields, TargetName, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::axum;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::digitalocean::{DigitalOceanMock, Fields, NameForm, Seed};
use zonewright_mock::echo::{EchoServer, Echoed, Render};

use common::echo::{CANARY_KEY, CANARY_TOKEN, LogCapture, REDACTED, assert_clean, dialects};
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The token of the standard seed.
const TOKEN: &str = "test-only-token";

/// The owner name most tests write to.
const NAME: &str = "_acme-challenge.example.org";

/// Fault patterns of the mock's paths.
const ACCOUNT: &str = "/v2/account";
const DOMAINS: &str = "/v2/domains";
const DOMAIN: &str = "/v2/domains/*";
const RECORDS: &str = "/v2/domains/*/records";
const RECORD: &str = "/v2/domains/*/records/*";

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
fn settings(base_url: String) -> DigitalOceanConfig {
    let mut config = DigitalOceanConfig::default();
    config.base_url = base_url;
    config
}

fn credentials(token: &str) -> DigitalOceanCredentials {
    DigitalOceanCredentials::new(SecretString::from(token.to_owned()))
}

fn client_with(mock: &DigitalOceanMock, token: &str, ctx: &Context) -> DigitalOcean {
    DigitalOcean::new(settings(mock.base_url()), credentials(token), ctx).unwrap()
}

async fn setup() -> (DigitalOceanMock, DigitalOcean) {
    let mock = DigitalOceanMock::start(Seed::standard()).await;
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
fn writes(mock: &DigitalOceanMock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), RECORDS) + log.count(Some("DELETE"), RECORD)
}

/// The settings JSON of `from_json` for `mock`.
fn settings_json(mock: &DigitalOceanMock) -> String {
    serde_json::json!({ "base_url": mock.base_url() }).to_string()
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

assert_not_impl!(DigitalOcean: std::fmt::Display, serde::Serialize);
assert_not_impl!(DigitalOceanCredentials: std::fmt::Display, serde::Serialize);

/// What the echo's listings answer: the account, no record, a record with a foreign value, or a
/// record with the value `v1`.
#[derive(Clone, Copy)]
enum Existing {
    Nothing,
    Foreign,
    Ours,
    /// A CNAME at the name, for the in-place update of the record level.
    Cname,
}

/// A renderer that answers the listings like the API and every other request with `errors`.
fn listings_then(errors: Render, existing: Existing) -> Render {
    Arc::new(move |e: &Echoed| {
        if e.method != Method::GET {
            return errors(e);
        }
        let records = match existing {
            Existing::Nothing => serde_json::json!([]),
            Existing::Foreign => serde_json::json!([{
                "id": 1001, "type": "TXT", "name": "_acme-challenge", "data": "foreign", "ttl": 30
            }]),
            Existing::Ours => serde_json::json!([{
                "id": 1001, "type": "TXT", "name": "_acme-challenge", "data": "v1", "ttl": 30
            }]),
            Existing::Cname => serde_json::json!([{
                "id": 1001, "type": "CNAME", "name": "_acme-challenge",
                "data": "old.example.net.", "ttl": 30
            }]),
        };
        let count = records.as_array().map_or(0, Vec::len);
        let body = serde_json::json!({
            "domain_records": records, "links": {}, "meta": {"total": count}
        });
        (StatusCode::OK, axum::Json(body)).into_response()
    })
}

/// A renderer that answers the account like the API and every other request with `errors`.
fn account_then(errors: Render) -> Render {
    Arc::new(move |e: &Echoed| {
        if e.method == Method::GET && e.path.ends_with("/account") {
            let body = serde_json::json!({"account": {"status": "active"}});
            return (StatusCode::OK, axum::Json(body)).into_response();
        }
        errors(e)
    })
}

fn echo_client(echo: &EchoServer, ctx: &Context) -> DigitalOcean {
    let config = settings(echo.url("/v2"));
    DigitalOcean::new(config, credentials(CANARY_TOKEN), ctx).unwrap()
}

/// `check` and a write against an echo that quotes every request back: no canary in any error,
/// `ZoneCheck::detail` or `Debug`, and the write's error shows the redaction.
async fn echo_round(label: &str, client: &DigitalOcean, write: Write) {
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
/// the account read, the domain read, the create and the delete.
#[tokio::test]
async fn digitalocean_secret_echo() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    for dialect in dialects() {
        // The account read is the echo.
        for status in [400, 401] {
            let label = format!("{} {:?} {status} account", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status));
            let client = echo_client(&echo, &ctx);
            echo_round(&label, &client, Write::Add).await;
            assert!(echo.api_requests() > 0, "{label}: the API was not reached");
        }
        // The account read is answered; the domain read is the echo.
        for status in [400, 401, 403] {
            let label = format!("{} {:?} {status} domain", dialect.name, dialect.spelling);
            echo.reset(
                dialect
                    .echo(status)
                    .render_under("/v2/account", account_then(dialect.render.clone())),
            );
            let client = echo_client(&echo, &ctx);
            let e = client.check(&[zone()]).await.unwrap_err();
            let text = format!("{e} | {e:?} | {client:?}");
            assert_clean(&label, &text, &[CANARY_TOKEN]);
            assert!(
                echo.log().count(Some("GET"), DOMAIN) > 0,
                "{label}: the domain read did not reach the echo"
            );
        }
        // The account and the listings answer normally, so the write itself reaches the echo:
        // a create (with and without a foreign record at the name) and a delete. The account
        // read must not get the echo's status: a 500 to that idempotent read is retried with
        // real back-off sleeps and adds seconds per dialect, without coverage (its echo is
        // covered by the first loop, the 5xx body by the create's 500).
        for (existing, write, statuses) in [
            (
                Existing::Nothing,
                Write::Add,
                [400, 401, 403, 422, 500].as_slice(),
            ),
            (
                Existing::Foreign,
                Write::Add,
                [400, 401, 403, 422, 500].as_slice(),
            ),
            (
                Existing::Ours,
                Write::Remove,
                [400, 401, 403, 422].as_slice(),
            ),
        ] {
            for &status in statuses {
                let label = format!("{} {:?} {status} {write:?}", dialect.name, dialect.spelling);
                echo.reset(
                    dialect
                        .echo(status)
                        .render_under("/v2/account", account_then(dialect.render.clone()))
                        .render_under(
                            "/v2/domains",
                            listings_then(dialect.render.clone(), existing),
                        ),
                );
                let client = echo_client(&echo, &ctx);
                echo_round(&label, &client, write).await;
                let (method, path) = match write {
                    Write::Add => ("POST", RECORDS),
                    Write::Remove => ("DELETE", RECORD),
                };
                assert!(
                    echo.log().count(Some(method), path) >= 1,
                    "{label}: the write did not reach the echo"
                );
            }
        }
    }
}

/// A `TRACE` capture over a success, repeated 401s, a 500 and a wrong token: the transport's
/// events are there, and no canary is.
#[tokio::test(flavor = "current_thread")]
async fn digitalocean_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.token = CANARY_TOKEN.into();
    let mock = DigitalOceanMock::start(seed).await;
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
            "digitalocean logs and errors",
            text,
            &[CANARY_TOKEN, CANARY_KEY],
        );
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request: another zone, a name that merely ends
/// with the zone's text, the zone's text inside another name, and a sibling zone.
#[tokio::test]
async fn digitalocean_name_outside_zone_sends_nothing() {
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

/// A value the client does not send (a backslash and an empty value, which the live API refuses,
/// and a control character, which it does not serve as stored) and a TTL outside the range are
/// refused before any request.
#[tokio::test]
async fn digitalocean_invalid_input_sends_nothing() {
    let (mock, client) = setup().await;
    for value in ["back\\slash", "", "line\nfeed", "tab\tbed"] {
        let e = add(&client, value).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value}: {e:?}");
        let e = remove(&client, value).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value}: {e:?}");
    }
    for ttl in [0, 10, 29] {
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
}

/// `Created`, `Appended` for a second value (the apex and the wildcard of one certificate share
/// a name), then `AlreadyPresent` without a write.
#[tokio::test]
async fn digitalocean_add_is_idempotent() {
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
async fn digitalocean_never_removes_foreign_value() {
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
async fn digitalocean_other_types_at_the_name_are_untouched() {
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

    // The listing is filtered by type on the provider's side; a client that did not check the
    // type itself would take this answer's A record for our value.
    mock.faults().push(Fault::on("GET", RECORDS).respond(
        200,
        r#"{"domain_records":[{"id":1,"type":"A","name":"_acme-challenge","data":"AAA","ttl":30}],"links":{},"meta":{"total":1}}"#,
    ));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

#[tokio::test]
async fn digitalocean_remove_last_value_deletes_rrset() {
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
async fn digitalocean_remove_is_idempotent() {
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
async fn digitalocean_remove_deletes_every_copy_of_the_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "TXT", "AAA", 30);
    control.insert_record("example.org", NAME, "TXT", "foreign", 30);
    control.insert_record("example.org", NAME, "TXT", "AAA", 30);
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
async fn digitalocean_concurrent_adds_are_serialized() {
    let mock = DigitalOceanMock::start(Seed::standard()).await;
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
async fn digitalocean_foreign_value_added_between_read_and_write_survives() {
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

/// The domain is deleted and created again between the read and the delete: the delete is
/// answered 404, and the removal never reports success for a value that is still published. A
/// record that is gone for another reason is a success.
#[tokio::test]
async fn digitalocean_delete_not_found_reads_again() {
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
async fn digitalocean_writes_are_sent_once() {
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
                hook.insert_record("example.org", NAME, "TXT", "AAA", 30);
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
        422,
        r#"{"id":"unprocessable_entity","message":"ttl is too low","request_id":"r"}"#,
    ));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(posts(), 5);
}

/// The delete of one record by its identifier is the one write that is repeated: a 502 is
/// retried, and a retry that finds the record gone is a success. A rate limit with a long wait
/// and a rejected token are not repeated.
#[tokio::test]
async fn digitalocean_delete_by_id_is_retried() {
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

/// The requests as the documentation and lego describe them: the token in `Authorization`, the
/// listing's filters, the create's four fields with the absolute name, the delete by identifier.
#[tokio::test]
async fn digitalocean_request_shapes() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    let log = mock.log();
    let list = log.matching(Some("GET"), RECORDS).pop().unwrap();
    assert_eq!(list.path, "/v2/domains/example.org/records");
    assert_eq!(
        list.query.as_deref(),
        Some("type=TXT&name=_acme-challenge.example.org&per_page=200&page=1")
    );
    assert_eq!(list.header("authorization"), Some("Bearer test-only-token"));
    let post = log.matching(Some("POST"), RECORDS).pop().unwrap();
    assert_eq!(post.path, "/v2/domains/example.org/records");
    assert_eq!(post.header("authorization"), Some("Bearer test-only-token"));
    assert_eq!(
        post.body_json().unwrap(),
        serde_json::json!({
            "type": "TXT", "name": "_acme-challenge.example.org.", "data": "AAA", "ttl": 30
        })
    );
    let id = mock.control().records()[0].id;
    remove(&client, "AAA").await.unwrap();
    let delete = log.matching(Some("DELETE"), RECORD).pop().unwrap();
    assert_eq!(delete.path, format!("/v2/domains/example.org/records/{id}"));
    assert!(delete.body.is_empty());
}

/// The apex is written with the zone's own name and read back whatever the form of the name in
/// the answer: relative with `@`, or absolute.
#[tokio::test]
async fn digitalocean_names_in_either_form() {
    for form in [NameForm::Relative, NameForm::Absolute] {
        let (mock, client) = setup().await;
        mock.control().set_name_form(form);
        for (owner, stored) in [(zone(), "@"), (name(), "_acme-challenge")] {
            let add = |value: &'static str| {
                let (client, owner) = (&client, owner.clone());
                async move {
                    client
                        .add_txt_value(&zone(), &owner, &txt(value), None)
                        .await
                        .unwrap()
                }
            };
            assert_eq!(add("AAA").await, AddOutcome::Created, "{form:?} {owner}");
            assert_eq!(
                add("AAA").await,
                AddOutcome::AlreadyPresent,
                "{form:?} {owner}"
            );
            assert_eq!(add("BBB").await, AddOutcome::Appended, "{form:?} {owner}");
            assert!(
                mock.control()
                    .records()
                    .iter()
                    .any(|r| r.name == stored && r.data == "AAA"),
                "{form:?} {owner}: {:?}",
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
        assert_eq!(mock.control().records().len(), 2);
    }
}

/// A listing filter that matches by substring returns neighbors (`x.<name>`, `<name>.x`): they
/// are skipped, so a value of a neighbor is neither taken for ours nor removed.
#[tokio::test]
async fn digitalocean_exact_name_match_ignores_noisy_filter() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_loose_filter(true);
    control.insert_record(
        "example.org",
        "x._acme-challenge.example.org",
        "TXT",
        "AAA",
        30,
    );
    control.insert_record(
        "example.org",
        "_acme-challenge.example.org.sub",
        "TXT",
        "AAA",
        30,
    );
    // A relative name that looks absolute is a different name.
    control.insert_record(
        "example.org",
        "_acme-challenge.example.org.example.org",
        "TXT",
        "AAA",
        30,
    );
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
async fn digitalocean_ttl_policy() {
    let mock = DigitalOceanMock::start(Seed::standard()).await;
    let mut config = settings(mock.base_url());
    config.ttl = RrsetTtl::from_secs(77).unwrap();
    let client = DigitalOcean::new(config, credentials(TOKEN), &context()).unwrap();
    let ttl = |name: &str| mock.control().txt_records(name)[0].ttl;
    let other = dn("a.example.org");
    let third = dn("b.example.org");
    client
        .add_txt_value(&zone(), &other, &txt("v"), None)
        .await
        .unwrap();
    assert_eq!(ttl("a.example.org"), 77);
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
        .find(|r| r.data == "ours")
        .unwrap();
    assert_eq!(ours.ttl, 600);
}

/// A set whose TTL the API does not state reads with no TTL; a value added to it gets the
/// configured `ttl`, as a record added at the record level does, since this provider has no
/// "no explicit TTL" in the model (`provider_default_ttl` is `Absent`, design section 3.6).
#[tokio::test]
async fn digitalocean_unreported_ttl_takes_the_setting() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("GET", RECORDS).respond(
        200,
        r#"{"domain_records":[{"id":1,"type":"TXT","name":"_acme-challenge","data":"foreign","ttl":null}],"links":{},"meta":{"total":1}}"#,
    ));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);
    let post = mock.log().matching(Some("POST"), RECORDS).pop().unwrap();
    let configured = DigitalOceanConfig::default()
        .ttl
        .explicit()
        .map(|ttl| u64::from(ttl.as_secs()))
        .unwrap();
    assert_eq!(
        post.body_json().unwrap().get("ttl"),
        Some(&serde_json::json!(configured))
    );
}

/// At the record level, an rrset whose TTL the API does not state reads with no TTL; a record
/// added to it without a requested TTL gets the configured `ttl`, since this provider has no
/// "no explicit TTL" in the model (`provider_default_ttl` is false, design section 3.6).
#[tokio::test]
async fn digitalocean_record_level_unreported_ttl_takes_the_setting() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("GET", RECORDS).respond(
        200,
        r#"{"domain_records":[{"id":1,"type":"A","name":"www","data":"192.0.2.1","ttl":null}],"links":{},"meta":{"total":1}}"#,
    ));
    let wanted = rr(
        "www.example.org",
        RecordType::A,
        None,
        &["192.0.2.1", "192.0.2.2"],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let post = mock.log().matching(Some("POST"), RECORDS).pop().unwrap();
    let configured = DigitalOceanConfig::default()
        .ttl
        .explicit()
        .map(|ttl| u64::from(ttl.as_secs()))
        .unwrap();
    assert_eq!(
        post.body_json().unwrap().get("ttl"),
        Some(&serde_json::json!(configured))
    );
}

// ---- Listings ----------------------------------------------------------------------------------

/// Pages are fetched by number until the last one; the `next` link, which points at a foreign
/// host, is never requested. A value on the last page is found.
#[tokio::test]
async fn digitalocean_listing_pages_by_number() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_page_cap(1);
    control.insert_record("example.org", NAME, "TXT", "foreign-1", 30);
    control.insert_record("example.org", NAME, "TXT", "foreign-2", 30);
    control.insert_record("example.org", NAME, "TXT", "AAA", 30);
    control.insert_record("example.org", "other.example.org", "TXT", "AAA", 30);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    let gets = mock.log().matching(Some("GET"), RECORDS);
    let pages: Vec<_> = gets
        .iter()
        .map(|r| r.query.clone().unwrap())
        .map(|q| q.rsplit("page=").next().unwrap().to_owned())
        .collect();
    assert_eq!(pages, ["1", "2", "3"]);
    assert!(
        gets.iter()
            .all(|r| r.path == "/v2/domains/example.org/records")
    );
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.txt_values(NAME), ["foreign-1", "foreign-2"]);
}

/// A listing that stops short of the total it states, lacks the total or the list, or has an
/// empty page before its end is an error, never a shorter result; nothing is written after it.
#[tokio::test]
async fn digitalocean_truncated_listing_is_protocol() {
    let (mock, client) = setup().await;
    let record = r#"{"id":1,"type":"TXT","name":"_acme-challenge","data":"foreign","ttl":30}"#;
    for body in [
        // Ends before the total.
        format!(r#"{{"domain_records":[{record}],"links":{{"pages":{{}}}},"meta":{{"total":3}}}}"#),
        // No total.
        format!(r#"{{"domain_records":[{record}],"links":{{}}}}"#),
        format!(r#"{{"domain_records":[{record}],"links":{{}},"meta":{{}}}}"#),
        // No list.
        r#"{"links":{},"meta":{"total":0}}"#.to_owned(),
        r#"{"domain_records":null,"links":{},"meta":{"total":0}}"#.to_owned(),
        // An empty page with a next link.
        r#"{"domain_records":[],"links":{"pages":{"next":"https://x.invalid/?page=2"}},"meta":{"total":1}}"#
            .to_owned(),
        // Not JSON.
        "<html>oops</html>".to_owned(),
    ] {
        mock.faults()
            .push(Fault::on("GET", RECORDS).respond(200, body.clone()));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
        mock.faults()
            .push(Fault::on("GET", RECORDS).respond(200, body.clone()));
        let e = remove(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);
    let zones = r#"{"domains":[{"name":"example.org"}],"links":{},"meta":{"total":3}}"#;
    mock.faults()
        .push(Fault::on("GET", DOMAINS).respond(200, zones));
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

#[tokio::test]
async fn digitalocean_list_zones_pages_by_number() {
    let (mock, client) = setup().await;
    mock.control().insert_domain("other.test");
    mock.control().insert_domain("third.test");
    mock.control().set_page_cap(1);
    let zones = client.list_zones().await.unwrap();
    let names: Vec<_> = zones
        .iter()
        .map(|z| z.name.without_dot().to_owned())
        .collect();
    assert_eq!(names, ["example.org", "other.test", "third.test"]);
    assert_eq!(mock.log().count(Some("GET"), DOMAINS), 3);
}

// ---- check -------------------------------------------------------------------------------------

/// `check` reads the account on every call, so a token revoked in between is noticed, and looks
/// every zone up afresh.
#[tokio::test]
async fn digitalocean_check_exercises_the_credentials() {
    let (mock, client) = setup().await;
    let report = client.check(&[zone(), dn("missing.test")]).await.unwrap();
    assert!(report.credentials_verified);
    assert!(report.zones[0].found && report.zones[0].detail.is_none());
    assert!(!report.zones[1].found);
    client.check(&[]).await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), ACCOUNT), 2);
    assert_eq!(mock.log().count(Some("GET"), DOMAIN), 2);

    // The account read is refused: the credentials are not accepted, and no zone is asked for.
    mock.faults().push(Fault::on("GET", ACCOUNT).status(401));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    mock.faults().push(Fault::on("GET", ACCOUNT).status(403));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    // Another refusal of the account read is the provider's refusal with its message, not an
    // answer in an unexpected form.
    mock.faults().push(Fault::on("GET", ACCOUNT).respond(
        400,
        r#"{"id":"bad_request","message":"refused","request_id":"r"}"#,
    ));
    let e = client.check(&[zone()]).await.unwrap_err();
    match &e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(*status, Some(400));
            assert_eq!(detail.as_str(), "bad_request: refused");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(mock.log().count(Some("GET"), DOMAIN), 2);
    // The same for the domain read.
    mock.faults().push(Fault::on("GET", DOMAIN).respond(
        400,
        r#"{"id":"bad_request","message":"refused","request_id":"r"}"#,
    ));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), DOMAIN), 3);

    // An answer about another domain is not taken for the one asked for.
    mock.faults().push(Fault::on("GET", DOMAIN).respond(
        200,
        r#"{"domain":{"name":"other.example","ttl":1800,"zone_file":null}}"#,
    ));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");

    let wrong = client_with(&mock, "wrong-token", &context());
    let e = wrong.check(&[]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert!(!format!("{e} {e:?} {wrong:?}").contains("wrong-token"));
}

// ---- Errors ------------------------------------------------------------------------------------

#[tokio::test]
async fn digitalocean_zone_not_found() {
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
async fn digitalocean_rate_limit() {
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

/// The refusal the live API gave on 2026-12-06 after a burst (`429`, `retry-after: 38`, the
/// `ratelimit-*` headers and the JSON body): 38 s is longer than the transport waits inside a
/// call, so the read ends at once with `RateLimited` and that wait, nothing was written, and the
/// accepted answers of the mock carry the `ratelimit-*` headers the API sends.
#[tokio::test]
async fn digitalocean_the_observed_rate_refusal_is_rate_limited() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(zonewright_mock::digitalocean::rate_refusal(
            "GET", RECORDS, 38,
        ));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), Some(Duration::from_secs(38)));
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 1);
    assert_eq!(mock.log().count(Some("POST"), RECORDS), 0);
    // An accepted answer carries the headers.
    let head = raw_head(&mock.base_url(), "/account", TOKEN).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(head.contains("ratelimit-limit: 5000"), "{head}");
    assert!(head.contains("ratelimit-remaining: "), "{head}");
    assert!(head.contains("ratelimit-reset: "), "{head}");
}

/// The status line and headers of a `GET` of `path` below `base` (an `http://127.0.0.1:<port>`
/// URL with a path), sent by hand with the bearer `token`, header names in lower case.
async fn raw_head(base: &str, path: &str, token: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rest = base.strip_prefix("http://").unwrap();
    let (host, prefix) = rest.split_once('/').unwrap();
    let mut stream = tokio::net::TcpStream::connect(host).await.unwrap();
    let request = format!(
        "GET /{prefix}{path} HTTP/1.1\r\nhost: {host}\r\nauthorization: Bearer {token}\r\n\
         connection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.unwrap();
    let answer = String::from_utf8_lossy(&answer).to_lowercase();
    answer
        .split("\r\n\r\n")
        .next()
        .unwrap()
        .replace("http/1.1", "HTTP/1.1")
}

/// A 5xx on a read is retried; three in a row are `Transient`, which is retryable.
#[tokio::test]
async fn digitalocean_server_errors_are_retried_then_transient() {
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
async fn digitalocean_refusals_are_rejected() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", RECORDS).respond(
        422,
        r#"{"id":"unprocessable_entity","message":"ttl is too low","request_id":"r"}"#,
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    match e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(status, Some(422));
            assert_eq!(detail.as_str(), "unprocessable_entity: ttl is too low");
        }
        other => panic!("{other:?}"),
    }
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(418, r#"{"id":"teapot","message":"no"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(204, ""));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    // An answer to a create without the record it created.
    mock.faults()
        .push(Fault::on("POST", RECORDS).respond(201, r#"{"domain_record":{}}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

/// A refusal carries the `id` of the error body as the provider code; the kind does not change.
#[tokio::test]
async fn digitalocean_refusal_carries_the_provider_code() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", RECORDS).respond(
        422,
        r#"{"id":"unprocessable_entity","message":"ttl is too low","request_id":"r"}"#,
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(
        e.provider_code().map(|c| c.as_str()),
        Some("unprocessable_entity")
    );
    mock.faults()
        .push(Fault::on("POST", RECORDS).respond(422, r#"{"message":"ttl is too low"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code(), None);
}

/// An `id` that echoes the token is not carried, and the token appears nowhere in the error. The
/// token fits the code's alphabet, so only the scrubber keeps it out.
#[tokio::test]
async fn digitalocean_provider_code_never_carries_a_credential() {
    let (mock, client) = setup().await;
    let body = serde_json::json!({ "id": TOKEN, "message": "refused" }).to_string();
    mock.faults()
        .push(Fault::on("POST", RECORDS).respond(422, body));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code(), None);
    let text = format!("{e} | {e:?}");
    assert!(!text.contains(TOKEN), "{text}");
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn digitalocean_from_json_builds_the_client() {
    let mock = DigitalOceanMock::start(Seed::standard()).await;
    let ctx = context();
    let client = AnyProvider::from_json(
        ProviderId::DigitalOcean,
        &settings_json(&mock),
        &SecretString::from(format!("{{\"api_token\": \"{TOKEN}\", \"other\": 1}}")),
        &ctx,
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::DigitalOcean);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

/// The smallest configuration the shared test support uses to build a client without a request.
#[test]
fn digitalocean_minimal_configuration_builds() {
    let client = AnyProvider::from_json(
        ProviderId::DigitalOcean,
        r#"{"base_url":"http://127.0.0.1:9/v2"}"#,
        &SecretString::from(r#"{"api_token":"test-only-token"}"#.to_owned()),
        &context(),
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::DigitalOcean);
    AnyProvider::from_json(
        ProviderId::DigitalOcean,
        "{}",
        &SecretString::from(r#"{"api_token":"test-only-token"}"#.to_owned()),
        &context(),
    )
    .unwrap_err();
}

/// A token pasted with surrounding whitespace is sent without it.
#[tokio::test]
async fn digitalocean_token_is_trimmed() {
    let mock = DigitalOceanMock::start(Seed::standard()).await;
    let client = client_with(&mock, &format!(" {TOKEN}\n"), &context());
    client.check(&[zone()]).await.unwrap();
}

/// Configuration errors are `Config`, name the key and never repeat a value.
#[test]
fn digitalocean_config_errors_name_no_value() {
    let ctx = context();
    let canary = "cfg-canary-91d2";
    let base = || serde_json::json!({ "base_url": "http://127.0.0.1:1/v2" });
    let with = |key: &str, value: serde_json::Value| {
        let mut settings = base();
        settings[key] = value;
        settings
    };
    let token = serde_json::json!({"api_token": "tk"}).to_string();
    let cases = [
        (with("ttl", serde_json::json!(10)), token.clone(), "ttl"),
        (with("ttl", serde_json::json!(29)), token.clone(), "ttl"),
        (
            with(canary, serde_json::json!(canary)),
            token.clone(),
            "unknown keys",
        ),
        (
            with("domain", serde_json::json!("x")),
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
            serde_json::json!({"api_token": 5, canary: canary}).to_string(),
            "api_token",
        ),
        (
            base(),
            serde_json::json!({"token": canary}).to_string(),
            "api_token",
        ),
        (
            base(),
            serde_json::json!({"api_token": ""}).to_string(),
            "api_token",
        ),
        (
            base(),
            serde_json::json!({"api_token": "  \n"}).to_string(),
            "api_token",
        ),
    ];
    for (settings, credentials, key) in cases {
        let e = AnyProvider::from_json(
            ProviderId::DigitalOcean,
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
    let e = DigitalOcean::new(
        DigitalOceanConfig::default(),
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
fn digitalocean_config_keys_match_metadata() {
    let meta = ProviderId::DigitalOcean.meta();
    let settings = serde_json::to_value(DigitalOceanConfig::default()).unwrap();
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
    assert_eq!(secret, ["api_token"]);
    for field in meta.fields.iter().filter(|f| f.default.is_some()) {
        let value = &settings[field.key];
        let text = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        assert_eq!(Some(text.as_str()), field.default, "{}", field.key);
    }
    // Defaults that work: the metadata's TTL is accepted.
    let caps = &meta.capabilities;
    assert!(caps.list_zones && caps.add_txt_value && caps.remove_txt_value);
    assert!(caps.list_rrsets && caps.get_rrset && caps.set_rrset && caps.delete_rrset);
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

/// Number of record write requests: creates, updates and deletes.
fn record_writes(mock: &DigitalOceanMock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), RECORDS)
        + log.count(Some("PATCH"), RECORD)
        + log.count(Some("DELETE"), RECORD)
}

/// The values of the records of `rtype` at `owner`, sorted.
fn stored(mock: &DigitalOceanMock, owner: &str, rtype: &str) -> Vec<String> {
    let mut values: Vec<String> = mock
        .control()
        .records_at(owner, rtype)
        .into_iter()
        .map(|r| r.data)
        .collect();
    values.sort();
    values
}

/// Every supported type through set, get and list with canonical equality: the apex, an IDN
/// name, a wildcard, a delegation, multi-value sets and a TXT value of a full character-string.
#[tokio::test]
async fn digitalocean_record_round_trips() {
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
            Some(300),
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
        rr("example.org", RecordType::TXT, None, &[&long, "\"v=1\""]),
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
        // A set without a TTL gets the configured default.
        let expected = set
            .clone()
            .with_ttl(set.ttl().or(Some(RrsetTtl::from_secs(30).unwrap())));
        let got = client
            .get_rrset(&zone(), set.name(), set.rtype())
            .await
            .unwrap();
        assert_eq!(got.as_ref(), Some(&expected), "{label}");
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
        let expected = set
            .clone()
            .with_ttl(set.ttl().or(Some(RrsetTtl::from_secs(30).unwrap())));
        assert!(listing.rrsets.contains(&expected), "{expected:?}");
    }

    // The fields the API stores: host names without the final dot (observed on 2026-12-06 and
    // 2026-12-08).
    let control = mock.control();
    let mx = control.records_at("example.org", "MX");
    assert!(
        mx.iter()
            .any(|r| r.data == "mail.example.org" && r.fields.priority == Some(10))
    );
    let srv = control.records_at("_sip._tcp.example.org", "SRV");
    assert!(srv.iter().any(|r| r.data == "sip.example.org"
        && r.fields.priority == Some(1)
        && r.fields.weight == Some(5)
        && r.fields.port == Some(5060)));
    // Sent with the final dot (the mock refuses it otherwise), kept without it, as observed.
    let caa = control.records_at("example.org", "CAA");
    assert!(caa.iter().any(|r| r.data == "letsencrypt.org"
        && r.fields.flags == Some(0)
        && r.fields.tag.as_deref() == Some("issue")));
    assert_eq!(
        stored(&mock, "www.example.org", "CNAME"),
        ["target.example.net"]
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
            .any(|r| r.rtype == "TXT" && r.data == "x".repeat(255))
    );

    // A host name stated without its trailing dot by another writer reads as the same value.
    control.insert_record_with(
        "example.org",
        "other.example.org",
        "MX",
        "Mail.Example.org",
        600,
        Fields {
            priority: Some(10),
            ..Fields::default()
        },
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
async fn digitalocean_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", "www.example.org", "A", "192.0.2.1", 600);
    let original = control.records();
    let www = "www.example.org";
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
/// alone updates the records in place; a delete removes every record and a repeat is
/// `NotPresent`.
#[tokio::test]
async fn digitalocean_set_any_replaces_and_delete_converges() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record("example.org", www, "A", "192.0.2.1", 600);
    control.insert_record("example.org", www, "A", "192.0.2.2", 600);
    let replaced = rr(www, RecordType::A, None, &["192.0.2.2", "192.0.2.3"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &replaced, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.2", "192.0.2.3"]);
    // The record that stays is not touched: one create, one delete, no update.
    let log = mock.log();
    assert_eq!(log.count(Some("POST"), RECORDS), 1);
    assert_eq!(log.count(Some("DELETE"), RECORD), 1);
    assert_eq!(log.count(Some("PATCH"), RECORD), 0);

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
    assert_eq!(mock.log().count(Some("PATCH"), RECORD), 2);
    assert!(control.records_at(www, "A").iter().all(|r| r.ttl == 900));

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

/// Refusals before any request: SOA is not writable as an rrset and the apex NS set only under
/// `Expect::Matches`, a type outside the
/// list is `UnsupportedRecordType` for every operation, a TTL below 30 and an
/// expectation about another name or type are `InvalidInput`, a name outside the zone is
/// `NameOutsideZone`.
#[tokio::test]
async fn digitalocean_record_refusals_send_nothing() {
    let (mock, client) = setup().await;
    let soa = rr(
        "example.org",
        RecordType::SOA,
        None,
        &["ns1.digitalocean.test. hostmaster.example.org. 1 10800 3600 604800 1800"],
    );
    let e = client
        .set_rrset(&zone(), &soa, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{e:?}");
    let e = client
        .delete_rrset(&zone(), &zone(), RecordType::SOA, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{e:?}");

    let apex_ns = rr("example.org", RecordType::NS, None, &["ns1.example.net."]);
    let e = client
        .set_rrset(&zone(), &apex_ns, Expect::Any)
        .await
        .unwrap_err();
    // Written since 0.5, under `Expect::Matches` only (design section 3.4).
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    let e = client
        .delete_rrset(&zone(), &zone(), RecordType::NS, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");

    let tlsa = rr(
        "_443._tcp.example.org",
        RecordType::TLSA,
        None,
        &["3 1 1 0a1b"],
    );
    let e = client
        .set_rrset(&zone(), &tlsa, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{e:?}");
    for rtype in [RecordType::TLSA, RecordType::PTR, RecordType::from_code(43)] {
        let e = client.get_rrset(&zone(), &name(), rtype).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{rtype}: {e:?}");
        let e = client
            .delete_rrset(&zone(), &name(), rtype, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{rtype}: {e:?}");
    }

    for ttl in [0, 29] {
        let set = rr("www.example.org", RecordType::A, Some(ttl), &["192.0.2.1"]);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{ttl}: {e:?}");
    }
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

    // The bounds themselves are accepted, and what the live API was observed to store on
    // 2026-12-06 above the bound the client had assumed before (86400).
    for ttl in [30, 86_401, 604_800, 2_147_483_647] {
        let set = rr("www.example.org", RecordType::A, Some(ttl), &["192.0.2.1"]);
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
        assert_eq!(
            mock.control().records_at("www.example.org", "A")[0].ttl,
            ttl
        );
    }
}

/// The forms the `served` probe of 2026-12-08 saw stored and served are written: CAA `issue`
/// and `issuewild` with `;` alone, sent as `;` without a final dot, and an SRV "no service",
/// sent with priority, weight and port 0 and the target `.`. Each reads back equal and is
/// unchanged on a repeat.
#[tokio::test]
async fn digitalocean_forms_observed_on_2026_12_08_are_written() {
    let (mock, client) = setup().await;
    for set in [
        rr(
            "caa.example.org",
            RecordType::CAA,
            Some(300),
            &["0 issue \";\"", "0 issuewild \";\""],
        ),
        rr(
            "_none._tcp.example.org",
            RecordType::SRV,
            Some(300),
            &["0 0 0 ."],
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
            .unwrap()
            .unwrap();
        assert_eq!(read, set);
        let before = record_writes(&mock);
        assert_eq!(
            client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged
        );
        assert_eq!(record_writes(&mock), before);
    }
    let posts: Vec<serde_json::Value> = mock
        .log()
        .matching(Some("POST"), RECORDS)
        .iter()
        .map(|e| e.body_json().unwrap())
        .collect();
    assert!(
        posts
            .iter()
            .any(|b| b["type"] == "CAA" && b["data"] == ";" && b["tag"] == "issuewild"),
        "{posts:?}"
    );
    assert!(
        posts.iter().any(|b| b["type"] == "SRV"
            && b["data"] == "."
            && b["priority"] == 0
            && b["weight"] == 0
            && b["port"] == 0),
        "{posts:?}"
    );
}

/// Values whose encoding at this API no source establishes are refused after the read and
/// nothing is written; the same value already at the provider is kept as it is.
#[tokio::test]
async fn digitalocean_values_without_an_encoding_are_refused() {
    let (mock, client) = setup().await;
    for set in [
        rr(
            "www.example.org",
            RecordType::TXT,
            None,
            &["\"back\\\\slash\""],
        ),
        rr("www.example.org", RecordType::TXT, None, &["\"\""]),
        rr("www.example.org", RecordType::TXT, None, &["\"tab\\009\""]),
        rr("www.example.org", RecordType::MX, None, &["0 ."]),
        rr("www.example.org", RecordType::SRV, None, &["1 0 5060 ."]),
        rr(
            "www.example.org",
            RecordType::CAA,
            None,
            &["0 issue \"ca.example.net; a=b\""],
        ),
        rr(
            "www.example.org",
            RecordType::CAA,
            None,
            &["0 contactemail \"a@example.org\""],
        ),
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

/// The listing reports every rrset of the zone, SOA and the apex NS set included, with the
/// smallest TTL of each; a type the model does not know, a name it cannot hold and two CNAME
/// records at one name are in `skipped`, an unparseable value is non-canonical data.
#[tokio::test]
async fn digitalocean_listing_reports_skipped_sets() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_zone_defaults("example.org");
    control.insert_record("example.org", "www.example.org", "A", "192.0.2.1", 600);
    control.insert_record("example.org", "www.example.org", "A", "192.0.2.2", 300);
    control.insert_record("example.org", "odd.example.org", "A", "not an address", 300);
    control.insert_record("example.org", "x.example.org", "WEIRD", "whatever", 300);
    control.insert_record(
        "example.org",
        "two.example.org",
        "CNAME",
        "a.example.net.",
        300,
    );
    control.insert_record(
        "example.org",
        "two.example.org",
        "CNAME",
        "b.example.net.",
        300,
    );
    control.insert_record("example.org", "bad name", "A", "192.0.2.9", 300);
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
    let ns = get("example.org", RecordType::NS).unwrap();
    assert_eq!(ns.records().len(), 3);
    assert_eq!(ns.records()[0].as_str(), "ns1.digitalocean.test.");
    let soa = get("example.org", RecordType::SOA).unwrap();
    assert!(!soa.records()[0].is_canonical());
    let odd = get("odd.example.org", RecordType::A).unwrap();
    assert!(!odd.records()[0].is_canonical());
    assert_eq!(odd.records()[0].as_str(), "not an address");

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

    // The listing reads every page by number.
    control.set_page_cap(2);
    let paged = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(paged.rrsets, listing.rrsets);
    let gets = mock.log().matching(Some("GET"), RECORDS);
    assert!(
        gets.iter()
            .all(|r| r.path == "/v2/domains/example.org/records")
    );
    assert!(
        gets.last()
            .unwrap()
            .query
            .as_deref()
            .unwrap()
            .ends_with("page=6")
    );
}

/// A listing or a read that stops short is an error, never a shorter result, and nothing is
/// written after a short read.
#[tokio::test]
async fn digitalocean_truncated_rrset_listing_is_protocol() {
    let (mock, client) = setup().await;
    let record = r#"{"id":1,"type":"A","name":"www","data":"192.0.2.1","ttl":30}"#;
    let body = format!(r#"{{"domain_records":[{record}],"links":{{}},"meta":{{"total":2}}}}"#);
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(200, body.clone()));
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(200, body.clone()));
    let e = client
        .get_rrset(&zone(), &dn("www.example.org"), RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    let set = rr("www.example.org", RecordType::A, None, &["192.0.2.2"]);
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(200, body.clone()));
    let e = client
        .set_rrset(&zone(), &set, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(200, body));
    let e = client
        .delete_rrset(&zone(), &dn("www.example.org"), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(record_writes(&mock), 0);
}

/// Records at other names and other types at the same name are untouched by every operation,
/// also when the provider's filters return them ("noisy" neighbors).
#[tokio::test]
async fn digitalocean_record_operations_touch_only_their_rrset() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_loose_filter(true);
    let www = "www.example.org";
    control.insert_record("example.org", www, "TXT", "foreign", 300);
    control.insert_record("example.org", www, "AAAA", "2001:db8::1", 300);
    control.insert_record("example.org", "x.www.example.org", "A", "192.0.2.1", 300);
    control.insert_record("example.org", "www.example.org.sub", "A", "192.0.2.1", 300);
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
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert_eq!(control.records(), others);
}

/// The read is filtered by type on the provider's side; an answer that holds another type at the
/// name anyway is not taken for the rrset: a delete of the A set leaves the AAAA record alone.
#[tokio::test]
async fn digitalocean_record_read_matches_the_type_itself() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let id = control.insert_record("example.org", "www.example.org", "AAAA", "2001:db8::1", 300);
    let body = format!(
        r#"{{"domain_records":[{{"id":{id},"type":"AAAA","name":"www","data":"2001:db8::1","ttl":300}}],"links":{{}},"meta":{{"total":1}}}}"#
    );
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(200, body.clone()));
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn("www.example.org"), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(200, body));
    assert_eq!(
        client
            .get_rrset(&zone(), &dn("www.example.org"), RecordType::A)
            .await
            .unwrap(),
        None
    );
    assert_eq!(record_writes(&mock), 0);
    assert_eq!(control.records_at("www.example.org", "AAAA").len(), 1);
}

/// A replacement creates the missing records before it deletes the surplus ones. A failure part
/// way leaves a superset of the old values, never a subset, and a repeat sends only the rest.
#[tokio::test]
async fn digitalocean_replacement_creates_before_it_deletes() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record("example.org", www, "A", "192.0.2.1", 300);
    control.insert_record("example.org", www, "A", "192.0.2.2", 300);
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
        .map(|r| r.method.to_string())
        .collect();
    assert_eq!(methods, ["POST", "DELETE", "DELETE"]);
}

/// The write requests the mock received since the log was cleared, as `METHOD id` (`POST` for
/// a create).
fn record_requests(mock: &DigitalOceanMock) -> Vec<String> {
    mock.log()
        .entries()
        .into_iter()
        .filter(|r| r.method != "GET")
        .map(|r| match r.path.rsplit_once("/records/") {
            Some((_, id)) => format!("{} {id}", r.method),
            None => r.method.to_string(),
        })
        .collect()
}

/// Several CNAME records at one name (a state the model cannot hold, which the API can show)
/// are repaired by a write instead of refused: the surplus records are deleted first, so the
/// number of published records only goes down, and the last one is changed in place. A record
/// that already holds the requested value is the one kept, and a second copy of it is surplus
/// too. A failure part way leaves fewer records, never more, and the repeat converges. A delete
/// removes them all; an expectation they cannot meet fails before any write.
#[tokio::test]
async fn digitalocean_surplus_cname_records_are_repaired() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let target = |t: &str| rr(www, RecordType::CNAME, None, &[t]);
    let two = |a: &str, b: &str| {
        for record in control.records_at(www, "CNAME") {
            control.delete_record(record.id);
        }
        let first = control.insert_record("example.org", www, "CNAME", a, 300);
        let second = control.insert_record("example.org", www, "CNAME", b, 300);
        mock.log().clear();
        (first, second)
    };

    // The read and the listing do not take them for an rrset.
    two("a.example.net.", "b.example.net.");
    let e = client
        .get_rrset(&zone(), &dn(www), RecordType::CNAME)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");

    // Neither expectation that names a set is met; nothing is written.
    for expect in [
        Expect::Absent,
        Expect::Matches(&target("a.example.net.")),
        Expect::Matches(&target("b.example.net.")),
    ] {
        let e = client
            .set_rrset(&zone(), &target("c.example.net."), expect)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
        if matches!(expect, Expect::Absent) {
            // Not an expectation of a delete.
            continue;
        }
        let e = client
            .delete_rrset(&zone(), &dn(www), RecordType::CNAME, expect)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    }
    assert_eq!(record_requests(&mock), Vec::<String>::new());

    // A new value: the first record is deleted, then the last one is changed in place.
    let (first, second) = two("a.example.net.", "b.example.net.");
    assert_eq!(
        client
            .set_rrset(&zone(), &target("c.example.net."), Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        record_requests(&mock),
        [format!("DELETE {first}"), format!("PATCH {second}")]
    );
    let records = control.records_at(www, "CNAME");
    assert_eq!(records.len(), 1);
    assert_eq!(
        (records[0].id, records[0].data.as_str()),
        (second, "c.example.net")
    );

    // A value one of them holds: that record stays, the other one goes.
    for (a, b) in [
        ("a.example.net.", "c.example.net."),
        ("c.example.net.", "a.example.net."),
    ] {
        let (first, second) = two(a, b);
        let (kept, surplus) = if a == "c.example.net." {
            (first, second)
        } else {
            (second, first)
        };
        assert_eq!(
            client
                .set_rrset(&zone(), &target("c.example.net."), Expect::Any)
                .await
                .unwrap(),
            SetOutcome::Replaced
        );
        assert_eq!(record_requests(&mock), [format!("DELETE {surplus}")]);
        let records = control.records_at(www, "CNAME");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].id, kept);
    }

    // Two copies of the requested value: the second is surplus.
    let (first, second) = two("c.example.net.", "c.example.net.");
    assert_eq!(
        client
            .set_rrset(&zone(), &target("c.example.net."), Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(record_requests(&mock), [format!("DELETE {second}")]);
    assert_eq!(control.records_at(www, "CNAME")[0].id, first);

    // The update after the delete fails: one old record is left, never two new ones; the
    // repeat changes it in place.
    let (_, second) = two("a.example.net.", "b.example.net.");
    mock.faults().push(Fault::on("PATCH", RECORD).status(502));
    let e = client
        .set_rrset(&zone(), &target("c.example.net."), Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(stored(&mock, www, "CNAME"), ["b.example.net."]);
    assert_eq!(
        client
            .set_rrset(&zone(), &target("c.example.net."), Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let records = control.records_at(www, "CNAME");
    assert_eq!(records.len(), 1);
    assert_eq!(
        (records[0].id, records[0].data.as_str()),
        (second, "c.example.net")
    );

    // A delete removes every one of them.
    let (first, second) = two("a.example.net.", "b.example.net.");
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::CNAME, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert_eq!(
        record_requests(&mock),
        [format!("DELETE {first}"), format!("DELETE {second}")]
    );
    assert!(control.records_at(www, "CNAME").is_empty());
}

/// A CNAME is replaced in place by one update, never by a second record next to the first; a
/// record that went away before the update is `Conflict`, and the repeat creates it.
#[tokio::test]
async fn digitalocean_cname_is_replaced_in_place() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let id = control.insert_record("example.org", www, "CNAME", "old.example.net.", 300);
    let new = rr(www, RecordType::CNAME, None, &["new.example.net."]);
    assert_eq!(
        client.set_rrset(&zone(), &new, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    let records = control.records_at(www, "CNAME");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].id, id);
    assert_eq!(records[0].data, "new.example.net");
    assert_eq!(records[0].ttl, 300);
    let patch = mock.log().matching(Some("PATCH"), RECORD).pop().unwrap();
    assert_eq!(patch.path, format!("/v2/domains/example.org/records/{id}"));
    assert_eq!(
        patch.body_json().unwrap(),
        serde_json::json!({"type": "CNAME", "data": "new.example.net."})
    );
    assert_eq!(mock.log().count(Some("POST"), RECORDS), 0);
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 0);

    let hook = control.clone();
    mock.faults()
        .push(Fault::on("PATCH", RECORD).run(move || hook.delete_record(id)));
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

/// Per-record TTLs (design section 3.6): a set whose records disagree reads with the smallest;
/// a value added without a TTL gets it and the others keep theirs; a requested TTL is set on
/// every record that lacks it; a delete of a record already gone counts as done.
#[tokio::test]
async fn digitalocean_record_ttls() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record("example.org", www, "A", "192.0.2.1", 600);
    control.insert_record("example.org", www, "A", "192.0.2.2", 300);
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
    let ttls = |control: &zonewright_mock::digitalocean::Control| {
        let mut t: Vec<(String, u32)> = control
            .records_at(www, "A")
            .into_iter()
            .map(|r| (r.data, r.ttl))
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

    // A requested TTL: one update, for the record that lacks it.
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
    let patches = mock.log().matching(Some("PATCH"), RECORD);
    assert_eq!(patches.len(), 1);
    assert_eq!(
        patches[0].body_json().unwrap(),
        serde_json::json!({"type": "A", "ttl": 300})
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
async fn digitalocean_record_delete_not_found_reads_again() {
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

/// Two clients sharing a `Context` write one name at once, the first create delayed: the
/// second reads after the first wrote, so its `Expect::Absent` fails.
#[tokio::test]
async fn digitalocean_concurrent_record_writes_are_serialized() {
    let mock = DigitalOceanMock::start(Seed::standard()).await;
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

/// Creates and updates are sent once whatever the answer (502, 429, 401, 422); the delete of one
/// record by its identifier is repeated after a 502 only. Each error says whether the zone may
/// have changed (`Error::maybe_applied`): a 502 to a request that was sent may have been applied;
/// a rate limit, a refused token and a `422` refusal say that nothing was.
#[tokio::test]
async fn digitalocean_record_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let set = rr(www, RecordType::A, None, &["192.0.2.1"]);
    let refused =
        || r#"{"id":"unprocessable_entity","message":"Data needs to be refused"}"#.to_owned();
    for (fault, kind, applied) in [
        (
            Fault::on("POST", RECORDS).status(502),
            ErrorKind::Transient,
            true,
        ),
        (
            Fault::on("POST", RECORDS).rate_limited("1"),
            ErrorKind::RateLimited,
            false,
        ),
        (
            Fault::on("POST", RECORDS).status(401),
            ErrorKind::Auth,
            false,
        ),
        (
            Fault::on("POST", RECORDS).respond(422, refused()),
            ErrorKind::Rejected,
            false,
        ),
    ] {
        mock.log().clear();
        mock.faults().push(fault);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(e.maybe_applied(), applied, "{e:?}");
        assert_eq!(mock.log().count(Some("POST"), RECORDS), 1);
        assert!(control.records().is_empty());
    }
    client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
    let retuned = set
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(600).unwrap()));
    for (fault, kind, applied) in [
        (
            Fault::on("PATCH", RECORD).status(502),
            ErrorKind::Transient,
            true,
        ),
        (
            Fault::on("PATCH", RECORD).rate_limited("1"),
            ErrorKind::RateLimited,
            false,
        ),
        (
            Fault::on("PATCH", RECORD).status(401),
            ErrorKind::Auth,
            false,
        ),
        (
            Fault::on("PATCH", RECORD).respond(422, refused()),
            ErrorKind::Rejected,
            false,
        ),
    ] {
        mock.log().clear();
        mock.faults().push(fault);
        let e = client
            .set_rrset(&zone(), &retuned, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(e.maybe_applied(), applied, "{e:?}");
        assert_eq!(mock.log().count(Some("PATCH"), RECORD), 1);
    }
    for (fault, kind) in [
        (
            Fault::on("DELETE", RECORD).rate_limited("120"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("DELETE", RECORD).status(401), ErrorKind::Auth),
        (
            Fault::on("DELETE", RECORD).respond(422, refused()),
            ErrorKind::Rejected,
        ),
    ] {
        mock.log().clear();
        mock.faults().push(fault);
        let e = client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert!(!e.maybe_applied(), "{e:?}");
        assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1);
    }
    // A delete that fails after every attempt with a 502 may have been applied.
    mock.log().clear();
    mock.faults()
        .push(Fault::on("DELETE", RECORD).always().status(502));
    let e = client
        .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert!(mock.log().count(Some("DELETE"), RECORD) > 1);
    mock.faults().clear();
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

/// The record-level requests as the sources describe them: the read filtered by type and the
/// name without its trailing dot, the create with the type's fields and the absolute name.
#[tokio::test]
async fn digitalocean_record_request_shapes() {
    let (mock, client) = setup().await;
    let mx = rr(
        "example.org",
        RecordType::MX,
        None,
        &["10 mail.example.org."],
    );
    client
        .set_rrset(&zone(), &mx, Expect::Absent)
        .await
        .unwrap();
    let log = mock.log();
    let get = log.matching(Some("GET"), RECORDS).pop().unwrap();
    assert_eq!(
        get.query.as_deref(),
        Some("type=MX&name=example.org&per_page=200&page=1")
    );
    let post = log.matching(Some("POST"), RECORDS).pop().unwrap();
    assert_eq!(
        post.body_json().unwrap(),
        serde_json::json!({
            "type": "MX", "name": "example.org.", "data": "mail.example.org.", "priority": 10,
            "ttl": 30
        })
    );
    let caa = rr(
        "example.org",
        RecordType::CAA,
        Some(3600),
        &["0 issue \"ca.example.net\""],
    );
    client
        .set_rrset(&zone(), &caa, Expect::Absent)
        .await
        .unwrap();
    let post = mock.log().matching(Some("POST"), RECORDS).pop().unwrap();
    assert_eq!(
        post.body_json().unwrap(),
        serde_json::json!({
            "type": "CAA", "name": "example.org.", "data": "ca.example.net.", "flags": 0,
            "tag": "issue", "ttl": 3600
        })
    );
    let srv = rr(
        "_sip._udp.example.org",
        RecordType::SRV,
        None,
        &["1 2 3 sip.example.org."],
    );
    client
        .set_rrset(&zone(), &srv, Expect::Absent)
        .await
        .unwrap();
    let post = mock.log().matching(Some("POST"), RECORDS).pop().unwrap();
    assert_eq!(
        post.body_json().unwrap(),
        serde_json::json!({
            "type": "SRV", "name": "_sip._udp.example.org.", "data": "sip.example.org.",
            "priority": 1, "weight": 2, "port": 3, "ttl": 30
        })
    );
    mock.log().clear();
    client.list_rrsets(&zone()).await.unwrap();
    let list = mock.log().matching(Some("GET"), RECORDS).pop().unwrap();
    assert_eq!(list.query.as_deref(), Some("per_page=200&page=1"));
}

/// What the echo answers for each record-level request kind.
#[derive(Clone, Copy, Debug)]
enum RecordWrite {
    /// A create: no record at the name.
    Create,
    /// An update in place: a CNAME at the name.
    Update,
    /// A delete: a TXT record at the name.
    Delete,
    /// The zone listing itself is the echo.
    List,
}

/// The record-level requests against an echo, for every dialect: the create, the update, the
/// delete and the zone listing. No canary in any error or `Debug`, and the error shows the
/// redaction.
#[tokio::test]
async fn digitalocean_secret_echo_record_level() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    for dialect in dialects() {
        for (kind, statuses) in [
            (RecordWrite::Create, [400, 401, 403, 422, 500].as_slice()),
            (RecordWrite::Update, [400, 401, 403, 422, 500].as_slice()),
            // A 5xx to these idempotent requests is retried with real back-off sleeps; the 5xx
            // body is covered by the create and the update.
            (RecordWrite::Delete, [400, 401, 403, 422].as_slice()),
            (RecordWrite::List, [400, 401, 403].as_slice()),
        ] {
            for &status in statuses {
                let label = format!("{} {:?} {status} {kind:?}", dialect.name, dialect.spelling);
                let existing = match kind {
                    RecordWrite::Create | RecordWrite::List => Existing::Nothing,
                    RecordWrite::Update => Existing::Cname,
                    RecordWrite::Delete => Existing::Ours,
                };
                let mut config = dialect
                    .echo(status)
                    .render_under("/v2/account", account_then(dialect.render.clone()));
                if !matches!(kind, RecordWrite::List) {
                    config = config.render_under(
                        "/v2/domains",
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
                    RecordWrite::Update => ("PATCH", RECORD),
                    RecordWrite::Delete => ("DELETE", RECORD),
                    RecordWrite::List => ("GET", RECORDS),
                };
                assert!(
                    echo.log().count(Some(method), path) >= 1,
                    "{label}: the request did not reach the echo"
                );
            }
        }
    }
}

// ---- SOA (design section 3.10) ------------------------------------------------------------------

/// The domain path, for the request log and faults.
const EXAMPLE_DOMAIN: &str = "/v2/domains/example.org";

/// The mock with the domain as the provider creates one (the SOA record and the three apex NS
/// records), and the client.
async fn apex_setup() -> (DigitalOceanMock, DigitalOcean) {
    let (mock, client) = setup().await;
    mock.control().insert_zone_defaults("example.org");
    mock.log().clear();
    (mock, client)
}

fn secs(n: u32) -> Option<RrsetTtl> {
    Some(RrsetTtl::from_secs(n).unwrap())
}

/// The SOA record of the mock's domain: (`ttl`, `data`).
fn soa_record(mock: &DigitalOceanMock) -> (u32, String) {
    let soa = mock.control().records_at("example.org", "SOA").remove(0);
    (soa.ttl, soa.data)
}

/// `get_soa`: the SOA record's TTL, MNAME, RNAME and the four times from the zone file, no
/// serial (the servers serve 0, observed on 2026-12-09); one read of the SOA record and one of
/// the domain. A zone file without an SOA line reports the TTL alone; a domain without an SOA
/// record is `Protocol`; a missing domain is `ZoneNotFound`.
#[tokio::test]
async fn digitalocean_get_soa() {
    let (mock, client) = apex_setup().await;
    let read = client.get_soa(&zone()).await.unwrap();
    assert_eq!(
        read,
        SoaFields {
            mname: Some(TargetName::parse("ns1.digitalocean.test.").unwrap()),
            rname: Some(TargetName::parse("hostmaster.example.org.").unwrap()),
            serial: None,
            refresh: Some(10800),
            retry: Some(3600),
            expire: Some(604_800),
            minimum: Some(1800),
            ttl: secs(1800),
        }
    );
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 1);
    assert_eq!(mock.log().count(Some("GET"), EXAMPLE_DOMAIN), 1);
    assert_eq!(mock.log().len(), 2);

    mock.faults().push(Fault::on("GET", EXAMPLE_DOMAIN).respond(
        200,
        r#"{"domain":{"name":"example.org","ttl":1800,"zone_file":""}}"#,
    ));
    assert_eq!(
        client.get_soa(&zone()).await.unwrap(),
        SoaFields {
            ttl: secs(1800),
            ..SoaFields::default()
        }
    );

    let e = client.get_soa(&dn("missing.example")).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");
    let (mock, client) = setup().await;
    let e = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    drop(mock);
}

/// MINIMUM and the TTL together: one `PATCH` of the SOA record with the type and the `ttl`
/// alone, read back as both, the zone file's `$TTL` too; nothing else moves; a repeat is
/// `Unchanged` with the two reads and no write.
#[tokio::test]
async fn digitalocean_update_soa_fields() {
    let (mock, client) = apex_setup().await;
    for value in [3600, 300, 7200] {
        let read = client.get_soa(&zone()).await.unwrap();
        let update = SoaFields {
            minimum: Some(value),
            ttl: secs(value),
            ..SoaFields::default()
        };
        mock.log().clear();
        assert_eq!(
            client.update_soa(&zone(), &update).await.unwrap(),
            SetOutcome::Replaced,
            "{value}"
        );
        let patches = mock.log().matching(Some("PATCH"), RECORD);
        assert_eq!(patches.len(), 1, "{value}");
        assert_eq!(
            patches[0].body_json().unwrap(),
            serde_json::json!({"type": "SOA", "ttl": value})
        );
        assert_eq!(record_writes(&mock), 1);
        let after = client.get_soa(&zone()).await.unwrap();
        assert_eq!(
            after,
            SoaFields {
                minimum: Some(value),
                ttl: secs(value),
                ..read
            },
            "{value}"
        );
        assert_eq!(soa_record(&mock), (value, value.to_string()));
        mock.log().clear();
        assert_eq!(
            client.update_soa(&zone(), &update).await.unwrap(),
            SetOutcome::Unchanged
        );
        assert_eq!(record_writes(&mock), 0);
    }
}

/// Refused before any request: every field but MINIMUM and the TTL (not offered); one of the
/// two alone, the two with different values, a value below 300 (observed refused on
/// 2026-12-09), an empty update. A refusal of the write is `Rejected` with the provider's
/// message; a write whose answer is lost says `maybe_applied` and is sent once.
#[tokio::test]
async fn digitalocean_update_soa_refusals() {
    let (mock, client) = apex_setup().await;
    for field in [
        SoaField::Mname,
        SoaField::Rname,
        SoaField::Serial,
        SoaField::Refresh,
        SoaField::Retry,
        SoaField::Expire,
    ] {
        let mut update = SoaFields::default();
        match field {
            SoaField::Mname => update.mname = TargetName::parse("ns.example.net.").ok(),
            SoaField::Rname => update.rname = TargetName::parse("h.example.net.").ok(),
            SoaField::Serial => update.serial = Some(1),
            SoaField::Refresh => update.refresh = Some(3600),
            SoaField::Retry => update.retry = Some(3600),
            _ => update.expire = Some(3600),
        }
        let e = client.update_soa(&zone(), &update).await.unwrap_err();
        assert_eq!(
            e.unsupported_part(),
            Some(zonewright::OperationPart::SoaField(field)),
            "{e:?}"
        );
    }
    for update in [
        SoaFields::default(),
        SoaFields {
            minimum: Some(3600),
            ..SoaFields::default()
        },
        SoaFields {
            ttl: secs(3600),
            ..SoaFields::default()
        },
        SoaFields {
            minimum: Some(3600),
            ttl: secs(7200),
            ..SoaFields::default()
        },
        SoaFields {
            minimum: Some(299),
            ttl: secs(299),
            ..SoaFields::default()
        },
        SoaFields {
            minimum: Some(3600),
            ttl: Some(RrsetTtl::ProviderDefault),
            ..SoaFields::default()
        },
    ] {
        let e = client.update_soa(&zone(), &update).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{update:?}: {e:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());

    let update = SoaFields {
        minimum: Some(3600),
        ttl: secs(3600),
        ..SoaFields::default()
    };
    mock.faults().push(Fault::on("PATCH", RECORD).respond(
        422,
        r#"{"id":"unprocessable_entity","message":"TTL for SOA must be at most 1 day"}"#,
    ));
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.to_string().contains("TTL for SOA"), "{e}");
    mock.log().clear();
    mock.faults()
        .push(Fault::on("PATCH", RECORD).respond(500, r#"{"id":"server_error","message":"x"}"#));
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(mock.log().count(Some("PATCH"), RECORD), 1, "sent once");
    assert_eq!(soa_record(&mock).0, 1800);
}

/// A write answered `200` that the provider did not apply (as it answered a change of `data`,
/// observed on 2026-12-09) is found by the read after the write: `Rejected`, `maybe_applied`.
#[tokio::test]
async fn digitalocean_update_soa_read_back() {
    let (mock, client) = apex_setup().await;
    let update = SoaFields {
        minimum: Some(3600),
        ttl: secs(3600),
        ..SoaFields::default()
    };
    mock.faults().push(Fault::on("PATCH", RECORD).respond(
        200,
        r#"{"domain_record":{"id":1,"type":"SOA","name":"@","data":"1800","ttl":1800}}"#,
    ));
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(soa_record(&mock).0, 1800);
}

/// The apex NS rrset, record by record under `Expect::Matches`: another name server added (a
/// create at `@`), a set without the provider's own (creates first, then the deletes of the
/// provider's records, observed taken on 2026-12-09), and back; the set is never empty;
/// `Any`, `Absent` and a delete are `InvalidInput` before any request.
#[tokio::test]
async fn digitalocean_apex_ns_replace() {
    let (mock, client) = apex_setup().await;
    let original = client
        .get_rrset(&zone(), &zone(), RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    let provider = [
        "ns1.digitalocean.test.",
        "ns2.digitalocean.test.",
        "ns3.digitalocean.test.",
    ];
    let wider = rr(
        "example.org",
        RecordType::NS,
        Some(1800),
        &[provider[0], provider[1], provider[2], "ns-zw.example.net."],
    );
    let alone = rr(
        "example.org",
        RecordType::NS,
        Some(1800),
        &["ns-zw.example.net."],
    );
    mock.log().clear();
    for refused in [
        client.set_rrset(&zone(), &wider, Expect::Any).await,
        client.set_rrset(&zone(), &wider, Expect::Absent).await,
    ] {
        assert_eq!(refused.unwrap_err().kind(), ErrorKind::InvalidInput);
    }
    let e = client
        .delete_rrset(&zone(), &zone(), RecordType::NS, Expect::Matches(&original))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());

    let mut read = original.clone();
    for (set, creates, deletes) in [(&wider, 1, 0), (&alone, 0, 3), (&original, 3, 1)] {
        mock.log().clear();
        let outcome = client
            .set_rrset(&zone(), set, Expect::Matches(&read))
            .await
            .unwrap();
        assert_eq!(outcome, SetOutcome::Replaced, "{set:?}");
        let log = mock.log();
        assert_eq!(log.count(Some("POST"), RECORDS), creates, "{set:?}");
        assert_eq!(log.count(Some("DELETE"), RECORD), deletes, "{set:?}");
        for post in log.matching(Some("POST"), RECORDS) {
            assert_eq!(post.body_json().unwrap()["name"], "@", "{set:?}");
        }
        read = client
            .get_rrset(&zone(), &zone(), RecordType::NS)
            .await
            .unwrap()
            .unwrap();
        assert!(read.same_records(set), "{read:?}");
    }
    assert_eq!(stored(&mock, "example.org", "NS").len(), 3);
}

/// The steps of `live_digitalocean_apex` against the mock (`common::apex::twin`), and the
/// restore of the live test after a body that stopped half-way.
#[tokio::test]
async fn digitalocean_apex_steps_hold_against_the_mock() {
    let (mock, client) = apex_setup().await;
    let log = mock.log().clone();
    common::apex::twin(&client, &zone(), move || log.len()).await;
}

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------

/// The apex test (`TESTING_PROVIDERS.md`, section 14) in the throwaway domain
/// `ZONEWRIGHT_LIVE_DIGITALOCEAN_APEX_ZONE`, a domain of the account that no parent delegates:
/// refused when it equals, contains or lies within the zone of the series, or when the public
/// DNS delegates it; the steps of `common::apex::apex_steps`; everything they changed put back
/// afterwards, also when the body failed. `get_soa`; MINIMUM and the TTL changed together (the
/// client refuses one alone), read back and repeated; every other field refused before any
/// request (not offered); the apex NS rrset widened by one name server under `Expect::Matches`
/// (one create at `@`) and put back (one delete). The probe of 2026-12-09 took every step this
/// test makes: about 25 requests. The name servers converge on a change within a minute or two;
/// the test asks only the API.
///
/// After a rate refusal nothing more is sent, the cleanup included (`TESTING_PROVIDERS.md`, section
/// 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_digitalocean_apex() {
    common::live::apex(ProviderId::DigitalOcean).await;
}

/// The connection check and the listings; writes nothing (`common::live::read_only`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_digitalocean_read_only() {
    common::live::read_only(ProviderId::DigitalOcean).await;
}

/// The steps of `live_digitalocean_read_only` against the mock, `get_soa` among them (the SOA
/// record and the zone file of a new domain, as observed on 2026-12-09): no write.
#[tokio::test]
async fn digitalocean_read_only_holds_against_the_mock() {
    let (mock, client) = apex_setup().await;
    let log = mock.log().clone();
    common::live::read_only_at(&client, &zone(), move || log.len()).await;
    let entries = mock.log().entries();
    assert!(
        entries.iter().all(|entry| entry.method.as_str() == "GET"),
        "{entries:?}"
    );
}

/// A zone the account does not hold, an AAAA and an NS set, the bounds of the TTL
/// (`common::live::probes`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_digitalocean_probes() {
    common::live::probes(ProviderId::DigitalOcean).await;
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
/// removes exactly the values it added afterwards, also when the body failed.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_digitalocean_add_and_remove() {
    common::live::log();
    let settings = live_env("ZONEWRIGHT_LIVE_DIGITALOCEAN_SETTINGS");
    let credentials = live_env("ZONEWRIGHT_LIVE_DIGITALOCEAN_CREDENTIALS");
    let zone = dn(&live_env("ZONEWRIGHT_LIVE_DIGITALOCEAN_ZONE"));
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = Arc::new(
        AnyProvider::from_json(
            ProviderId::DigitalOcean,
            &settings,
            &SecretString::from(credentials),
            &ctx,
        )
        .unwrap(),
    );
    let tag = random_u64();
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
            // A write of unknown outcome is settled by a read (`common::live::settle`).
            let add = |index: usize, applied: AddOutcome| {
                let value = &values[index];
                common::live::settle_value(
                    "add_and_remove",
                    "add",
                    &client,
                    &zone,
                    &name,
                    value,
                    true,
                    applied,
                    || client.add_txt_value(&zone, &name, value, None),
                )
            };
            let remove = |index: usize, applied: RemoveOutcome| {
                let value = &values[index];
                common::live::settle_value(
                    "add_and_remove",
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
            common::live::stop_if_rate_refused("add_and_remove");
            assert_eq!(
                client.add_txt_value(&zone, &name, b, None).await.unwrap(),
                AddOutcome::AlreadyPresent
            );
            // What the API accepted is what the zone's name servers serve.
            common::live::dns(
                ProviderId::DigitalOcean,
                &zone,
                &name,
                RecordType::TXT,
                common::live::Dns::Exact(values.iter().map(|v| v.to_data().unwrap()).collect()),
            )
            .await;
            assert_eq!(
                remove(0, RemoveOutcome::Removed).await.unwrap(),
                RemoveOutcome::Removed
            );
            common::live::stop_if_rate_refused("add_and_remove");
            assert_eq!(
                client.remove_txt_value(&zone, &name, a).await.unwrap(),
                RemoveOutcome::NotPresent
            );
            assert_eq!(
                remove(1, RemoveOutcome::RrsetDeleted).await.unwrap(),
                RemoveOutcome::RrsetDeleted
            );
            common::live::dns(
                ProviderId::DigitalOcean,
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
/// maintainer names: create, read, list, replace, change the TTL, delete. After the create, after
/// the last replacement and after the delete, the zone's name servers are asked for the set
/// (`common::live::dns`). Afterwards it deletes the A rrset at that name, which only this test
/// wrote, also when the body failed.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_digitalocean_record_round_trip() {
    common::live::log();
    let settings = live_env("ZONEWRIGHT_LIVE_DIGITALOCEAN_SETTINGS");
    let credentials = live_env("ZONEWRIGHT_LIVE_DIGITALOCEAN_CREDENTIALS");
    let zone = dn(&live_env("ZONEWRIGHT_LIVE_DIGITALOCEAN_ZONE"));
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = Arc::new(
        AnyProvider::from_json(
            ProviderId::DigitalOcean,
            &settings,
            &SecretString::from(credentials),
            &ctx,
        )
        .unwrap(),
    );
    let tag = random_u64();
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
    // Small TTLs: observed on 2026-12-06, the provider's name servers keep answering a changed
    // or deleted rrset they were asked for from a cache, for up to the TTL it had; with 300 the
    // wait for the replaced set did not end within the 120 s of the test.
    let first = set(Some(30), &["192.0.2.1", "192.0.2.2"]);
    let second = set(None, &["192.0.2.2", "192.0.2.3"]);
    let third = set(Some(60), &["192.0.2.2", "192.0.2.3"]);
    common::live::announce("record_round_trip", &[&name]);

    let body = {
        let (client, zone, name) = (client.clone(), zone.clone(), name.clone());
        tokio::spawn(async move {
            const TEST: &str = "record_round_trip";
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
            assert_eq!(read.as_ref(), Some(&first));
            let listing = client.list_rrsets(&zone).await.unwrap();
            assert!(listing.rrsets.contains(&first), "{listing:?}");
            let served = |records: &[RecordData]| {
                common::live::dns(
                    ProviderId::DigitalOcean,
                    &zone,
                    &name,
                    RecordType::A,
                    common::live::Dns::Exact(records.to_vec()),
                )
            };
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
            common::live::stop_if_rate_refused(TEST);
            assert_eq!(
                client.set_rrset(&zone, &second, Expect::Any).await.unwrap(),
                SetOutcome::Unchanged
            );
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
            ProviderId::DigitalOcean,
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

/// The TTL a new rrset gets when the caller states none: the `ttl` of the settings the live
/// tests run with (30, the client's default, when they have none).
fn live_setting_ttl() -> RrsetTtl {
    let settings: serde_json::Value =
        serde_json::from_str(&live_env("ZONEWRIGHT_LIVE_DIGITALOCEAN_SETTINGS")).unwrap();
    let secs = settings.get("ttl").map_or(30, |ttl| {
        u32::try_from(ttl.as_u64().expect("a numeric ttl")).unwrap()
    });
    RrsetTtl::from_secs(secs).unwrap()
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

/// The TTL every set of the assumptions but one is written with: the smallest, see the
/// documentation of `live_digitalocean_assumptions`.
const PLAN_TTL: u32 = 30;
/// The TTL the changes of the TTL alone ask for.
const PLAN_RAISED_TTL: u32 = 60;

/// What a run of the assumptions writes, built once for the run and for its cleanup.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    base: DomainName,
    tag: String,
    /// The address of the name the targets inside the zone point at.
    host: DomainName,
    txt_name: DomainName,
    /// The name of the value operations of step 7, and their values.
    value_name: DomainName,
    txt_values: Vec<Txt>,
    sets: Vec<RrSet>,
    /// The experiment of step 10, under a label of its own.
    experiment: [RrSet; 2],
    refused_name: DomainName,
    /// The names of the other refusals of step 7, which must write nothing.
    refused_others: [(DomainName, RecordType); 3],
    race_name: DomainName,
    /// The set written without a TTL, and the TTL it must get (the `ttl` of the settings).
    ttl_setting: DomainName,
    setting_ttl: RrsetTtl,
}

impl Plan {
    fn new(zone: &DomainName, prefix: &str, setting_ttl: RrsetTtl) -> Plan {
        let tag = format!("{:016x}", random_u64());
        let base = zone.prepend(&format!("{prefix}-{tag}")).unwrap();
        assert_ne!(&base, zone);
        // `prepend` takes one label, and some of the names below have two.
        let owner = |labels: &str| {
            labels
                .rsplit('.')
                .fold(base.clone(), |name, label| name.prepend(label).unwrap())
        };
        let set = |name: DomainName, rtype: RecordType, ttl: u32, texts: &[String]| {
            RrSet::new(
                name,
                rtype,
                Some(RrsetTtl::from_secs(ttl).unwrap()),
                texts.iter().map(|t| rdata(rtype, t)),
            )
            .unwrap()
        };
        const TTL: u32 = PLAN_TTL;
        let host = owner("host");
        let experiment_base = zone
            .prepend(&format!("{prefix}-{:016x}", random_u64()))
            .unwrap();
        assert_ne!(experiment_base, base);
        let experiment = [
            set(
                experiment_base.prepend("asked-first").unwrap(),
                RecordType::A,
                TTL,
                &["192.0.2.30".to_owned()],
            ),
            set(
                experiment_base.prepend("*").unwrap(),
                RecordType::A,
                TTL,
                &["192.0.2.31".to_owned()],
            ),
        ];
        let txt_values = [
            txt(&format!("zw-live-{tag}-a")),
            txt(&format!("v=DKIM1;k=rsa;p={tag}")),
            txt(&"z".repeat(255)),
            // The forms the probe of 2026-12-06 showed the API to take as they are.
            txt(&format!("zw-live {tag} two words")),
            txt(&format!("zw-live-{tag}-say-\"hi\"")),
            txt(&format!("\"zw-live-{tag}-in-quotes\"")),
            txt(&format!("zw-live-{tag}-café-юникод")),
            txt(&format!("zw-live-{tag}-{}", "y".repeat(300))),
            // A space at either end: stated back and served as sent (probe of 2026-12-07).
            txt(&format!(" zw-live-{tag}-ends ")),
        ];
        let txt_name = owner("txt");
        let sets: Vec<RrSet> = vec![
            // The address of the name the targets inside the zone point at; written first.
            set(
                host.clone(),
                RecordType::A,
                TTL,
                &["192.0.2.1".to_owned(), "192.0.2.2".to_owned()],
            ),
            // A name of which the label's `host` is a suffix: a read of either finds only its own
            // set, whatever the listing's `name` filter matches.
            set(
                owner("in.host"),
                RecordType::A,
                TTL,
                &["192.0.2.5".to_owned()],
            ),
            set(owner("*"), RecordType::A, TTL, &["192.0.2.20".to_owned()]),
            set(
                owner("v6"),
                RecordType::AAAA,
                TTL,
                &["2001:db8::10".to_owned(), "2001:db8::11".to_owned()],
            ),
            set(
                base.clone(),
                RecordType::CAA,
                TTL,
                &[
                    "0 issue \"letsencrypt.org\"".to_owned(),
                    "0 issuewild \"ca.example.net\"".to_owned(),
                ],
            ),
            set(
                owner("caa-iodef"),
                RecordType::CAA,
                TTL,
                &["0 iodef \"mailto:security@example.net\"".to_owned()],
            ),
            set(
                owner("caa-critical"),
                RecordType::CAA,
                TTL,
                &["128 issue \"ca.example.net\"".to_owned()],
            ),
            set(
                owner("alias"),
                RecordType::CNAME,
                TTL,
                &["target.example.net.".to_owned()],
            ),
            set(
                owner("alias-apex"),
                RecordType::CNAME,
                TTL,
                &[zone.to_string()],
            ),
            set(
                owner("mx"),
                RecordType::MX,
                TTL,
                &[format!("10 {host}"), "20 mx.example.net.".to_owned()],
            ),
            set(
                owner("mx-apex"),
                RecordType::MX,
                TTL,
                &[format!("10 {zone}")],
            ),
            set(
                owner("sub"),
                RecordType::NS,
                TTL,
                &[host.to_string(), "ns.zw-live.example.net.".to_owned()],
            ),
            set(owner("sub-apex"), RecordType::NS, TTL, &[zone.to_string()]),
            set(
                owner("_svc._tcp"),
                RecordType::SRV,
                TTL,
                &[
                    format!("10 20 5060 {host}"),
                    "20 0 5061 sip.example.net.".to_owned(),
                ],
            ),
            set(
                owner("_apex._tcp"),
                RecordType::SRV,
                TTL,
                &[format!("10 20 5060 {zone}")],
            ),
            // The forms the `served` probe of 2026-12-08 saw stored and served: CAA `;` ("no CA
            // may issue") and the SRV "no service".
            set(
                owner("caa-none"),
                RecordType::CAA,
                TTL,
                &["0 issue \";\"".to_owned(), "0 issuewild \";\"".to_owned()],
            ),
            set(
                owner("_none._tcp"),
                RecordType::SRV,
                TTL,
                &["0 0 0 .".to_owned()],
            ),
            RrSet::new(
                txt_name.clone(),
                RecordType::TXT,
                Some(RrsetTtl::from_secs(TTL).unwrap()),
                txt_values.iter().map(|v| v.to_data().unwrap()),
            )
            .unwrap(),
            // Without a TTL: the `ttl` of the settings applies.
            RrSet::new(
                owner("ttl-setting"),
                RecordType::A,
                None,
                [rdata(RecordType::A, "192.0.2.40")],
            )
            .unwrap(),
        ];
        Plan {
            zone: zone.clone(),
            refused_name: owner("txt-refused"),
            refused_others: [
                (owner("caa-refused"), RecordType::CAA),
                (owner("mx-refused"), RecordType::MX),
                (owner("_refused._tcp"), RecordType::SRV),
            ],
            race_name: owner("race"),
            ttl_setting: owner("ttl-setting"),
            value_name: owner("txt-values"),
            base,
            tag,
            host,
            txt_name,
            txt_values: txt_values.to_vec(),
            sets,
            experiment,
            setting_ttl,
        }
    }

    /// Every (name, type) the run may write: the cleanup list.
    fn created(&self) -> Vec<(DomainName, RecordType)> {
        let mut created: Vec<(DomainName, RecordType)> = self
            .sets
            .iter()
            .map(|s| (s.name().clone(), s.rtype()))
            .collect();
        created.push((self.refused_name.clone(), RecordType::TXT));
        created.extend(self.refused_others.iter().cloned());
        created.push((self.value_name.clone(), RecordType::TXT));
        created.push((self.race_name.clone(), RecordType::TXT));
        created.extend(
            self.experiment
                .iter()
                .map(|s| (s.name().clone(), s.rtype())),
        );
        created
    }

    /// The labels the run writes under.
    fn labels(&self) -> [DomainName; 2] {
        [
            self.base.clone(),
            self.experiment[0].name().parent().unwrap(),
        ]
    }
}

/// The two clients of a run, of different contexts (so with name locks of their own).
struct Clients {
    client: Arc<AnyProvider>,
    other: Arc<AnyProvider>,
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

/// The items of the assumptions (`TESTING_PROVIDERS.md`, section 6), run by
/// `live_digitalocean_assumptions` against the live API and by
/// `digitalocean_assumptions_steps_hold_against_the_mock` against the mock. Returns what did not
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
    /// Name-server questions that may fail before the rest are skipped: each failed one waits
    /// for the whole propagation timeout.
    const DNS_FAILURES: usize = 2;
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
        txt_values,
        sets,
        experiment,
        refused_name,
        refused_others,
        race_name,
        ttl_setting,
        setting_ttl,
    } = plan;
    let values = (value_name, txt_values);
    let capabilities = ProviderId::DigitalOcean.meta().capabilities;
    let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
        panic!("the client's record types are not a list");
    };
    let start = requests.mark();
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
    let find = |what: &str, rtype: RecordType| {
        let name = if what.is_empty() {
            base.clone()
        } else {
            what.rsplit('.')
                .fold(base.clone(), |name, label| name.prepend(label).unwrap())
        };
        sets.iter()
            .find(|s| s.name() == &name && s.rtype() == rtype)
            .unwrap()
            .clone()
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
    note(soa.is_ok(), "the zone's SOA cannot be read".to_owned());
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
        written.push(set.clone());
        let mark = requests.mark();
        let read = client.get_rrset(&zone, name, rtype).await;
        eprintln!(
            "live: {TEST}: read {name} {rtype}: {read:?}, sent {}",
            requests.sent(mark)
        );
        let equal = matches!(&read, Ok(Some(read)) if read.same_records(set)
            && read.records().iter().all(RecordData::is_canonical));
        note(
            equal,
            format!("{name} {rtype} does not read back as written: {read:?}"),
        );
        // A set written without a TTL takes the one of the settings.
        if let Ok(Some(read)) = &read {
            let asked = set.ttl().unwrap_or(setting_ttl);
            note(
                read.ttl() == Some(asked),
                format!(
                    "{name} {rtype} written with TTL {:?} reads {:?}, expected {asked:?}",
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
                .filter(|l| {
                    l.name() == &base || l.name().as_str().ends_with(&format!(".{}", base.as_str()))
                })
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
                    below.iter().any(|listed| listed.same_records(set)),
                    format!(
                        "{} {} is not in the listing as written",
                        set.name(),
                        set.rtype()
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
            eprintln!(
                "live: dns: SKIPPED for {name} {rtype} (a delegation is answered with a \
                 referral)"
            );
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

    // 5. Replacements, each read back and asked at the name servers. The sets as they
    // are now are in `written`, and a replacement that held takes the place of its set.
    let moved = |what: &str, rtype: RecordType, texts: &[String]| {
        RrSet::new(
            find(what, rtype).name().clone(),
            rtype,
            None,
            texts.iter().map(|t| rdata(rtype, t)),
        )
        .unwrap()
    };
    for after in [
        moved(
            "host",
            RecordType::A,
            &["192.0.2.2".to_owned(), "192.0.2.3".to_owned()],
        ),
        // One member kept, one replaced.
        moved(
            "v6",
            RecordType::AAAA,
            &["2001:db8::11".to_owned(), "2001:db8::12".to_owned()],
        ),
        moved(
            "",
            RecordType::CAA,
            &[
                "0 issue \"letsencrypt.org\"".to_owned(),
                "0 issuewild \"ca2.example.net\"".to_owned(),
            ],
        ),
        moved("alias", RecordType::CNAME, &[host.to_string()]),
        moved(
            "mx",
            RecordType::MX,
            &[format!("30 {host}"), "20 mx.example.net.".to_owned()],
        ),
        // A delegation: one name server kept, one replaced (read through the API only).
        moved(
            "sub",
            RecordType::NS,
            &[host.to_string(), "ns2.zw-live.example.net.".to_owned()],
        ),
        // One target changes only its port.
        moved(
            "_svc._tcp",
            RecordType::SRV,
            &[
                format!("10 20 5062 {host}"),
                "20 0 5061 sip.example.net.".to_owned(),
            ],
        ),
        // One value changes, the others stay.
        RrSet::new(
            txt_name.clone(),
            RecordType::TXT,
            None,
            [txt(&format!("zw-live-{tag}-b"))]
                .iter()
                .chain(values.1.iter().skip(1))
                .map(|v| v.to_data().unwrap()),
        )
        .unwrap(),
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
        if let Some(slot) = written.get_mut(position) {
            *slot = after.clone();
        }
        if rtype == RecordType::NS {
            eprintln!(
                "live: dns: NOT APPLICABLE for {name} {rtype} as replaced (a delegation is \
                 answered with a referral)"
            );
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

    // 6. A change of the TTL alone, on one set of every type and on each kind of CAA.
    let mut retuned_types = Vec::new();
    for (what, rtype) in [
        ("host", RecordType::A),
        ("v6", RecordType::AAAA),
        ("", RecordType::CAA),
        ("caa-iodef", RecordType::CAA),
        ("alias", RecordType::CNAME),
        ("mx", RecordType::MX),
        ("sub", RecordType::NS),
        ("_svc._tcp", RecordType::SRV),
        ("txt", RecordType::TXT),
    ] {
        let wanted = find(what, rtype);
        let name = wanted.name();
        let Some(position) = written
            .iter()
            .position(|w| w.name() == name && w.rtype() == rtype)
        else {
            continue;
        };
        let Some(retuned) = written
            .get(position)
            .map(|w| w.clone().with_ttl(secs(RAISED_TTL)))
        else {
            continue;
        };
        let mark = requests.mark();
        let outcome = common::live::settle(
            TEST,
            "change of the TTL",
            &client,
            &zone,
            name,
            rtype,
            |read: Option<&RrSet>| read == Some(&retuned),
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
        }
    }
    for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
        note(
            retuned_types.contains(rtype),
            format!("no TTL change of a set of type {rtype} held"),
        );
    }
    // The edits that state the value again must leave what is served as it was.
    for (what, rtype) in [("mx", RecordType::MX), ("", RecordType::CAA)] {
        let name = find(what, rtype).name().clone();
        let Some(now) = written
            .iter()
            .find(|w| w.name() == &name && w.rtype() == rtype)
        else {
            continue;
        };
        if dns_failures < DNS_FAILURES
            && !served(dns, &zone, &name, rtype, now.records().to_vec()).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve {name} {rtype} after the TTL change"),
            );
        }
    }

    // 7. What the client refuses before any write: a TXT value with a backslash, which
    // the API refuses; the TXT forms that were not observed; CAA values the client does
    // not send; a root target.
    {
        let odd_values = [
            ("a backslash", txt(&format!("zw-live-{tag}-back\\slash"))),
            ("no character", Txt::new(Vec::new()).unwrap()),
            (
                "a control character",
                txt(&format!("zw-live-{tag}-line\nfeed")),
            ),
            (
                "octets that are not UTF-8",
                Txt::new(vec![b'z', b'w', 0xff, 0xfe]).unwrap(),
            ),
        ];
        for (what, value) in &odd_values {
            let set = RrSet::new(
                refused_name.clone(),
                RecordType::TXT,
                None,
                [value.to_data().unwrap()],
            )
            .unwrap();
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            let outcome = client.set_rrset(&zone, &set, Expect::Any).await;
            eprintln!(
                "live: {TEST}: a TXT value with {what} through set_rrset: {:?}, sent {}",
                outcome.as_ref().map_err(Error::kind),
                requests.sent(mark)
            );
            // The record level reads the rrset first, so the refusal comes after one
            // read and before any write.
            note(
                matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
                    && !requests.wrote(mark),
                format!("a TXT value with {what} was not refused before a write"),
            );
            let mark = requests.mark();
            let outcome = client
                .add_txt_value(&zone, &refused_name, value, None)
                .await;
            eprintln!(
                "live: {TEST}: a TXT value with {what} through add_txt_value: {:?}, \
                 sent {}",
                outcome.as_ref().map_err(Error::kind),
                requests.sent(mark)
            );
            note(
                matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
                    && requests.since(mark).is_empty(),
                format!("a TXT value with {what} was not refused by add_txt_value"),
            );
        }
        let [(caa_name, _), (mx_name, _), (srv_name, _)] = &refused_others;
        for (name, rtype, text) in [
            (
                caa_name,
                RecordType::CAA,
                "0 issue \"ca.example.net; account=12345\"",
            ),
            (mx_name, RecordType::MX, "0 ."),
            (srv_name, RecordType::SRV, "1 0 5060 ."),
        ] {
            let set = RrSet::new(name.clone(), rtype, None, [rdata(rtype, text)]).unwrap();
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            let outcome = client.set_rrset(&zone, &set, Expect::Any).await;
            eprintln!(
                "live: {TEST}: {rtype} {text:?} through set_rrset: {:?}, sent {}",
                outcome.as_ref().map_err(Error::kind),
                requests.sent(mark)
            );
            note(
                matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
                    && !requests.wrote(mark),
                format!("{rtype} {text:?} was not refused before a write"),
            );
        }
    }
    // The values of the TXT set through the value operations, at a name of their own:
    // added one by one, read back, served, removed one by one.
    {
        let (value_name, values) = &values;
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
        let data: Vec<RecordData> = values.iter().map(|v| v.to_data().unwrap()).collect();
        let read = client.get_rrset(&zone, value_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: the values at {value_name} read {read:?}");
        note(
            matches!(&read, Ok(Some(read)) if read.records().len() == data.len()
                && data.iter().all(|d| read.contains(d))),
            format!("the values at {value_name} do not read back as added"),
        );
        if added_all
            && dns_failures < DNS_FAILURES
            && !served(dns, &zone, value_name, RecordType::TXT, data).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve the values at {value_name}"),
            );
        }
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
    }

    // 8. A value operation on the set the record level wrote, as step 5 left it.
    if let Some(txt_set) = written
        .iter()
        .find(|w| w.name() == &txt_name && w.rtype() == RecordType::TXT)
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
        note(
            matches!(added, Ok(AddOutcome::Appended)),
            format!("a value added to the TXT set: {added:?}"),
        );
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: with the value {txt_name} TXT reads {read:?}");
        note(
            matches!(&read, Ok(Some(read)) if read.records().len() == txt_set.records().len() + 1
                && read.contains(&joined.to_data().unwrap())
                && txt_set.records().iter().all(|r| read.contains(r))),
            "the TXT set does not hold its values and the added one".to_owned(),
        );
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
            matches!(&read, Ok(Some(read)) if read.same_records(&txt_set)),
            format!("after the removal the TXT set reads {read:?}"),
        );
    }

    // One value added by two clients that share no lock: what does the API answer to a
    // create of a record that exists already, and what do the name servers serve?
    let race_value = txt(&format!("zw-live-{tag}-race"));
    let race_ttl = secs(TTL);
    let mark = requests.mark();
    let (a, b) = tokio::join!(
        common::live::settle_value(
            TEST,
            "add",
            &client,
            &zone,
            &race_name,
            &race_value,
            true,
            AddOutcome::Created,
            || client.add_txt_value(&zone, &race_name, &race_value, race_ttl),
        ),
        common::live::settle_value(
            TEST,
            "add",
            &other,
            &zone,
            &race_name,
            &race_value,
            true,
            AddOutcome::Created,
            || other.add_txt_value(&zone, &race_name, &race_value, race_ttl),
        ),
    );
    eprintln!(
        "live: {TEST}: one value added at {race_name} TXT by two clients at once: {a:?} \
         and {b:?}, sent {}",
        requests.sent(mark)
    );
    let fine = |o: &Result<AddOutcome, Error>| match o {
        Ok(_) => true,
        Err(e) => e.kind() == ErrorKind::Conflict,
    };
    let raced = a.is_ok() || b.is_ok();
    note(
        fine(&a) && fine(&b) && raced,
        format!("one value added by two clients at once: {a:?} and {b:?}"),
    );
    let read = client.get_rrset(&zone, &race_name, RecordType::TXT).await;
    eprintln!("live: {TEST}: after the two adds {race_name} TXT reads {read:?}");
    let race_data = vec![race_value.to_data().unwrap()];
    if raced
        && dns_failures < DNS_FAILURES
        && !served(dns, &zone, &race_name, RecordType::TXT, race_data).await
    {
        dns_failures += 1;
        note(
            false,
            format!("the name servers do not serve the value added at {race_name} twice"),
        );
    }
    let mark = requests.mark();
    let removed = common::live::settle_value(
        TEST,
        "removal",
        &client,
        &zone,
        &race_name,
        &race_value,
        false,
        RemoveOutcome::RrsetDeleted,
        || client.remove_txt_value(&zone, &race_name, &race_value),
    )
    .await;
    let deletes = requests
        .since(mark)
        .iter()
        .filter(|(method, _)| method == "DELETE")
        .count();
    eprintln!(
        "live: {TEST}: the value removed from {race_name} TXT: {removed:?}, sent {}; the \
         API held {deletes} record(s) with it",
        requests.sent(mark)
    );
    note(
        !raced || matches!(removed, Ok(RemoveOutcome::RrsetDeleted)),
        format!("the value added by two clients was not removed: {removed:?}"),
    );
    let read = client.get_rrset(&zone, &race_name, RecordType::TXT).await;
    note(
        matches!(read, Ok(None)),
        format!("after the removal {race_name} TXT reads {read:?}"),
    );
    if raced
        && dns_failures < DNS_FAILURES
        && !served(dns, &zone, &race_name, RecordType::TXT, Vec::new()).await
    {
        dns_failures += 1;
        note(
            false,
            format!("the name servers still serve the value at {race_name}"),
        );
    }

    // 9. Deletes, and a read at once after each.
    for set in &written {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        if rtype == RecordType::TXT {
            // Two clients that do not share a lock: both read the records, both delete
            // them, and the slower one is answered that a record is not there.
            let (a, b) = tokio::join!(
                common::live::settle_delete(
                    TEST,
                    "delete",
                    &client,
                    &zone,
                    name,
                    rtype,
                    DeleteOutcome::Deleted,
                    || client.delete_rrset(&zone, name, rtype, Expect::Any),
                ),
                common::live::settle_delete(
                    TEST,
                    "delete",
                    &other,
                    &zone,
                    name,
                    rtype,
                    DeleteOutcome::Deleted,
                    || other.delete_rrset(&zone, name, rtype, Expect::Any),
                ),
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
    // The set written without a TTL is asked for last: the TTL of the settings can be
    // longer than the others', and the name servers may keep it for that long.
    let (slow, quick): (Vec<&RrSet>, Vec<&RrSet>) =
        written.iter().partition(|set| set.name() == &ttl_setting);
    for set in quick.into_iter().chain(slow) {
        let (name, rtype) = (set.name(), set.rtype());
        if rtype == RecordType::NS {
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

    // 10. The experiment: only what the API answers can fail the test here.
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
    eprintln!(
        "live: {TEST}: {} requests in all",
        requests.since(start).len()
    );
    failed
}

/// Exercises what the client assumes and the provider's documentation does not show (design
/// section 13, item 17, and the assumptions marked in `src/providers/digitalocean/`), in the
/// zone `ZONEWRIGHT_LIVE_DIGITALOCEAN_ZONE` under one generated label
/// `<ZONEWRIGHT_LIVE_DIGITALOCEAN_PREFIX>-<16 hex digits>`; it writes nothing at the zone itself.
/// Every step prints what it met (`live: assumptions: ...`), a step that does not meet what the
/// client assumes is noted and the run goes on, and the test fails at its end with the list:
/// one run shows everything. The steps are [`assumptions_steps`], which
/// `digitalocean_assumptions_steps_hold_against_the_mock` runs against the mock. A write whose
/// outcome is unknown is settled by a read (`common::live::settle`): applied, it is noted and
/// the run goes on; otherwise it is sent once more.
///
/// Every set but one is written with a TTL of 30, the smallest: observed on 2026-12-06, the
/// provider's name servers keep answering a changed or deleted rrset they were asked for from a
/// cache, for up to the TTL it had (`src/providers/digitalocean/meta.rs`). For the same reason
/// the replacements come before the changes of the TTL, which raise it to 60 only. The one set
/// written without a TTL takes the `ttl` of the settings (30, the client's default, when they
/// have none); it is never changed, and it is asked for last after the deletes.
///
/// 1. The zone itself, read only: the SOA and the NS rrset as the client reads them, and the NS
///    rrset at the name servers, which shows that a name server stated without a trailing dot
///    is an absolute name. Nothing below the label is asked for at the name servers before it
///    exists: on 2026-12-06 one such question was followed by a wildcard under the label that
///    two of the three servers answered NXDOMAIN for, on and off, during the whole wait.
/// 2. One rrset or more of every type the capabilities say the client writes (A, AAAA, CAA,
///    CNAME, MX, NS, SRV, TXT), each created with `Expect::Absent`, read back equal and
///    canonical with `get_rrset`, and `Unchanged` without a write when set again:
///    - names: the label itself, a name below it, a wildcard, `_svc._tcp` below it, and
///      `in.host` next to `host` (a name of which another is a suffix) and `mx` next to
///      `mx-apex`, `sub` next to `sub-apex` (prefixes); each reads back as only its own set. A read
///      finds a set only when the name the API states for it is one of the forms the client
///      understands (relative to the domain, `@`, absolute with a trailing dot) and the `name`
///      and `type` filters of the listing take the name the client sends; `meta.total` of a
///      filtered listing must be the number of records under the filters, or the read fails;
///    - sets of two members (A, AAAA, CAA, MX, NS, SRV) and of nine (TXT);
///    - CNAME, MX, NS and SRV targets outside the zone, inside it and the zone itself, the last
///      being what the API is expected to state as `@`; a target inside the zone that the API
///      stated relative to the domain would read back unequal;
///    - CAA with each tag the client sends and with the flags 0 and 128: `issue` and
///      `issuewild` go out with the final dot the API asks for and must read back without it;
///      `issue ";"` and `issuewild ";"` go out as `;` (seen stored and served on 2026-12-08);
///    - an SRV "no service" (`0 0 0 .`, seen stored and served on 2026-12-08);
///    - TXT values as the probes of 2026-12-06 and 2026-12-07 showed the API to take them,
///      each as its text: a plain one, one with `;` and `=`, one of 255 octets, one with spaces,
///      one with a space at the start and at the end, one with double quotes inside, one that
///      begins and ends with a double quote, one with text outside ASCII and one of more than
///      300 octets, which the name servers serve in pieces;
///    - TTLs: 30 on every set but an A set written without one, which must read back with the
///      `ttl` of the settings.
/// 3. `list_rrsets` holds every one of those sets under the same name, and nothing else under
///    the label; what it skipped is printed.
/// 4. Every authoritative name server serves exactly each set (`common::live::dns`), the
///    wildcard asked by its own name. The NS sets are delegations, which a name server answers
///    with a referral and not with the set, so they are read through the API only.
/// 5. Replacements, one set of every type the client writes: an A and an AAAA set that each
///    keep one member and lose one (a create, then a delete; the record that joins takes the
///    TTL of the set), a CAA set in which the `issuewild` value changes, a CNAME target (one
///    `PATCH` in place), an MX set in which one exchange changes only its priority (the new
///    record is created while the old one with the same exchange still exists), an NS set that
///    keeps one name server and loses one (read through the API only: a delegation), an SRV set
///    in which one target changes only its port, and a TXT set in which one value changes. Each
///    keeps the TTL of the set and, but the NS set, is asked at the name servers.
/// 6. A change of the TTL alone, to 60, on a set of every type: the `PATCH` must leave the
///    value and the type's other fields as they were. For CNAME, MX, NS and CAA the client
///    states the value again in that `PATCH` (the API refused an MX edit without it on
///    2026-12-06); for the others it sends the type and the TTL.
/// 7. What the client refuses with `InvalidInput`: TXT values with a backslash or no character,
///    which the API refuses, a control character, which it does not serve as stored, and octets
///    that are not UTF-8, through `set_rrset` (after its
///    read, before any write) and through `add_txt_value` (before any request: the request log
///    shows none); a CAA value with parameters, a null MX (refused by the API) and an SRV with
///    the root target and a port, through `set_rrset` (before any write). The nine values of
///    the TXT set are then added one by one with `add_txt_value` at a name of their own, read
///    back, asked at the name servers and removed one by one.
/// 8. A TXT value operation on the set the record level wrote, as step 5 left it: the value
///    joins it and leaves it, and the other values stay. Then two clients of different contexts
///    add one value at one name at once, which shows what the API answers to a create of a
///    record that exists already (both creates accepted, or one refused and reported as
///    `Conflict`); the name servers are asked for the value, the number of `DELETE` requests of
///    its removal says how many records there were, and the name servers are asked again.
/// 9. Deletes: the TXT set by two clients of different contexts at once (one of them may be
///    answered `404`, which the client confirms by a read), every other set by one; a read at
///    once afterwards finds nothing, and then no name server serves any of them.
///
/// Not covered here, and probed with plain requests instead (`TESTING_PROVIDERS.md`, section
/// 7), because a run of the client cannot show it: a listing of more than one page (the page
/// size is the constant 200; P5 of 2026-12-06), the rate limit (P6 of 2026-12-06 and
/// 2026-12-08), a refused token, an update of a record that no longer exists, the raw text of
/// names and values in the API's answers (a target equal to the domain is stated `@`), the
/// exact matching of the listing's `name` and `type` filters and `meta.total` and `links` under
/// them at a small page size, an NS, CNAME or CAA edit without `data` (the client never sends
/// one), the API's answer to the values the client refuses (step 7), and what a name server
/// answers for an NS set below the zone (a referral: no AA, an empty answer section, the set in
/// the authority section, also for a name below the cut). All were probed on 2026-12-08; the
/// client's sources quote the answers. Not covered at all: an expired or revoked token and a
/// custom-scoped token without `account:read` (a second token of the maintainer's account).
///
/// 10. Last, an experiment that only prints and cannot fail the test, under a second generated
///     label of its own (`<prefix>-<16 hex digits>` again): the name servers are asked for an A
///     set at `asked-first` before it exists; then it and a wildcard next to it are created,
///     and each is waited for at the name servers for up to 300 s, with the time every server
///     took printed (`live: assumptions: experiment: ...`). It shows how long the servers keep
///     a negative answer.
///
/// At its end the test prints the number of requests it sent.
///
/// About 380 requests and 48 questions to the name servers (an estimate after the steps added on
/// 2026-12-07: three replacements and a set at `in.host`); a question about a set that was
/// changed or deleted can wait for the TTL the set had, 30 or 60 seconds, and the experiment
/// can add up to 600 s. The run of 2026-12-07 before those steps took 202 s. Everything it created is deleted afterwards by name and type, also when a step
/// failed; it touches nothing else.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_digitalocean_assumptions() {
    const TEST: &str = "assumptions";
    let id = ProviderId::DigitalOcean;
    let (client, zone) = common::live::client(id);
    // A second client with a context, and so with name locks, of its own.
    let (other, _) = common::live::client(id);
    let prefix = common::live::env("ZONEWRIGHT_LIVE_DIGITALOCEAN_PREFIX");
    let plan = Plan::new(&zone, &prefix, live_setting_ttl());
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

/// The twin of `live_digitalocean_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2):
/// the same items against the mock, without the name servers, on a domain with the records the
/// provider creates with one (an SOA and the NS set). Every item holds, and after the cleanup
/// no record is left under the labels.
#[tokio::test]
async fn digitalocean_assumptions_steps_hold_against_the_mock() {
    let mock = DigitalOceanMock::start(Seed::standard()).await;
    mock.control().insert_zone_defaults("example.org");
    let build = || {
        Arc::new(
            AnyProvider::from_json(
                ProviderId::DigitalOcean,
                &settings_json(&mock),
                &SecretString::from(serde_json::json!({ "api_token": TOKEN }).to_string()),
                // A context each, as two processes would have: the clients share no name
                // locks, so the items of two clients at once race as in the live run.
                &context(),
            )
            .unwrap(),
        )
    };
    let client = build();
    let plan = Plan::new(&zone(), "zwlive", RrsetTtl::from_secs(30).unwrap());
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
            let owner = if r.name == "@" {
                r.domain.clone()
            } else {
                format!("{}.{}", r.name, r.domain)
            };
            labels.iter().any(|label| dn(&owner).is_within(label))
        })
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

// ---- Forms the live API was observed to refuse (2026-12-06) -------------------------------------

/// TXT `data` is the value itself, as the live API was observed to take it on 2026-12-06 and
/// 2026-12-07: a value with a space (also at either end), a double quote, text outside ASCII and
/// more than 255 octets is sent as
/// its text and reads back equal, at record level and through the value operations; a `data`
/// that begins and ends with a quote is a value that holds the quotes; a backslash is refused by
/// the value operations before any request and by `set_rrset` after its read and before any
/// write, and by the mock as by the API when it arrives.
#[tokio::test]
async fn digitalocean_txt_data_is_the_value_itself() {
    let (mock, client) = setup().await;
    let long = "x".repeat(300);
    let texts = [
        "two words",
        " leading space",
        "trailing space ",
        "say \"hi\"",
        "\"quoted\"",
        "café",
        long.as_str(),
    ];
    let values: Vec<Txt> = texts.iter().map(|t| txt(t)).collect();
    let set = RrSet::new(
        dn("www.example.org"),
        RecordType::TXT,
        Some(RrsetTtl::from_secs(300).unwrap()),
        values.iter().map(|v| v.to_data().unwrap()),
    )
    .unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let mut expected: Vec<String> = texts.iter().map(|t| (*t).to_owned()).collect();
    expected.sort();
    assert_eq!(stored(&mock, "www.example.org", "TXT"), expected);
    let read = client
        .get_rrset(&zone(), &dn("www.example.org"), RecordType::TXT)
        .await
        .unwrap();
    assert_eq!(read.as_ref(), Some(&set));
    assert!(
        client
            .list_rrsets(&zone())
            .await
            .unwrap()
            .rrsets
            .contains(&set)
    );
    let before = record_writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Matches(&set))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(record_writes(&mock), before);

    // The value operations: the same values, one record each, removed one by one.
    for (index, value) in values.iter().enumerate() {
        let expected = if index == 0 {
            AddOutcome::Created
        } else {
            AddOutcome::Appended
        };
        assert_eq!(
            client
                .add_txt_value(&zone(), &name(), value, None)
                .await
                .unwrap(),
            expected
        );
        assert_eq!(
            client
                .add_txt_value(&zone(), &name(), value, None)
                .await
                .unwrap(),
            AddOutcome::AlreadyPresent
        );
    }
    let mut held = mock.control().txt_values(NAME);
    held.sort();
    assert_eq!(held, expected);
    for (index, value) in values.iter().enumerate() {
        let expected = if index + 1 == values.len() {
            RemoveOutcome::RrsetDeleted
        } else {
            RemoveOutcome::Removed
        };
        assert_eq!(
            client
                .remove_txt_value(&zone(), &name(), value)
                .await
                .unwrap(),
            expected
        );
    }

    // A value someone else wrote with the quote characters is not the value without them.
    mock.control()
        .insert_record("example.org", NAME, "TXT", "\"v1\"", 300);
    assert_eq!(
        client
            .remove_txt_value(&zone(), &name(), &txt("v1"))
            .await
            .unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(
        client
            .remove_txt_value(&zone(), &name(), &txt("\"v1\""))
            .await
            .unwrap(),
        RemoveOutcome::RrsetDeleted
    );

    // A backslash: refused at both levels, by `add_txt_value` before any request and by
    // `set_rrset` before any write.
    let before = mock.log().len();
    let e = client
        .add_txt_value(&zone(), &name(), &txt("back\\slash"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(mock.log().len(), before);
    let refused = rr(
        "refused.example.org",
        RecordType::TXT,
        None,
        &["\"back\\\\slash\""],
    );
    let writes = record_writes(&mock);
    let e = client
        .set_rrset(&zone(), &refused, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(record_writes(&mock), writes);
}

/// An edit that changes only the TTL states the value again for CNAME, MX, NS and CAA records,
/// in the form a create sends, and carries the type and the TTL alone for the other types. The
/// mock refuses an MX edit without `data` as the live API did on 2026-12-06 ("Data needs to end
/// with a dot (.)"); the CAA edits are checked with the `data` kept in either form.
#[tokio::test]
async fn digitalocean_ttl_edit_states_the_value_where_the_api_checks_it() {
    for caa_without_dot in [false, true] {
        let (mock, client) = setup().await;
        mock.control().set_caa_domain_without_dot(caa_without_dot);
        for (owner, rtype, text, body) in [
            (
                "mx.example.org",
                RecordType::MX,
                "10 mail.example.net.",
                serde_json::json!({
                    "type": "MX", "data": "mail.example.net.", "priority": 10, "ttl": 600
                }),
            ),
            (
                "sub.example.org",
                RecordType::NS,
                "ns1.example.net.",
                serde_json::json!({"type": "NS", "data": "ns1.example.net.", "ttl": 600}),
            ),
            (
                "www.example.org",
                RecordType::CNAME,
                "target.example.net.",
                serde_json::json!({"type": "CNAME", "data": "target.example.net.", "ttl": 600}),
            ),
            (
                "caa.example.org",
                RecordType::CAA,
                "128 issue \"ca.example.net\"",
                serde_json::json!({
                    "type": "CAA", "data": "ca.example.net.", "flags": 128, "tag": "issue",
                    "ttl": 600
                }),
            ),
            (
                "iodef.example.org",
                RecordType::CAA,
                "0 iodef \"mailto:security@example.net\"",
                serde_json::json!({
                    "type": "CAA", "data": "mailto:security@example.net", "flags": 0,
                    "tag": "iodef", "ttl": 600
                }),
            ),
            (
                "a.example.org",
                RecordType::A,
                "192.0.2.1",
                serde_json::json!({"type": "A", "ttl": 600}),
            ),
            (
                "v6.example.org",
                RecordType::AAAA,
                "2001:db8::1",
                serde_json::json!({"type": "AAAA", "ttl": 600}),
            ),
            (
                "_sip._tcp.example.org",
                RecordType::SRV,
                "1 5 5060 sip.example.net.",
                serde_json::json!({"type": "SRV", "ttl": 600}),
            ),
            (
                "txt.example.org",
                RecordType::TXT,
                "\"v1\"",
                serde_json::json!({"type": "TXT", "ttl": 600}),
            ),
        ] {
            let label = format!("{owner} {rtype} (CAA kept without the dot: {caa_without_dot})");
            let first = rr(owner, rtype, Some(300), &[text]);
            assert_eq!(
                client
                    .set_rrset(&zone(), &first, Expect::Absent)
                    .await
                    .unwrap(),
                SetOutcome::Created,
                "{label}"
            );
            let retuned = rr(owner, rtype, Some(600), &[text]);
            mock.log().clear();
            assert_eq!(
                client
                    .set_rrset(&zone(), &retuned, Expect::Matches(&first))
                    .await
                    .unwrap(),
                SetOutcome::Replaced,
                "{label}"
            );
            let patches = mock.log().matching(Some("PATCH"), RECORD);
            assert_eq!(patches.len(), 1, "{label}");
            assert_eq!(patches[0].body_json().unwrap(), body, "{label}");
            assert_eq!(mock.log().count(Some("POST"), RECORDS), 0, "{label}");
            assert_eq!(mock.log().count(Some("DELETE"), RECORD), 0, "{label}");
            assert_eq!(
                client
                    .get_rrset(&zone(), &dn(owner), rtype)
                    .await
                    .unwrap()
                    .as_ref(),
                Some(&retuned),
                "{label}"
            );
        }
    }
}

/// A CAA value that names a CA's domain (`issue`, `issuewild`) is sent with the final dot the
/// live API asked for on 2026-12-06 and reads back as the value itself, whether the API states
/// the dot or not; a value whose form for this API no source shows is refused before any write.
#[tokio::test]
async fn digitalocean_caa_domain_is_sent_with_a_dot_and_read_without() {
    for without_dot in [false, true] {
        let (mock, client) = setup().await;
        mock.control().set_caa_domain_without_dot(without_dot);
        let set = rr(
            "example.org",
            RecordType::CAA,
            Some(300),
            &[
                "0 issue \"letsencrypt.org\"",
                "0 issuewild \"ca.example.net\"",
                "0 iodef \"mailto:security@example.net\"",
            ],
        );
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created
        );
        let mut sent: Vec<String> = mock
            .log()
            .matching(Some("POST"), RECORDS)
            .iter()
            .map(|r| r.body_json().unwrap()["data"].as_str().unwrap().to_owned())
            .collect();
        sent.sort();
        assert_eq!(
            sent,
            [
                "ca.example.net.",
                "letsencrypt.org.",
                "mailto:security@example.net"
            ]
        );
        let dot = if without_dot { "" } else { "." };
        assert_eq!(
            stored(&mock, "example.org", "CAA"),
            [
                format!("ca.example.net{dot}"),
                format!("letsencrypt.org{dot}"),
                "mailto:security@example.net".to_owned()
            ]
        );
        let read = client
            .get_rrset(&zone(), &zone(), RecordType::CAA)
            .await
            .unwrap();
        assert_eq!(read.as_ref(), Some(&set), "without the dot: {without_dot}");
        let listing = client.list_rrsets(&zone()).await.unwrap();
        assert!(listing.rrsets.contains(&set), "{:?}", listing.rrsets);
        // Written again, nothing changes; and the set matches itself as an expectation.
        let before = record_writes(&mock);
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Matches(&set))
                .await
                .unwrap(),
            SetOutcome::Unchanged
        );
        assert_eq!(record_writes(&mock), before);

        // Forms no source shows for this API: refused before any write.
        for text in [
            "0 issue \"ca.example.net; account=1\"",
            "0 issue \"ca.example.net.\"",
            "0 issue \"not a domain\"",
        ] {
            let refused = rr("refused.example.org", RecordType::CAA, None, &[text]);
            let before = record_writes(&mock);
            let e = client
                .set_rrset(&zone(), &refused, Expect::Any)
                .await
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidInput, "{text}: {e:?}");
            assert_eq!(record_writes(&mock), before, "{text}");
        }
    }
}

// ---- Targets stated as `@`, listings that change ------------------------------------------------

/// The API may state a CNAME, MX, NS or SRV target that is the domain itself as `@` (the form
/// DigitalOcean's Terraform provider expects). It reads as the domain's name: a set pointing at
/// the apex reads back canonical and equal to what was written, a repeat is `Unchanged` without
/// a write, `Expect::Matches` holds, and the listing carries the same sets.
#[tokio::test]
async fn digitalocean_apex_target_stated_as_at_reads_as_the_domain() {
    let (mock, client) = setup().await;
    mock.control().set_apex_target_as_at(true);
    let sets = [
        rr(
            "www.example.org",
            RecordType::CNAME,
            Some(1800),
            &["example.org."],
        ),
        rr(
            "example.org",
            RecordType::MX,
            Some(1800),
            &["10 example.org."],
        ),
        rr(
            "_sip._tcp.example.org",
            RecordType::SRV,
            Some(1800),
            &["1 5 5060 example.org."],
        ),
        rr(
            "sub.example.org",
            RecordType::NS,
            Some(1800),
            &["example.org."],
        ),
    ];
    for set in &sets {
        assert_eq!(
            client
                .set_rrset(&zone(), set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{set:?}"
        );
        let before = record_writes(&mock);
        assert_eq!(
            client.set_rrset(&zone(), set, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged,
            "{set:?}"
        );
        assert_eq!(
            client
                .set_rrset(&zone(), set, Expect::Matches(set))
                .await
                .unwrap(),
            SetOutcome::Unchanged,
            "{set:?}"
        );
        assert_eq!(record_writes(&mock), before, "{set:?}");
        let got = client
            .get_rrset(&zone(), set.name(), set.rtype())
            .await
            .unwrap()
            .unwrap();
        assert!(
            got.records().iter().all(RecordData::is_canonical),
            "{got:?}"
        );
        assert_eq!(&got, set);
    }
    mock.control()
        .insert_record("example.org", "alias", "CNAME", "example.org", 1800);
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
    for set in &sets {
        assert!(listing.rrsets.contains(set), "{set:?} {:?}", listing.rrsets);
    }
    let alias = rr(
        "alias.example.org",
        RecordType::CNAME,
        Some(1800),
        &["example.org."],
    );
    assert!(listing.rrsets.contains(&alias), "{:?}", listing.rrsets);
    for set in &sets {
        assert_eq!(
            client
                .delete_rrset(&zone(), set.name(), set.rtype(), Expect::Matches(set))
                .await
                .unwrap(),
            DeleteOutcome::Deleted,
            "{set:?}"
        );
    }
}

/// A listing whose `meta.total` changes between pages may have passed over a record: an
/// error, not a shorter listing.
#[tokio::test]
async fn digitalocean_listing_whose_total_changes_is_protocol() {
    let (mock, client) = setup().await;
    let record = |id: u32, name: &str| {
        format!(
            r#"{{"id":{id},"type":"A","name":"{name}","data":"192.0.2.1","priority":null,"port":null,"ttl":1800,"weight":null,"flags":null,"tag":null}}"#
        )
    };
    let first = format!(
        r#"{{"domain_records":[{},{}],"links":{{"pages":{{"next":"https://api.example.net/v2/domains/example.org/records?page=2"}}}},"meta":{{"total":3}}}}"#,
        record(1, "a"),
        record(2, "b")
    );
    let second = r#"{"domain_records":[],"links":{},"meta":{"total":2}}"#;
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(200, first));
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(200, second));
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

// ---- Served over DNS ---------------------------------------------------------------------------

/// What the mock holds, answered by a DNS mock through a link.
#[cfg(feature = "inspector")]
mod over_dns {
    use zonewright::{Expect, Provider, RecordType};
    use zonewright_mock::dns::{DnsMock, Role};
    use zonewright_mock::link::{LinkOptions, link};

    use super::common::link::{ask, is_absent, rd, txt_round_trip, values};
    use super::{NAME, add, rr, setup, zone};

    #[tokio::test]
    async fn digitalocean_txt_value_is_served_over_dns() {
        let (mock, client) = setup().await;
        // What the provider creates with a domain: its SOA is left to the DNS server, its NS
        // records are served.
        mock.control().insert_zone_defaults("example.org");
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = txt_round_trip(&mock, &client, &dns).await;
        // The API states names relative to the domain and host names in `data` in either
        // form; what is published is absolute with the trailing dot.
        for set in [
            rr(
                "www.example.org",
                RecordType::CNAME,
                Some(300),
                &["target.example.net."],
            ),
            rr(
                "example.org",
                RecordType::MX,
                Some(600),
                &["10 mx1.example.net.", "20 mx2.example.net."],
            ),
        ] {
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap();
        }
        mock.control()
            .insert_record("example.org", "alias", "CNAME", "@", 300);
        link.settled().await;
        assert_eq!(
            values(ask(dns.addr(), "www.example.org", RecordType::CNAME).await),
            [rd(RecordType::CNAME, "target.example.net.")]
        );
        assert_eq!(
            values(ask(dns.addr(), "alias.example.org", RecordType::CNAME).await),
            [rd(RecordType::CNAME, "example.org.")]
        );
        let mut mx = values(ask(dns.addr(), "example.org", RecordType::MX).await);
        mx.sort_by_key(|r| r.to_string());
        assert_eq!(
            mx,
            [
                rd(RecordType::MX, "10 mx1.example.net."),
                rd(RecordType::MX, "20 mx2.example.net."),
            ]
        );
        assert_eq!(
            values(ask(dns.addr(), "example.org", RecordType::NS).await).len(),
            3
        );
        assert_eq!(link.skipped(), 0);
    }

    /// TXT values the client writes as their text are published as the octets of that text: a
    /// space (also at either end), quotes, text outside ASCII, and a value of 300 octets in strings of 255 and 45,
    /// which compares equal to the one value written.
    #[tokio::test]
    async fn digitalocean_literal_txt_values_are_served_over_dns() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        let long = "x".repeat(300);
        let set = zonewright::RrSet::new(
            super::dn("www.example.org"),
            RecordType::TXT,
            None,
            [
                "two words",
                " leading space",
                "trailing space ",
                "say \"hi\"",
                "\"quoted\"",
                "café",
                long.as_str(),
            ]
            .iter()
            .map(|t| zonewright::Txt::new(*t).unwrap().to_data().unwrap()),
        )
        .unwrap();
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap();
        link.settled().await;
        let mut served = values(ask(dns.addr(), "www.example.org", RecordType::TXT).await);
        served.sort();
        assert_eq!(served, set.records());
        assert_eq!(link.skipped(), 0);
    }

    #[tokio::test]
    async fn digitalocean_reset_returns_the_mock_to_its_seed() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        add(&client, "before-reset").await.unwrap();
        link.settled().await;
        assert!(!is_absent(&ask(dns.addr(), NAME, RecordType::TXT).await));

        mock.control().reset();
        link.settled().await;
        assert!(mock.control().records().is_empty());
        let answer = ask(dns.addr(), NAME, RecordType::TXT).await;
        assert!(is_absent(&answer), "{answer:?}");
        assert!(mock.log().is_empty());

        add(&client, "after-reset").await.unwrap();
        assert_eq!(mock.control().txt_values(NAME), ["after-reset"]);
    }
}
