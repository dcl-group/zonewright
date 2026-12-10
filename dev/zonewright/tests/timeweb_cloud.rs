//! Tests of the Timeweb Cloud client (`timeweb_cloud`) against its mock.
#![cfg(feature = "timeweb_cloud")]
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
use zonewright::providers::timeweb_cloud::{
    TimewebCloud, TimewebCloudConfig, TimewebCloudCredentials,
};
use zonewright::{
    AddOutcome, AddedWhen, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind,
    Expect, Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl,
    SetOutcome, SkipReason, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::axum;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::echo::{EchoServer, Echoed, Render};
use zonewright_mock::timeweb_cloud::{
    Addressing, ListingScope, SUBDOMAIN_SPF, Seed, SubdomainForm, SubdomainRule, TimewebCloudMock,
};

use common::echo::{CANARY_KEY, CANARY_TOKEN, LogCapture, REDACTED, assert_clean, dialects};
use common::live::Dns;
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The token of the standard seed.
const TOKEN: &str = "test-only-token";

/// The owner name most tests write to.
const NAME: &str = "_acme-challenge.example.org";

/// Fault patterns of the mock's paths: the listings (`v1`), the create and the delete (`v2`).
const DOMAINS: &str = "/api/v1/domains";
const RECORDS: &str = "/api/v1/domains/*/dns-records";
const CREATE: &str = "/api/v2/domains/*/dns-records";
const RECORD: &str = "/api/v2/domains/*/dns-records/*";
/// The answer about one domain, with its subdomains.
const DOMAIN: &str = "/api/v1/domains/*";

/// The listing of [`NAME`] and the listing of the zone, as paths.
const NAME_LISTING: &str = "/api/v1/domains/_acme-challenge.example.org/dns-records";
const ZONE_LISTING: &str = "/api/v1/domains/example.org/dns-records";

fn zone() -> DomainName {
    dn("example.org")
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// Settings pointed at `base_url`, without pacing (`timeweb_cloud_requests_are_paced` tests it).
fn settings(base_url: String) -> TimewebCloudConfig {
    let mut config = TimewebCloudConfig::default();
    config.base_url = base_url;
    config.min_request_interval_ms = 0;
    config
}

fn credentials(token: &str) -> TimewebCloudCredentials {
    TimewebCloudCredentials::new(SecretString::from(token.to_owned()))
}

fn client_with(mock: &TimewebCloudMock, token: &str, ctx: &Context) -> TimewebCloud {
    TimewebCloud::new(settings(mock.base_url()), credentials(token), ctx).unwrap()
}

async fn setup() -> (TimewebCloudMock, TimewebCloud) {
    let mock = TimewebCloudMock::start(Seed::standard()).await;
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
fn writes(mock: &TimewebCloudMock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), CREATE) + log.count(Some("DELETE"), RECORD)
}

/// The settings JSON of `from_json` for `mock`.
fn settings_json(mock: &TimewebCloudMock) -> String {
    serde_json::json!({ "base_url": mock.base_url(), "min_request_interval_ms": 0 }).to_string()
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

assert_not_impl!(TimewebCloud: std::fmt::Display, serde::Serialize);
assert_not_impl!(TimewebCloudCredentials: std::fmt::Display, serde::Serialize);

/// What the echo's listings answer: no record, a record with a foreign value, a record with
/// the value `v1`, or a CNAME record.
#[derive(Clone, Copy)]
enum Existing {
    Nothing,
    Foreign,
    Ours,
    Cname,
}

/// A page of listing answers in the documented shape.
fn page(key: &str, items: serde_json::Value) -> Render {
    let count = items.as_array().map_or(0, Vec::len);
    let body = serde_json::json!({ "meta": {"total": count}, key: items });
    Arc::new(move |_: &Echoed| (StatusCode::OK, axum::Json(body.clone())).into_response())
}

/// A renderer that answers the reads named by `normal` like the API and every other request
/// with `errors`. `normal` has the `GET` paths: the domain listing (`domains`), and, when
/// `records` is given, the domain's answer and every record listing, which `records` fills.
fn answering(errors: Render, domains: bool, records: Option<Existing>) -> Render {
    let domain_page = page(
        "domains",
        serde_json::json!([{"id": 1, "fqdn": "example.org"}]),
    );
    let record_page = |existing: Existing| {
        let items = match existing {
            Existing::Nothing => serde_json::json!([]),
            Existing::Foreign => serde_json::json!([{
                "id": 1001, "type": "TXT", "ttl": 60,
                "data": {"subdomain": "_acme-challenge", "value": "foreign"}
            }]),
            Existing::Ours => serde_json::json!([{
                "id": 1001, "type": "TXT", "ttl": 60,
                "data": {"subdomain": "_acme-challenge", "value": "v1"}
            }]),
            Existing::Cname => serde_json::json!([{
                "id": 1001, "type": "CNAME", "ttl": 60,
                "data": {"subdomain": "_acme-challenge", "value": "old.example.net"}
            }]),
        };
        page("dns_records", items)
    };
    let record_page = records.map(record_page);
    // The domain's answer, with the name the record pages show as its subdomain.
    let domain: Render = Arc::new(|_: &Echoed| {
        let body = serde_json::json!({"domain": {
            "fqdn": "example.org",
            "subdomains": [{"id": 1, "fqdn": NAME}],
        }});
        (StatusCode::OK, axum::Json(body)).into_response()
    });
    Arc::new(move |e: &Echoed| {
        if e.method == Method::GET {
            if domains && e.path.ends_with("/v1/domains") {
                return domain_page(e);
            }
            if record_page.is_some() && e.path.ends_with("/v1/domains/example.org") {
                return domain(e);
            }
            if let Some(records) = &record_page
                && e.path.ends_with("/dns-records")
            {
                return records(e);
            }
        }
        errors(e)
    })
}

fn echo_client(echo: &EchoServer, ctx: &Context) -> TimewebCloud {
    let config = settings(echo.url("/api"));
    TimewebCloud::new(config, credentials(CANARY_TOKEN), ctx).unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Write {
    Add,
    Remove,
}

/// `check` and a write against an echo that quotes every request back: no canary in any error,
/// `ZoneCheck::detail` or `Debug`, and the write's error shows the redaction.
async fn echo_round(label: &str, client: &TimewebCloud, write: Write) {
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

/// `check` and the writes against an echo, for every dialect. Five kinds of request reach it: the
/// domain listing (the credentials probe and `list_zones`), the zone read of `check`, the record
/// listing, the create and the delete.
#[tokio::test]
async fn timeweb_cloud_secret_echo() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    for dialect in dialects() {
        // The credentials probe is the echo.
        for status in [400, 401] {
            let label = format!("{} {:?} {status} probe", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status));
            let client = echo_client(&echo, &ctx);
            echo_round(&label, &client, Write::Add).await;
            assert!(echo.api_requests() > 0, "{label}: the API was not reached");
            let e = client.list_zones().await.unwrap_err();
            assert_clean(&label, &format!("{e} | {e:?}"), &[CANARY_TOKEN]);
        }
        // The probe is answered; the zone read is the echo.
        for status in [400, 401, 403] {
            let label = format!("{} {:?} {status} zone", dialect.name, dialect.spelling);
            echo.reset(
                dialect
                    .echo(status)
                    .render(answering(dialect.render.clone(), true, None)),
            );
            let client = echo_client(&echo, &ctx);
            let e = client.check(&[zone()]).await.unwrap_err();
            let text = format!("{e} | {e:?} | {client:?}");
            assert_clean(&label, &text, &[CANARY_TOKEN]);
            assert!(
                echo.log().count(Some("GET"), RECORDS) > 0,
                "{label}: the zone read did not reach the echo"
            );
        }
        // The listings answer normally, so the write itself reaches the echo: a create (with
        // and without a foreign record at the name) and a delete. A 500 to an idempotent read
        // is retried with real back-off sleeps, which adds seconds per dialect without
        // coverage: the reads never get it, and neither does the delete.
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
                echo.reset(dialect.echo(status).render(answering(
                    dialect.render.clone(),
                    true,
                    Some(existing),
                )));
                let client = echo_client(&echo, &ctx);
                echo_round(&label, &client, write).await;
                let (method, path) = match write {
                    Write::Add => ("POST", CREATE),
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
async fn timeweb_cloud_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.token = CANARY_TOKEN.into();
    let mock = TimewebCloudMock::start(seed).await;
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

    mock.faults().push(Fault::on("POST", CREATE).status(500));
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
            "timeweb_cloud logs and errors",
            text,
            &[CANARY_TOKEN, CANARY_KEY],
        );
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request: another zone, a name that merely ends
/// with the zone's text, the zone's text inside another name, and a sibling zone.
#[tokio::test]
async fn timeweb_cloud_name_outside_zone_sends_nothing() {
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

/// A value the API refuses or would change (observed against the live API on 2026-12-06: `"`,
/// `\` and text outside ASCII are refused, spaces at the ends are trimmed), two spaces in a row
/// (not observed) and a TTL outside the range are refused before any request.
#[tokio::test]
async fn timeweb_cloud_invalid_input_sends_nothing() {
    let (mock, client) = setup().await;
    for value in [
        " lead",
        "trail ",
        "two  spaces",
        "quo\"te",
        "back\\slash",
        "caf\u{e9}",
        "tab\there",
    ] {
        let e = add(&client, value).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value}: {e:?}");
        let e = remove(&client, value).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value}: {e:?}");
    }
    // The API refuses 0 (observed on 2026-12-07); 1 to 2147483647 it takes.
    for ttl in [0] {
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
async fn timeweb_cloud_add_is_idempotent() {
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
    assert_eq!(mock.log().count(Some("POST"), CREATE), 2);
    assert_eq!(mock.control().txt_values(NAME), ["AAA", "BBB"]);
}

/// Removing an absent value next to foreign ones writes nothing; adding and removing our value
/// leaves the foreign records and their TTLs as they were. A single foreign value is never a
/// reason to delete anything.
/// Two writers add one value at once (observed against the live API on 2026-12-07: of two
/// clients of different contexts, one create was `201` and the other `409` `dns_record_exists`
/// "Record already exists"). The mock refuses a TXT record whose value is at the name already;
/// the client that is refused reads again, finds the value and reports the add as done. A `409`
/// after which the value is not there is the refusal it is.
#[tokio::test]
async fn timeweb_cloud_a_value_another_writer_added_meanwhile_counts_as_added() {
    const CREATE_AT_NAME: &str = "/api/v2/domains/_acme-challenge.example.org/dns-records";
    let (mock, client) = setup().await;
    let control = mock.control();
    // The other writer's create lands between this client's read and its create.
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("POST", CREATE_AT_NAME).run(move || {
            hook.insert_record("example.org", "_acme-challenge", "TXT", "AAA", Some(600));
        }));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    let create = mock
        .log()
        .matching(Some("POST"), CREATE_AT_NAME)
        .pop()
        .unwrap();
    assert_eq!(create.status, Some(409));
    assert_eq!(control.txt_values(NAME), ["AAA"]);

    // Two clients of different contexts at once: both succeed, the value is there once.
    let other = client_with(&mock, TOKEN, &context());
    let (a, b) = tokio::join!(add(&client, "BBB"), add(&other, "BBB"));
    assert!(a.is_ok() && b.is_ok(), "{a:?} {b:?}");
    assert_eq!(control.txt_values(NAME), ["AAA", "BBB"]);

    // A `409` after which the value is not at the name stays the refusal.
    mock.faults()
        .push(Fault::on("POST", CREATE_AT_NAME).respond(
        409,
        r#"{"status_code":409,"error_code":"dns_record_exists","message":"Record already exists"}"#,
    ));
    let e = add(&client, "CCC").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(!e.maybe_applied());
    assert_eq!(control.txt_values(NAME), ["AAA", "BBB"]);
}

#[tokio::test]
async fn timeweb_cloud_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "TXT", "foreign-1", Some(600));
    control.insert_record("example.org", NAME, "TXT", "foreign-2", Some(900));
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
    let ours_id = original.len();
    let deletes = mock.log().matching(Some("DELETE"), RECORD);
    assert_eq!(deletes.len(), 1);
    assert!(
        original
            .iter()
            .all(|r| !deletes[0].path.ends_with(&format!("/{}", r.id))),
        "{ours_id}: the delete named a foreign record"
    );

    // A single foreign value: nothing is deleted.
    let other = "_acme-challenge.www.example.org";
    control.insert_record("example.org", other, "TXT", "foreign", Some(60));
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
async fn timeweb_cloud_other_types_at_the_name_are_untouched() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "A", "192.0.2.1", Some(300));
    control.insert_record("example.org", NAME, "CNAME", "AAA", Some(300));
    control.insert_record("example.org", "other.example.org", "TXT", "AAA", Some(300));
    let original = control.records();
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(control.records(), original);
}

#[tokio::test]
async fn timeweb_cloud_remove_last_value_deletes_rrset() {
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
async fn timeweb_cloud_remove_is_idempotent() {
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
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 2);
}

/// Every record with the value is removed (a duplicate made by a writer outside the process),
/// and nothing else.
#[tokio::test]
async fn timeweb_cloud_remove_deletes_every_copy_of_the_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "TXT", "AAA", Some(60));
    control.insert_record("example.org", NAME, "TXT", "foreign", Some(60));
    control.insert_record("example.org", NAME, "TXT", "AAA", Some(60));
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
async fn timeweb_cloud_concurrent_adds_are_serialized() {
    let mock = TimewebCloudMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, TOKEN, &ctx);
    let b = client_with(&mock, TOKEN, &ctx);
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
async fn timeweb_cloud_foreign_value_added_between_read_and_write_survives() {
    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", CREATE).run(move || {
        hook.insert_record("example.org", NAME, "TXT", "foreign", Some(600));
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
    assert_eq!(mock.control().records()[0].ttl, Some(600));
}

/// The domain is deleted and created again between the read and the delete: the delete is
/// answered 404, and the removal never reports success for a value that is still published. A
/// record that is gone for another reason is a success.
#[tokio::test]
async fn timeweb_cloud_delete_not_found_reads_again() {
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
async fn timeweb_cloud_writes_are_sent_once() {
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

    mock.faults().push(Fault::on("POST", CREATE).status(401));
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
                hook.insert_record("example.org", NAME, "TXT", "AAA", Some(60));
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
    mock.faults().push(Fault::on("POST", CREATE).respond(
        400,
        r#"{"status_code":400,"error_code":"bad_request","message":"refused","response_id":"r"}"#,
    ));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(posts(), 5);
}

/// The delete of one record by its identifier is the one write that is repeated: a 502 is
/// retried, and a retry that finds the record gone is a success. A rate limit with a long wait
/// and a rejected token are not repeated.
#[tokio::test]
async fn timeweb_cloud_delete_by_id_is_retried() {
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

// ---- Names and subdomains ----------------------------------------------------------------------

/// The client keeps no memory: a client of another context removes a record it did not create,
/// found in the listings it reads.
#[tokio::test]
async fn timeweb_cloud_a_client_of_another_context_removes_the_record() {
    let mock = TimewebCloudMock::start(Seed::standard()).await;
    let a = client_with(&mock, TOKEN, &context());
    add(&a, "AAA").await.unwrap();
    let b = client_with(&mock, TOKEN, &context());
    assert_eq!(
        remove(&b, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().records().is_empty());
}

/// The API changes a record in place under the same identifier. A record this process created
/// and someone else then changed to another value is not ours any more and is not deleted.
#[tokio::test]
async fn timeweb_cloud_a_record_changed_in_place_is_not_removed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    add(&client, "AAA").await.unwrap();
    let id = control.records()[0].id;
    control.update_record(id, "foreign");
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 0);
    assert_eq!(control.txt_values(NAME), ["foreign"]);
}

/// A name that is not a subdomain: the domain's answer does not state it, so its listing is not
/// read; the zone's listing has no record at the name. An add creates the record at the name,
/// and a name that begins with an underscore, as a challenge name does, does not become a
/// subdomain by it (observed against the live API on 2026-12-06); a removal sends no write.
#[tokio::test]
async fn timeweb_cloud_a_name_that_is_not_a_subdomain_yet_has_no_records() {
    let (mock, client) = setup().await;
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 0);
    let paths: Vec<_> = mock
        .log()
        .matching(Some("GET"), RECORDS)
        .iter()
        .map(|r| (r.path.clone(), r.query.clone().unwrap()))
        .collect();
    assert_eq!(
        paths,
        [(ZONE_LISTING.to_owned(), "limit=100&offset=0".to_owned())]
    );
    assert_eq!(mock.log().count(Some("GET"), DOMAIN), 1);
    assert!(mock.control().subdomains().is_empty());
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert!(mock.control().subdomains().is_empty());
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
    assert_eq!(mock.log().count(Some("POST"), "/api/v1/**"), 0);
}

/// The provider answers "not found" to a create at a name that is not a subdomain yet and whose
/// leftmost label does not begin with an underscore (observed against the live API on
/// 2026-12-06): the zone exists, so the subdomain is added and the create sent once more. A
/// refusal of the subdomain is the operation's error and nothing is written. When the zone is
/// gone too, the error is `ZoneNotFound`.
#[tokio::test]
async fn timeweb_cloud_a_create_answered_not_found_is_told_apart() {
    const WWW: &str = "www.example.org";
    const ADD_SUBDOMAIN: &str = "/api/v1/domains/example.org/subdomains/www";
    let (mock, client) = setup().await;
    let add = |value: &'static str| {
        let client = &client;
        async move {
            client
                .add_txt_value(&zone(), &dn(WWW), &txt(value), None)
                .await
        }
    };
    mock.faults()
        .push(Fault::on("POST", ADD_SUBDOMAIN).status(400));
    let e = add("AAA").await.unwrap_err();
    match &e {
        Error::Rejected { status, .. } => assert_eq!(*status, Some(400)),
        other => panic!("{other:?}"),
    }
    // Nothing was changed: the create and the subdomain were both refused.
    assert!(!e.maybe_applied());
    assert_eq!(mock.log().count(Some("POST"), CREATE), 1);
    assert_eq!(mock.log().count(Some("POST"), ADD_SUBDOMAIN), 1);
    assert!(mock.control().records().is_empty());

    assert_eq!(add("AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.log().count(Some("POST"), CREATE), 3);
    assert_eq!(mock.log().count(Some("POST"), ADD_SUBDOMAIN), 2);
    assert_eq!(mock.control().subdomains(), [WWW]);
    // The provider's TXT record of the new subdomain stays beside the value.
    assert_eq!(mock.control().txt_values(WWW), [SUBDOMAIN_SPF, "AAA"]);
    // The subdomain exists now: the next create goes through at once.
    assert_eq!(add("BBB").await.unwrap(), AddOutcome::Appended);
    assert_eq!(mock.log().count(Some("POST"), CREATE), 4);
    assert_eq!(mock.log().count(Some("POST"), ADD_SUBDOMAIN), 2);

    // The domain is deleted between the read and the create.
    mock.faults().push(Fault::on("POST", CREATE).status(404));
    mock.faults()
        .push(Fault::on("GET", ZONE_LISTING).skip(1).status(404));
    let e = add("CCC").await.unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    assert_eq!(mock.log().count(Some("POST"), CREATE), 5);
    assert_eq!(mock.log().count(Some("POST"), ADD_SUBDOMAIN), 2);
}

/// A name that begins with an underscore cannot be made a subdomain (observed against the live
/// API on 2026-12-06: `400` `bad_subdomain_name`) and was never seen to need one, so a create
/// there that is answered "not found" in a zone that exists is the operation's error as it is:
/// the client does not ask for a subdomain.
#[tokio::test]
async fn timeweb_cloud_no_subdomain_is_asked_for_at_an_underscore_name() {
    let (mock, client) = setup().await;
    mock.control().set_subdomain_rule(SubdomainRule::Required);
    let e = add(&client, "AAA").await.unwrap_err();
    match &e {
        Error::Rejected { status, code, .. } => {
            assert_eq!(*status, Some(404));
            assert_eq!(code.as_ref().map(|c| c.as_str()), Some("domain_not_found"));
        }
        other => panic!("{other:?}"),
    }
    assert!(!e.maybe_applied());
    assert_eq!(mock.log().count(Some("POST"), CREATE), 1);
    assert_eq!(mock.log().count(Some("POST"), "/api/v1/**"), 0);
    assert!(mock.control().records().is_empty());
    // The mock refuses the call as the live API does.
    let url = format!(
        "{}/v1/domains/example.org/subdomains/_acme-challenge",
        mock.base_url()
    );
    let answer = raw(Method::POST, url, None).await;
    assert_eq!(
        (answer.0, answer.1["error_code"].as_str()),
        (400, Some("bad_subdomain_name"))
    );
}

/// The listing of a name below the zone that states a record without a name cannot say whether
/// the record is at that name or at the zone itself: the operation fails and writes nothing.
/// The same record in the listing of the zone is at the zone.
#[tokio::test]
async fn timeweb_cloud_a_subdomain_listing_without_names_is_protocol() {
    let (mock, client) = setup().await;
    mock.control().insert_subdomain("example.org", NAME);
    for stated in ["null", r#""""#, r#""@""#] {
        let body = format!(
            r#"{{"meta":{{"total":1}},"dns_records":[{{"id":7,"type":"TXT","ttl":60,"data":{{"subdomain":{stated},"value":"AAA"}}}}]}}"#
        );
        mock.faults()
            .push(Fault::on("GET", NAME_LISTING).respond(200, body.clone()));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{stated}: {e:?}");
        mock.faults()
            .push(Fault::on("GET", NAME_LISTING).respond(200, body.clone()));
        let e = remove(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{stated}: {e:?}");
        // The record-level read of any name, and the zone listing, use the same listings.
        for owner in [name(), zone()] {
            mock.faults()
                .push(Fault::on("GET", NAME_LISTING).respond(200, body.clone()));
            let e = client
                .get_rrset(&zone(), &owner, RecordType::TXT)
                .await
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Protocol, "{stated} {owner}: {e:?}");
        }
        mock.faults()
            .push(Fault::on("GET", NAME_LISTING).respond(200, body.clone()));
        let e = client.list_rrsets(&zone()).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{stated}: {e:?}");
        assert_eq!(writes(&mock), 0);

        mock.faults()
            .push(Fault::on("GET", ZONE_LISTING).respond(200, body.clone()));
        assert_eq!(
            client
                .add_txt_value(&zone(), &zone(), &txt("AAA"), None)
                .await
                .unwrap(),
            AddOutcome::AlreadyPresent,
            "{stated}"
        );
    }
}

/// A listing answer that holds `records`, all on one page.
fn listing_body(records: &[serde_json::Value]) -> String {
    serde_json::json!({"meta": {"total": records.len()}, "dns_records": records}).to_string()
}

/// A listed record with TTL 60.
fn listed(id: u64, rtype: &str, subdomain: &str, value: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id, "type": rtype, "ttl": 60,
        "data": {"subdomain": subdomain, "value": value}
    })
}

/// Answers the listing of the zone with `zone` and the listing of [`NAME`] (a subdomain) with
/// `name` until the faults are cleared.
fn serve_listings(mock: &TimewebCloudMock, zone: &[serde_json::Value], name: &[serde_json::Value]) {
    mock.control().insert_subdomain("example.org", NAME);
    mock.faults().clear();
    mock.faults().push(
        Fault::on("GET", ZONE_LISTING)
            .always()
            .respond(200, listing_body(zone)),
    );
    mock.faults().push(
        Fault::on("GET", NAME_LISTING)
            .always()
            .respond(200, listing_body(name)),
    );
}

/// Every operation at [`NAME`], and the zone listing, fails with `Protocol` and writes nothing.
async fn assert_every_operation_is_protocol(
    mock: &TimewebCloudMock,
    client: &TimewebCloud,
    label: &str,
) {
    let kinds = [
        add(client, "AAA").await.map(|_| ()),
        remove(client, "AAA").await.map(|_| ()),
        client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .map(|_| ()),
        client
            .set_rrset(
                &zone(),
                &rr(NAME, RecordType::TXT, None, &["\"BBB\""]),
                Expect::Any,
            )
            .await
            .map(|_| ()),
        client
            .delete_rrset(&zone(), &name(), RecordType::TXT, Expect::Any)
            .await
            .map(|_| ()),
        client.list_rrsets(&zone()).await.map(|_| ()),
    ]
    .map(|result| result.map_err(|e| e.kind()));
    assert_eq!(kinds, [Err(ErrorKind::Protocol); 6], "{label}");
    assert_eq!(record_writes(mock), 0);
}

/// One identifier at two names is refused, also when only the listings of different names
/// disagree. The first case is what a listing of a subdomain that states names relative to
/// that subdomain, rather than to the zone, looks like next to the zone's listing: the zone's
/// listing places the record at `_acme-challenge._acme-challenge.example.org`, the listing of
/// `_acme-challenge.example.org` states it as `_acme-challenge`.
#[tokio::test]
async fn timeweb_cloud_one_record_at_two_names_is_protocol() {
    let (mock, client) = setup().await;
    for zone_name in ["_acme-challenge._acme-challenge", "other"] {
        serve_listings(
            &mock,
            &[listed(7, "TXT", zone_name, "AAA")],
            &[listed(7, "TXT", "_acme-challenge", "AAA")],
        );
        assert_every_operation_is_protocol(&mock, &client, zone_name).await;
    }
    // The same record in both listings is one record.
    serve_listings(
        &mock,
        &[listed(7, "TXT", "_acme-challenge", "AAA")],
        &[listed(7, "TXT", "_acme-challenge", "AAA")],
    );
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    let read = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records().len(), 1);
    assert_eq!(record_writes(&mock), 0);
}

/// One identifier for two different records (another type, another value) is refused: the
/// description does not say that identifiers are unique across types, and taking the second
/// for a copy of the first would hide it from every read.
#[tokio::test]
async fn timeweb_cloud_one_identifier_for_two_records_is_protocol() {
    let (mock, client) = setup().await;
    for (zone_record, name_record) in [
        (
            listed(7, "A", "_acme-challenge", "192.0.2.1"),
            listed(7, "TXT", "_acme-challenge", "AAA"),
        ),
        (
            listed(7, "A", "_acme-challenge", "192.0.2.1"),
            listed(7, "TXT", "_acme-challenge", "192.0.2.1"),
        ),
        (
            listed(7, "TXT", "_acme-challenge", "OTHER"),
            listed(7, "TXT", "_acme-challenge", "AAA"),
        ),
    ] {
        serve_listings(
            &mock,
            std::slice::from_ref(&zone_record),
            std::slice::from_ref(&name_record),
        );
        assert_every_operation_is_protocol(&mock, &client, "two listings").await;
        // Both in the zone's listing alone.
        serve_listings(&mock, &[zone_record, name_record], &[]);
        assert_every_operation_is_protocol(&mock, &client, "one listing").await;
    }
}

/// Listings of one operation that prove different forms are refused: the zone's listing states
/// `www` (only relative to the zone), the listing of [`NAME`] states its record as the full name
/// (its relative reading is not at or below [`NAME`]).
#[tokio::test]
async fn timeweb_cloud_two_forms_across_listings_are_protocol() {
    let (mock, client) = setup().await;
    serve_listings(
        &mock,
        &[listed(1, "A", "www", "192.0.2.1")],
        &[listed(2, "TXT", NAME, "AAA")],
    );
    assert_every_operation_is_protocol(&mock, &client, "two forms").await;
    // Each listing alone proves its form, and the record is read.
    serve_listings(&mock, &[], &[listed(2, "TXT", NAME, "AAA")]);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    serve_listings(
        &mock,
        &[listed(1, "A", "www", "192.0.2.1")],
        &[listed(2, "TXT", "_acme-challenge", "AAA")],
    );
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(record_writes(&mock), 0);
}

/// The listing of a subdomain that holds a record that is not at or below it in any reading
/// (`mail` in the listing of [`NAME`]) is refused, never read as a record elsewhere.
#[tokio::test]
async fn timeweb_cloud_a_subdomain_record_outside_it_is_protocol() {
    let (mock, client) = setup().await;
    for stated in ["mail", "mail.example.org"] {
        serve_listings(&mock, &[], &[listed(7, "TXT", stated, "AAA")]);
        assert_every_operation_is_protocol(&mock, &client, stated).await;
    }
}

// ---- Requests, names and TTLs ------------------------------------------------------------------

/// The requests as the documentation and lego describe them: the token in `Authorization`, the
/// domain's answer and the listings with their paging, the `v2` create at the name with `type` and `value` and
/// nothing else, the `v2` delete by identifier at the name. The apex is written at the domain.
/// The deprecated `v1` writes are never sent.
#[tokio::test]
async fn timeweb_cloud_request_shapes() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    let log = mock.log();
    let reads: Vec<String> = log
        .matching(Some("GET"), "/api/**")
        .iter()
        .map(|r| format!("{}?{}", r.path, r.query.clone().unwrap_or_default()))
        .collect();
    assert_eq!(
        reads,
        [
            "/api/v1/domains/example.org?".to_owned(),
            format!("{ZONE_LISTING}?limit=100&offset=0"),
        ]
    );
    let list = log.matching(Some("GET"), RECORDS).remove(0);
    assert_eq!(list.header("authorization"), Some("Bearer test-only-token"));
    let post = log.matching(Some("POST"), CREATE).pop().unwrap();
    assert_eq!(
        post.path,
        "/api/v2/domains/_acme-challenge.example.org/dns-records"
    );
    assert_eq!(post.header("authorization"), Some("Bearer test-only-token"));
    assert_eq!(
        post.body_json().unwrap(),
        serde_json::json!({ "type": "TXT", "value": "AAA", "ttl": 600 })
    );
    let id = mock.control().records()[0].id;
    remove(&client, "AAA").await.unwrap();
    let delete = log.matching(Some("DELETE"), RECORD).pop().unwrap();
    assert_eq!(
        delete.path,
        format!("/api/v2/domains/_acme-challenge.example.org/dns-records/{id}")
    );
    assert!(delete.body.is_empty());

    // The name is no subdomain, so a read still lists the zone only.
    log.clear();
    client
        .add_txt_value(&zone(), &zone(), &txt("AAA"), None)
        .await
        .unwrap();
    let lists: Vec<String> = log
        .matching(Some("GET"), RECORDS)
        .iter()
        .map(|r| r.path.clone())
        .collect();
    assert_eq!(lists, [ZONE_LISTING]);
    let post = log.matching(Some("POST"), CREATE).pop().unwrap();
    assert_eq!(post.path, "/api/v2/domains/example.org/dns-records");
    let id = mock.control().records()[0].id;
    client
        .remove_txt_value(&zone(), &zone(), &txt("AAA"))
        .await
        .unwrap();
    let delete = log.matching(Some("DELETE"), RECORD).pop().unwrap();
    assert_eq!(
        delete.path,
        format!("/api/v2/domains/example.org/dns-records/{id}")
    );
    assert!(mock.control().records().is_empty());

    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        assert_eq!(log.count(Some(method), "/api/v1/**"), 0, "{method}");
    }
}

/// Records are read back whatever the form of the stated name: the observed listings, and the
/// forms the description allows that were not observed, relative or the full name, where a
/// create makes the name a subdomain. The apex is the zone's own name; the name's own listing
/// proves the form of the full names (see `timeweb_cloud_ambiguous_names_are_never_guessed` for
/// a zone where nothing proves it).
#[tokio::test]
async fn timeweb_cloud_names_in_either_form() {
    for form in [
        SubdomainForm::Observed,
        SubdomainForm::Relative,
        SubdomainForm::Full,
        SubdomainForm::OwnFqdn,
    ] {
        let (mock, client) = setup().await;
        mock.control().set_subdomain_form(form);
        if form != SubdomainForm::Observed {
            mock.control().set_subdomain_rule(SubdomainRule::Created);
        }
        for (owner, stored) in [(name(), "_acme-challenge"), (zone(), "")] {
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
                    .any(|r| r.subdomain == stored && r.value == "AAA"),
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

/// The listing has no filter: neighbors (`x.<name>`, `<name>.x`, the same label in another
/// zone-level position) come with it and are skipped, so a value of a neighbor is neither taken
/// for ours nor removed.
#[tokio::test]
async fn timeweb_cloud_exact_name_match_skips_neighbors() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record(
        "example.org",
        "x._acme-challenge.example.org",
        "TXT",
        "AAA",
        Some(60),
    );
    control.insert_record(
        "example.org",
        "_acme-challenge.example.org.sub",
        "TXT",
        "AAA",
        Some(60),
    );
    control.insert_record("example.org", "_acme-challenge", "A", "192.0.2.1", Some(60));
    control.insert_record("example.org", "example.org", "TXT", "AAA", Some(60));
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

/// A TTL is always sent: the TTL of a new record is the caller's, else the configured one,
/// which is 600 by default, what the provider itself gives a record written without one
/// (observed against the live API on 2026-12-06); a value added to an existing set gets the set's TTL as read (the
/// smallest), whatever the caller asks.
#[tokio::test]
async fn timeweb_cloud_ttl_policy() {
    let mock = TimewebCloudMock::start(Seed::standard()).await;
    let plain = client_with(&mock, TOKEN, &context());
    let mut config = settings(mock.base_url());
    config.ttl = RrsetTtl::from_secs(120).unwrap();
    let configured = TimewebCloud::new(config, credentials(TOKEN), &context()).unwrap();
    // The TTL of the value `v` (a new subdomain also holds the provider's TXT record).
    let ttl = |name: &str| {
        mock.control()
            .txt_records(name)
            .into_iter()
            .find(|r| r.value == "v")
            .unwrap()
            .ttl
    };
    let on = |label: &str| dn(&format!("{label}.example.org"));

    plain
        .add_txt_value(&zone(), &on("a"), &txt("v"), None)
        .await
        .unwrap();
    assert_eq!(ttl("a.example.org"), Some(600));
    let post = mock.log().matching(Some("POST"), CREATE).pop().unwrap();
    assert_eq!(post.body_json().unwrap()["ttl"], 600);

    configured
        .add_txt_value(&zone(), &on("b"), &txt("v"), None)
        .await
        .unwrap();
    assert_eq!(ttl("b.example.org"), Some(120));
    configured
        .add_txt_value(
            &zone(),
            &on("c"),
            &txt("v"),
            Some(RrsetTtl::from_secs(300).unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(ttl("c.example.org"), Some(300));

    let control = mock.control();
    control.insert_record("example.org", NAME, "TXT", "foreign-1", Some(900));
    control.insert_record("example.org", NAME, "TXT", "foreign-2", Some(700));
    configured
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
        .find(|r| r.value == "ours")
        .unwrap();
    assert_eq!(ours.ttl, Some(700));
}

/// A record whose TTL the API does not state (a form the schema allows and the live API was not
/// seen to give): a value that joins it at the name is created with the `ttl` setting, since
/// every create states a TTL.
#[tokio::test]
async fn timeweb_cloud_a_value_joining_a_record_without_a_ttl_gets_the_setting() {
    let mock = TimewebCloudMock::start(Seed::standard()).await;
    mock.control().set_default_ttl(None);
    let mut config = settings(mock.base_url());
    config.ttl = RrsetTtl::from_secs(120).unwrap();
    let client = TimewebCloud::new(config, credentials(TOKEN), &context()).unwrap();
    mock.control()
        .insert_record("example.org", NAME, "TXT", "foreign", None);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);
    let post = mock.log().matching(Some("POST"), CREATE).pop().unwrap();
    assert_eq!(post.body_json().unwrap()["ttl"], 120);
}

/// Identifiers as whole floats are read and are deleted by their integer form; a record listed
/// without an identifier is never deleted, and the removal says why.
#[tokio::test]
async fn timeweb_cloud_identifiers_in_the_listing() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_float_ids(true);
    add(&client, "AAA").await.unwrap();
    let id = control.records()[0].id;
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    let delete = mock.log().matching(Some("DELETE"), RECORD).pop().unwrap();
    assert_eq!(
        delete.path,
        format!("/api/v2/domains/_acme-challenge.example.org/dns-records/{id}")
    );

    control.set_float_ids(false);
    let nameless = control.insert_record("example.org", NAME, "TXT", "BBB", Some(60));
    control.set_null_id(nameless);
    let before = mock.log().count(Some("DELETE"), RECORD);
    let e = remove(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), before);
    assert_eq!(control.txt_values(NAME), ["BBB"]);
    // The value is still seen, so it is not added again.
    assert_eq!(
        add(&client, "BBB").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
}

// ---- Listings ----------------------------------------------------------------------------------

/// Pages are fetched by offset until the total is reached. A value on the last page is found,
/// and a record with the value on a later page than a foreign one is the one removed.
#[tokio::test]
async fn timeweb_cloud_listing_pages_by_offset() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_page_cap(1);
    control.insert_record("example.org", NAME, "TXT", "foreign-1", Some(60));
    control.insert_record("example.org", NAME, "TXT", "foreign-2", Some(60));
    control.insert_record("example.org", NAME, "TXT", "AAA", Some(60));
    control.insert_record("example.org", &format!("x.{NAME}"), "TXT", "AAA", Some(60));
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    // Each listing, page by page: the zone's, which holds the TXT records of every name (four
    // records), and that of the one subdomain, the name below the challenge name, which holds
    // no record of another type. The challenge name is no subdomain and is not listed.
    let gets = mock.log().matching(Some("GET"), RECORDS);
    let queries: Vec<_> = gets
        .iter()
        .map(|r| format!("{} {}", r.path, r.query.clone().unwrap()))
        .collect();
    let pages = |path: &str, n: usize| {
        (0..n)
            .map(|i| format!("{path} limit=100&offset={i}"))
            .collect::<Vec<_>>()
    };
    let expected = [
        pages(ZONE_LISTING, 4),
        pages(
            "/api/v1/domains/x._acme-challenge.example.org/dns-records",
            1,
        ),
    ]
    .concat();
    assert_eq!(queries, expected);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.txt_values(NAME), ["foreign-1", "foreign-2"]);
    assert_eq!(control.txt_values(&format!("x.{NAME}")), ["AAA"]);
}

/// A listing that stops short of the total it states, lacks the total or the list, or has an
/// empty page before its end is an error, never a shorter result; nothing is written after it.
#[tokio::test]
async fn timeweb_cloud_truncated_listing_is_protocol() {
    let (mock, client) = setup().await;
    let record = r#"{"id":1,"type":"TXT","ttl":60,"data":{"subdomain":"_acme-challenge","value":"foreign"}}"#;
    for body in [
        // Ends before the total.
        format!(r#"{{"meta":{{"total":3}},"dns_records":[{record}]}}"#),
        // No total.
        format!(r#"{{"dns_records":[{record}]}}"#),
        format!(r#"{{"meta":{{}},"dns_records":[{record}]}}"#),
        // No list.
        r#"{"meta":{"total":0}}"#.to_owned(),
        r#"{"meta":{"total":0},"dns_records":null}"#.to_owned(),
        // A record without its type.
        r#"{"meta":{"total":1},"dns_records":[{"id":1,"data":{"value":"x"}}]}"#.to_owned(),
        // An empty page before the end.
        r#"{"meta":{"total":1},"dns_records":[]}"#.to_owned(),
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
    let zones = r#"{"meta":{"total":3},"domains":[{"fqdn":"example.org"}]}"#;
    mock.faults()
        .push(Fault::on("GET", DOMAINS).respond(200, zones));
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

#[tokio::test]
async fn timeweb_cloud_list_zones_pages_by_offset() {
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
    let queries: Vec<_> = mock
        .log()
        .matching(Some("GET"), DOMAINS)
        .iter()
        .map(|r| r.query.clone().unwrap())
        .collect();
    assert_eq!(
        queries,
        [
            "limit=100&offset=0",
            "limit=100&offset=1",
            "limit=100&offset=2"
        ]
    );
}

/// A listing with more records than one page is read in full by a client that never saw the
/// records created: the identifiers come from the listing.
#[tokio::test]
async fn timeweb_cloud_a_new_client_finds_the_records_in_a_long_listing() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for i in 0..7 {
        control.insert_record("example.org", &format!("n{i}.{NAME}"), "TXT", "x", Some(60));
    }
    control.set_page_cap(3);
    add(&client, "AAA").await.unwrap();
    let again = client_with(&mock, TOKEN, &context());
    assert_eq!(
        add(&again, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        remove(&again, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.txt_values(NAME).is_empty());
    assert_eq!(control.records().len(), 7);
}

// ---- check -------------------------------------------------------------------------------------

/// `check` reads the account's domains on every call, so a token revoked in between is noticed,
/// and looks every zone up afresh.
#[tokio::test]
async fn timeweb_cloud_check_exercises_the_credentials() {
    let (mock, client) = setup().await;
    let report = client.check(&[zone(), dn("missing.test")]).await.unwrap();
    assert!(report.credentials_verified);
    assert!(report.zones[0].found && report.zones[0].detail.is_none());
    assert!(!report.zones[1].found);
    client.check(&[]).await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), DOMAINS), 2);
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 2);

    // The credentials probe is refused: no zone is asked for.
    mock.faults().push(Fault::on("GET", DOMAINS).status(401));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    mock.faults().push(Fault::on("GET", DOMAINS).status(403));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    // Another refusal of the probe is the provider's refusal with its message, not an answer in
    // an unexpected form.
    mock.faults().push(Fault::on("GET", DOMAINS).respond(
        400,
        r#"{"status_code":400,"error_code":"bad_request","message":["refused","twice"],"response_id":"r"}"#,
    ));
    let e = client.check(&[zone()]).await.unwrap_err();
    match &e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(*status, Some(400));
            assert_eq!(detail.as_str(), "bad_request: refused; twice");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 2);
    // An answer to the probe that is not a listing is not a success.
    mock.faults()
        .push(Fault::on("GET", DOMAINS).respond(200, r#"{"ok":true}"#));
    let e = client.check(&[]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    // The same for the zone read.
    mock.faults().push(Fault::on("GET", RECORDS).respond(
        400,
        r#"{"status_code":400,"error_code":"bad_request","message":"refused","response_id":"r"}"#,
    ));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");

    let wrong = client_with(&mock, "wrong-token", &context());
    let e = wrong.check(&[]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert!(!format!("{e} {e:?} {wrong:?}").contains("wrong-token"));
}

// ---- Errors ------------------------------------------------------------------------------------

#[tokio::test]
async fn timeweb_cloud_zone_not_found() {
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
    // The zone itself as the name. Each operation sends one request: the domain's answer.
    let e = client
        .add_txt_value(&other, &other, &txt("v"), None)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    assert_eq!(
        mock.log().count(Some("GET"), "/api/v1/domains/example.net"),
        3
    );
    assert_eq!(mock.log().len(), 3);
    assert_eq!(writes(&mock), 0);
}

#[tokio::test]
async fn timeweb_cloud_rate_limit() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", RECORDS).rate_limited("1"));
    add(&client, "AAA").await.unwrap();
    // The listing of the zone: the refused request and its repeat.
    assert_eq!(mock.log().count(Some("GET"), ZONE_LISTING), 2);
    mock.faults()
        .push(Fault::on("GET", RECORDS).rate_limited("120"));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), Some(Duration::from_secs(120)));
}

/// A 5xx on a read is retried; three in a row are `Transient`, which is retryable.
/// Requests are spaced by `min_request_interval_ms`, 60 ms by default (observed against the live
/// API on 2026-12-07: 175 reads within 4 s were accepted and the next refused, while 35 in one
/// second, 119 in 4 s and 1073 in 60 s, one at a time, were accepted). One read lists the zone and
/// each subdomain: with 20 subdomains it is 22 requests, which the gate spaces, and two operations
/// of one client at once share the gate. 0 turns the spacing off.
#[tokio::test]
async fn timeweb_cloud_requests_are_paced() {
    let mock = TimewebCloudMock::start(Seed::standard()).await;
    for i in 0..20 {
        mock.control()
            .insert_subdomain("example.org", &format!("s{i}"));
    }
    let paced = TimewebCloud::new(
        {
            let mut config = TimewebCloudConfig::default();
            config.base_url = mock.base_url();
            assert_eq!(config.min_request_interval_ms, 60);
            config
        },
        credentials(TOKEN),
        &context(),
    )
    .unwrap();
    // The gate lets request `k` of a call pass no earlier than `k` intervals after the first
    // one, which passes no earlier than the call starts; a request arrives after it passed. So
    // request `k` arrives at least `k` intervals after `start`, however late any request before
    // it arrived: unlike the gap between two arrivals, which a late earlier arrival narrows,
    // this bound is not moved by a loaded machine.
    let interval = Duration::from_millis(60);
    let early = |mock: &TimewebCloudMock, start: std::time::Instant| {
        mock.log()
            .entries()
            .iter()
            .enumerate()
            .filter(|(k, entry)| {
                entry.received.duration_since(start) < interval * u32::try_from(*k).unwrap()
            })
            .map(|(k, entry)| (k, entry.received.duration_since(start)))
            .collect::<Vec<_>>()
    };
    // One listing of the zone: the domain, the zone's listing and the 20 subdomains' listings.
    let start = std::time::Instant::now();
    paced.list_rrsets(&zone()).await.unwrap();
    assert_eq!(mock.log().len(), 22);
    let too_early = early(&mock, start);
    assert!(too_early.is_empty(), "{too_early:?}");
    // Two operations at once share the gate.
    mock.log().clear();
    let (z, s1, s2) = (zone(), dn("s1.example.org"), dn("s2.example.org"));
    let start = std::time::Instant::now();
    let (a, b) = tokio::join!(
        paced.get_rrset(&z, &s1, RecordType::A),
        paced.get_rrset(&z, &s2, RecordType::A),
    );
    a.unwrap();
    b.unwrap();
    let too_early = early(&mock, start);
    assert!(too_early.is_empty(), "{too_early:?}");
    // 0 turns it off.
    let unpaced = client_with(&mock, TOKEN, &context());
    mock.log().clear();
    let start = std::time::Instant::now();
    unpaced.list_rrsets(&zone()).await.unwrap();
    assert!(
        start.elapsed() < Duration::from_millis(22 * 55),
        "{:?}",
        start.elapsed()
    );
}

/// The provider's rate-limit answer as observed against the live API on 2026-12-07 (probe of
/// plain reads, 8 at a time: 175 accepted in 4 s, then this): `429` with a JSON body
/// `{"status_code":429,"message":"Too many requests","error_code":"too_many_requests"}` and no
/// `Retry-After` or `RateLimit-*` header. A read is repeated after the transport's own back-off;
/// a read refused every time, and a create (sent once), end in `Error::RateLimited` without a
/// stated wait.
#[tokio::test]
async fn timeweb_cloud_the_observed_rate_limit_answer_is_rate_limited() {
    const BODY: &str =
        r#"{"status_code":429,"message":"Too many requests","error_code":"too_many_requests"}"#;
    let observed = |fault: Fault| {
        fault
            .respond(429, BODY)
            .header("content-type", "application/json; charset=utf-8")
            .header("cache-control", "no-cache, no-store, must-revalidate")
    };
    let (mock, client) = setup().await;
    // Once: the read is repeated and the add goes through.
    mock.faults().push(observed(Fault::on("GET", RECORDS)));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.log().count(Some("GET"), ZONE_LISTING), 2);
    // Every time: `RateLimited`, with no wait stated.
    mock.faults()
        .push(observed(Fault::on("GET", RECORDS)).always());
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), None);
    assert!(!e.maybe_applied());
    mock.faults().clear();
    // A create is sent once: its refusal is the error, and nothing was written.
    mock.log().clear();
    mock.faults().push(observed(Fault::on("POST", CREATE)));
    let e = add(&client, "CCC").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(mock.log().count(Some("POST"), CREATE), 1);
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
}

/// The rate refusal as observed on 2026-12-08 (a probe of plain reads, eight at a time): after
/// 311 reads in 9 s, `503` with an HTML page ("503 Error", "Service Unavailable", "Try accessing
/// the website api.timeweb.cloud in a few minutes") and no `Retry-After`, where the probe of
/// 2026-12-07 had seen `429`. A read is repeated and, refused every time, is `Transient`, which
/// an application retries later; the refusal had ended when the probe asked again after 900 s.
#[tokio::test]
async fn timeweb_cloud_the_observed_503_rate_refusal_is_transient() {
    const BODY: &str = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n    <title>HTTP 503</title>\n\
        </head>\n<body>\n    <div class=\"title\">503 Error</div>\n    <div class=\"sub-title\">\
        Service Unavailable</div>\n</body>\n</html>\n";
    let observed = |fault: Fault| fault.respond(503, BODY).header("content-type", "text/html");
    let (mock, client) = setup().await;
    // Once: the read is repeated and the add goes through.
    mock.faults().push(observed(Fault::on("GET", RECORDS)));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    // Every time: `Transient` and retryable, with no wait stated, nothing written.
    mock.faults()
        .push(observed(Fault::on("GET", RECORDS)).always());
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(e.retry_after(), None);
    assert!(!e.maybe_applied());
    mock.faults().clear();
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
}

/// Mock only, by the maintainer's decision (the account has no App Platform application): an A
/// record can be bound to one by the create's `app_id`, which no listing returns; whether an
/// update keeps the binding is not documented. The client never sends `app_id`, in a create or
/// an update, so it neither binds nor unbinds a record on its own.
#[tokio::test]
async fn timeweb_cloud_app_id_is_never_sent() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record(
        "example.org",
        "app.example.org",
        "A",
        "192.0.2.1",
        Some(600),
    );
    let changed = rr("app.example.org", RecordType::A, Some(120), &["192.0.2.1"]);
    client
        .set_rrset(&zone(), &changed, Expect::Any)
        .await
        .unwrap();
    let created = rr("new.example.org", RecordType::A, Some(120), &["192.0.2.2"]);
    client
        .set_rrset(&zone(), &created, Expect::Absent)
        .await
        .unwrap();
    let writes: Vec<_> = mock
        .log()
        .entries()
        .into_iter()
        .filter(|r| r.method == "POST" || r.method == "PATCH")
        .collect();
    assert!(writes.iter().any(|r| r.method == "PATCH"), "{writes:?}");
    assert!(writes.iter().any(|r| r.method == "POST"), "{writes:?}");
    for write in &writes {
        let body = String::from_utf8_lossy(&write.body);
        assert!(
            !body.contains("app_id"),
            "{} {}: {body}",
            write.method,
            write.path
        );
    }
}

#[tokio::test]
async fn timeweb_cloud_server_errors_are_retried_then_transient() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("GET", RECORDS).status(502));
    add(&client, "AAA").await.unwrap();
    mock.faults()
        .push(Fault::on("GET", RECORDS).times(3).status(503));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.is_retryable());
    // The listing of the zone: two requests for the first add, three for the second.
    assert_eq!(mock.log().count(Some("GET"), ZONE_LISTING), 5);
}

/// A refusal carries the `error_code` of the error body as the provider code; the kind does not
/// change.
#[tokio::test]
async fn timeweb_cloud_refusal_carries_the_provider_code() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", CREATE).respond(
        400,
        r#"{"status_code":400,"error_code":"bad_subdomain_name","message":["subdomain is wrong"],"response_id":"r"}"#,
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(
        e.provider_code().map(|c| c.as_str()),
        Some("bad_subdomain_name")
    );
    mock.faults()
        .push(Fault::on("POST", CREATE).respond(400, r#"{"status_code":400,"message":"wrong"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code(), None);
}

/// An `error_code` that echoes the token is not carried, and the token appears nowhere in the
/// error. The token fits the code's alphabet, so only the scrubber keeps it out.
#[tokio::test]
async fn timeweb_cloud_provider_code_never_carries_a_credential() {
    let (mock, client) = setup().await;
    let body = serde_json::json!({"status_code": 400, "error_code": TOKEN, "message": "m"});
    mock.faults()
        .push(Fault::on("POST", CREATE).respond(400, body.to_string()));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code(), None);
    let text = format!("{e} | {e:?}");
    assert!(!text.contains(TOKEN), "{text}");
}

/// The provider's refusals are `Rejected` with the status and its message; a status the client
/// cannot interpret is `Protocol`.
#[tokio::test]
async fn timeweb_cloud_refusals_are_rejected() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", CREATE).respond(
        400,
        r#"{"status_code":400,"error_code":"bad_subdomain_name","message":["subdomain is wrong"],"response_id":"r"}"#,
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    match e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(status, Some(400));
            assert_eq!(detail.as_str(), "bad_subdomain_name: subdomain is wrong");
        }
        other => panic!("{other:?}"),
    }
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(418, r#"{"error_code":"teapot","message":"no"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(204, ""));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    // An answer to a create without the record it created.
    mock.faults()
        .push(Fault::on("POST", CREATE).respond(201, r#"{"dns_record":{}}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults()
        .push(Fault::on("POST", CREATE).respond(201, "{}"));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn timeweb_cloud_from_json_builds_the_client() {
    let mock = TimewebCloudMock::start(Seed::standard()).await;
    let ctx = context();
    let client = AnyProvider::from_json(
        ProviderId::TimewebCloud,
        &settings_json(&mock),
        &SecretString::from(format!("{{\"token\": \"{TOKEN}\", \"other\": 1}}")),
        &ctx,
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::TimewebCloud);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

/// The smallest configuration the shared test support uses to build a client without a request.
#[test]
fn timeweb_cloud_minimal_configuration_builds() {
    let client = AnyProvider::from_json(
        ProviderId::TimewebCloud,
        r#"{"base_url":"http://127.0.0.1:9/api"}"#,
        &SecretString::from(r#"{"token":"test-only-token"}"#.to_owned()),
        &context(),
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::TimewebCloud);
    AnyProvider::from_json(
        ProviderId::TimewebCloud,
        "{}",
        &SecretString::from(r#"{"token":"test-only-token"}"#.to_owned()),
        &context(),
    )
    .unwrap_err();
}

/// A token pasted with surrounding whitespace is sent without it.
#[tokio::test]
async fn timeweb_cloud_token_is_trimmed() {
    let mock = TimewebCloudMock::start(Seed::standard()).await;
    let client = client_with(&mock, &format!(" {TOKEN}\n"), &context());
    client.check(&[zone()]).await.unwrap();
}

/// Configuration errors are `Config`, name the key and never repeat a value.
#[test]
fn timeweb_cloud_config_errors_name_no_value() {
    let ctx = context();
    let canary = "cfg-canary-91d2";
    let base = || serde_json::json!({ "base_url": "http://127.0.0.1:1/api" });
    let with = |key: &str, value: serde_json::Value| {
        let mut settings = base();
        settings[key] = value;
        settings
    };
    let token = serde_json::json!({"token": "tk"}).to_string();
    let cases = [
        (with("ttl", serde_json::json!(0)), token.clone(), "ttl"),
        (
            with("min_request_interval_ms", serde_json::json!(60_001)),
            token.clone(),
            "min_request_interval_ms",
        ),
        (
            with(canary, serde_json::json!(canary)),
            token.clone(),
            "unknown keys",
        ),
        (
            with("propagation_timeout_s", serde_json::json!(60)),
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
            serde_json::json!({"token": 5, canary: canary}).to_string(),
            "token",
        ),
        (
            base(),
            serde_json::json!({"api_token": canary}).to_string(),
            "token",
        ),
        (
            base(),
            serde_json::json!({"token": ""}).to_string(),
            "token",
        ),
        (
            base(),
            serde_json::json!({"token": "  \n"}).to_string(),
            "token",
        ),
    ];
    for (settings, credentials, key) in cases {
        let e = AnyProvider::from_json(
            ProviderId::TimewebCloud,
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
    let e = TimewebCloud::new(
        TimewebCloudConfig::default(),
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
fn timeweb_cloud_config_keys_match_metadata() {
    let meta = ProviderId::TimewebCloud.meta();
    let settings = serde_json::to_value(TimewebCloudConfig::default()).unwrap();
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
    assert_eq!(secret, ["token"]);
    for field in meta.fields.iter().filter(|f| f.default.is_some()) {
        let value = &settings[field.key];
        let text = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        assert_eq!(Some(text.as_str()), field.default, "{}", field.key);
    }
    // The TTL's default is the number the provider gives a record written without one (the
    // loop above compared it with the metadata).
    assert_eq!(settings["ttl"], 600);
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
fn record_writes(mock: &TimewebCloudMock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), CREATE)
        + log.count(Some("PATCH"), RECORD)
        + log.count(Some("DELETE"), RECORD)
}

/// The listing of a name shows its records of every type, so a CNAME next to other data, or
/// other data next to a CNAME, is refused after the read and before any write (RFC 1034 section
/// 3.6.2). Data at other names does not count.
#[tokio::test]
async fn timeweb_cloud_cname_next_to_other_data_is_refused() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", "www", "A", "192.0.2.1", Some(300));
    control.insert_record(
        "example.org",
        "alias",
        "CNAME",
        "target.example.net",
        Some(300),
    );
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

/// What `Capabilities::provider_added_records` says is what a create does at the mock, which
/// adds the provider's TXT record to a new subdomain as observed: an A record at a name that
/// needs a new subdomain (a mail host) leaves that record there, a read of the name finds it
/// with the stated data, and the application removes it with `remove_txt_value`. A second
/// create at the name, which is a subdomain now, and a create at an underscore name add none.
#[tokio::test]
async fn timeweb_cloud_provider_added_records_are_what_a_create_leaves() {
    let (mock, client) = setup().await;
    let added = client.capabilities().provider_added_records;
    assert_eq!(added.len(), 1);
    let record = added[0];
    assert_eq!(record.when, AddedWhen::NewSubdomain);
    let data = rdata(record.rtype, record.data.unwrap());
    let host = dn("mail.example.org");

    let a = rr("mail.example.org", RecordType::A, None, &["192.0.2.1"]);
    assert_eq!(
        client.set_rrset(&zone(), &a, Expect::Any).await.unwrap(),
        SetOutcome::Created
    );
    assert_eq!(mock.control().subdomains(), ["mail.example.org"]);
    let found = client
        .get_rrset(&zone(), &host, record.rtype)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.records(), std::slice::from_ref(&data));

    // The client left it; the application removes it.
    assert_eq!(
        client
            .remove_txt_value(&zone(), &host, &Txt::from_data(&data).unwrap())
            .await
            .unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    let read = |owner: DomainName, rtype: RecordType| {
        let client = &client;
        async move { client.get_rrset(&zone(), &owner, rtype).await.unwrap() }
    };
    assert_eq!(read(host.clone(), RecordType::TXT).await, None);
    assert!(read(host.clone(), RecordType::A).await.is_some());

    // The name is a subdomain now: another create adds nothing.
    let aaaa = rr("mail.example.org", RecordType::AAAA, None, &["2001:db8::1"]);
    assert_eq!(
        client.set_rrset(&zone(), &aaaa, Expect::Any).await.unwrap(),
        SetOutcome::Created
    );
    assert_eq!(read(host, RecordType::TXT).await, None);
    // An underscore name needs no subdomain and gets nothing.
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    let at_challenge = read(name(), RecordType::TXT).await.unwrap();
    assert_eq!(at_challenge.records(), [txt("AAA").to_data().unwrap()]);
    assert_eq!(mock.control().subdomains(), ["mail.example.org"]);
}

/// The values of the records of `rtype` at `owner`, sorted.
fn stored(mock: &TimewebCloudMock, owner: &str, rtype: &str) -> Vec<String> {
    let mut values: Vec<String> = mock
        .control()
        .records_at(owner, rtype)
        .into_iter()
        .map(|r| r.value)
        .collect();
    values.sort();
    values
}

/// Every supported type through set, get and list with canonical equality: the apex, an IDN
/// name, a wildcard, multi-value sets and a TXT value of a full character-string. The listing
/// is the same whichever form the provider states names in and whether or not the zone's own
/// listing holds the records of its subdomains.
#[tokio::test]
async fn timeweb_cloud_record_round_trips() {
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
            Some(3600),
            &["target.example.net."],
        ),
        rr(
            "example.org",
            RecordType::MX,
            None,
            &["10 mail.example.org.", "20 backup.example.net."],
        ),
        rr("example.org", RecordType::TXT, None, &[&long, "\"v=1\""]),
        rr(
            "_acme-challenge.www.example.org",
            RecordType::TXT,
            Some(60),
            &["\"token\""],
        ),
    ];
    // New subdomains without the provider's TXT record (`timeweb_cloud_the_spf_record_of_a_new_
    // subdomain_is_left` covers it), so that the listing holds exactly these sets.
    mock.control().set_subdomain_spf(false);
    // A set without a TTL is created without one (the `ttl` setting is the provider's default)
    // and reads with the 600 the provider gives it (observed against the live API on
    // 2026-12-06).
    let read_as = |set: &RrSet| {
        set.clone()
            .with_ttl(set.ttl().or(Some(RrsetTtl::from_secs(600).unwrap())))
    };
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
        assert_eq!(got, Some(read_as(set)), "{label}");
        // The set as read, written back, changes nothing either.
        let before = record_writes(&mock);
        assert_eq!(
            client
                .set_rrset(&zone(), got.as_ref().unwrap(), Expect::Any)
                .await
                .unwrap(),
            SetOutcome::Unchanged,
            "{label}"
        );
        assert_eq!(record_writes(&mock), before, "{label}");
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
    let control = mock.control();
    // The same records through the listing forms the description allows and the live API was
    // not seen to give.
    for (form, scope) in [
        (SubdomainForm::Observed, ListingScope::Everything),
        (SubdomainForm::Relative, ListingScope::Everything),
        (SubdomainForm::Full, ListingScope::Everything),
        (SubdomainForm::Relative, ListingScope::OwnName),
        (SubdomainForm::Full, ListingScope::OwnName),
        (SubdomainForm::OwnFqdn, ListingScope::Everything),
        (SubdomainForm::OwnFqdn, ListingScope::OwnName),
    ] {
        control.set_subdomain_form(form);
        control.set_domain_listing_scope(scope);
        let listing = client.list_rrsets(&zone()).await.unwrap();
        assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
        let mut expected: Vec<RrSet> = sets.iter().map(read_as).collect();
        expected.sort_by(|a, b| (a.name(), a.rtype()).cmp(&(b.name(), b.rtype())));
        assert_eq!(listing.rrsets, expected, "{form:?} {scope:?}");
        for set in &sets {
            assert_eq!(
                client
                    .get_rrset(&zone(), set.name(), set.rtype())
                    .await
                    .unwrap(),
                Some(read_as(set)),
                "{form:?} {scope:?}"
            );
        }
    }
    control.set_subdomain_form(SubdomainForm::Observed);
    control.set_domain_listing_scope(ListingScope::Everything);

    // The fields the API stores: host names without a trailing dot, the MX priority apart.
    let mx = control.records_at("example.org", "MX");
    assert!(
        mx.iter()
            .any(|r| r.value == "mail.example.org" && r.priority == Some(10))
    );
    assert!(
        mx.iter()
            .any(|r| r.value == "backup.example.net" && r.priority == Some(20))
    );
    assert_eq!(
        stored(&mock, "www.example.org", "CNAME"),
        ["target.example.net"]
    );
    assert_eq!(
        stored(&mock, "xn--bcher-kva.example.org", "A"),
        ["192.0.2.3"]
    );
    assert_eq!(stored(&mock, "*.example.org", "AAAA"), ["2001:db8::1"]);
    assert!(
        control
            .records()
            .iter()
            .any(|r| r.rtype == "TXT" && r.value == "x".repeat(255))
    );
    assert!(
        control
            .records()
            .iter()
            .filter(|r| r.rtype != "MX")
            .all(|r| r.priority.is_none())
    );

    // A host name stated with a trailing dot and in capitals by another writer reads as the
    // same value.
    control.insert_record_with(
        "example.org",
        "other.example.org",
        "MX",
        "Mail.Example.org.",
        Some(600),
        Some(10),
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
async fn timeweb_cloud_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record(
        "example.org",
        "www.example.org",
        "A",
        "192.0.2.1",
        Some(600),
    );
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
async fn timeweb_cloud_set_any_replaces_and_delete_converges() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record("example.org", www, "A", "192.0.2.1", Some(600));
    control.insert_record("example.org", www, "A", "192.0.2.2", Some(600));
    let replaced = rr(www, RecordType::A, None, &["192.0.2.2", "192.0.2.3"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &replaced, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.2", "192.0.2.3"]);
    // The record that stays is not touched: one create, one delete, no update. The new record
    // gets the set's TTL as read.
    let log = mock.log();
    assert_eq!(log.count(Some("POST"), CREATE), 1);
    assert_eq!(log.count(Some("DELETE"), RECORD), 1);
    assert_eq!(log.count(Some("PATCH"), RECORD), 0);
    assert!(
        control
            .records_at(www, "A")
            .iter()
            .all(|r| r.ttl == Some(600))
    );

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
    assert!(
        control
            .records_at(www, "A")
            .iter()
            .all(|r| r.ttl == Some(900))
    );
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

/// Refusals before any request: SOA, NS (the apex set included) and every type outside the
/// list are `UnsupportedRecordType` for every operation; an SRV value with a weight other than
/// 0, an SRV set at a name without the service and protocol labels, a TTL of 0 (outside 1 to
/// 2147483647, the range the API was observed to take on 2026-12-07)
/// and an expectation about another name or type are `InvalidInput`; a name outside the zone is
/// `NameOutsideZone`.
#[tokio::test]
async fn timeweb_cloud_record_refusals_send_nothing() {
    let (mock, client) = setup().await;
    let soa = rr(
        "example.org",
        RecordType::SOA,
        None,
        &["ns1.example.net. hostmaster.example.org. 1 10800 3600 604800 1800"],
    );
    let apex_ns = rr("example.org", RecordType::NS, None, &["ns1.example.net."]);
    let srv = rr(
        "_sip._tcp.example.org",
        RecordType::SRV,
        None,
        &["1 5 5060 sip.example.org."],
    );
    let caa = rr(
        "example.org",
        RecordType::CAA,
        None,
        &["0 issue \"ca.example.net\""],
    );
    for set in [&soa, &apex_ns, &caa] {
        let e = client
            .set_rrset(&zone(), set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{set:?}: {e:?}");
    }
    // The API has no field for an SRV weight and takes the service and the protocol from the
    // name (observed against the live API on 2026-12-06).
    let unnamed = rr(
        "sip.example.org",
        RecordType::SRV,
        None,
        &["1 0 5060 sip.example.org."],
    );
    let mixed = rr(
        "_sip._tcp.example.org",
        RecordType::SRV,
        None,
        &["1 0 5060 sip.example.org.", "2 7 5060 sip2.example.org."],
    );
    for set in [&srv, &unnamed, &mixed] {
        let e = client
            .set_rrset(&zone(), set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
        assert!(!e.maybe_applied());
    }
    for rtype in [
        RecordType::SOA,
        RecordType::NS,
        RecordType::CAA,
        RecordType::TLSA,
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

    for ttl in [0] {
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
    let e = client.list_rrsets(&DomainName::root()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());

    // The bounds themselves are accepted.
    mock.control().insert_subdomain("example.org", "www");
    for ttl in [1, 2_147_483_647] {
        let set = rr("www.example.org", RecordType::A, Some(ttl), &["192.0.2.1"]);
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
        assert_eq!(
            mock.control().records_at("www.example.org", "A")[0].ttl,
            Some(u64::from(ttl))
        );
    }
}

/// Values the API refuses or would change, and values whose encoding at this API no source
/// establishes, are refused after the read and nothing is written; the same value already at
/// the provider is kept as it is.
#[tokio::test]
async fn timeweb_cloud_values_without_an_encoding_are_refused() {
    let (mock, client) = setup().await;
    for set in [
        rr("www.example.org", RecordType::TXT, None, &["\" lead\""]),
        rr("www.example.org", RecordType::TXT, None, &["\"trail \""]),
        rr(
            "www.example.org",
            RecordType::TXT,
            None,
            &["\"two  spaces\""],
        ),
        rr("www.example.org", RecordType::TXT, None, &["\"quo\\\"te\""]),
        rr("www.example.org", RecordType::MX, None, &["0 ."]),
        rr(
            "www.example.org",
            RecordType::CNAME,
            None,
            &["a\\.b.example.net."],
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
        Some(300),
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

/// The listing reports every rrset the provider lists, with the smallest TTL of each; a type the
/// model does not know, a name it cannot hold and two CNAME records at one name are in
/// `skipped`; an unparseable value, and an SRV record listed without its port and target, are
/// non-canonical data. Through a listing form the live API was not seen to give (names relative
/// to the zone for every type, a record without a TTL, an SRV record with a `value`): the
/// client's reading of what the description allows.
#[tokio::test]
async fn timeweb_cloud_listing_reports_skipped_sets() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_subdomain_form(SubdomainForm::Relative);
    control.set_subdomain_rule(SubdomainRule::Created);
    control.set_default_ttl(None);
    control.insert_record(
        "example.org",
        "www.example.org",
        "A",
        "192.0.2.1",
        Some(600),
    );
    control.insert_record(
        "example.org",
        "www.example.org",
        "A",
        "192.0.2.2",
        Some(300),
    );
    control.insert_record(
        "example.org",
        "odd.example.org",
        "A",
        "not an address",
        None,
    );
    control.insert_record(
        "example.org",
        "x.example.org",
        "WEIRD",
        "whatever",
        Some(300),
    );
    control.insert_record(
        "example.org",
        "two.example.org",
        "CNAME",
        "a.example.net",
        Some(300),
    );
    control.insert_record(
        "example.org",
        "two.example.org",
        "CNAME",
        "b.example.net",
        Some(300),
    );
    control.insert_record_with(
        "example.org",
        "_sip._tcp.example.org",
        "SRV",
        "sip.example.org",
        Some(300),
        Some(10),
    );
    control.insert_record("example.org", "bad name", "A", "192.0.2.9", Some(300));

    for scope in [ListingScope::Everything, ListingScope::OwnName] {
        control.set_domain_listing_scope(scope);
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
            )),
            "{scope:?}"
        );
        let odd = get("odd.example.org", RecordType::A).unwrap();
        assert!(!odd.records()[0].is_canonical());
        assert_eq!(odd.records()[0].as_str(), "not an address");
        // Listed without a TTL: none is stated.
        assert_eq!(odd.ttl(), None);
        let srv = get("_sip._tcp.example.org", RecordType::SRV).unwrap();
        assert!(!srv.records()[0].is_canonical());
        assert_eq!(srv.records()[0].as_str(), "sip.example.org");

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
        assert_eq!(skipped, expected, "{scope:?}");
        assert_eq!(listing.rrsets.len(), 3, "{scope:?}");

        // Every page of every listing is read.
        control.set_page_cap(1);
        let paged = client.list_rrsets(&zone()).await.unwrap();
        assert_eq!(paged.rrsets, listing.rrsets, "{scope:?}");
        assert_eq!(paged.skipped.len(), listing.skipped.len(), "{scope:?}");
        control.set_page_cap(100);
    }
}

/// The zone's listing is read with the listing of every subdomain the domain's answer states, so
/// records the zone's own listing leaves out are found; the requests are exactly those. An
/// answer without its list of subdomains, a domain answered `404`, and a subdomain's listing
/// that states a record without a name are errors, never a shorter listing.
#[tokio::test]
async fn timeweb_cloud_listing_reads_every_subdomain() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", "example.org", "A", "192.0.2.1", Some(600));
    control.insert_record("example.org", "a.example.org", "A", "192.0.2.2", Some(600));
    control.insert_record("example.org", "b.a.example.org", "TXT", "deep", Some(600));
    control.insert_subdomain("example.org", "empty.example.org");
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(
        listing.rrsets,
        [
            rr("a.example.org", RecordType::A, Some(600), &["192.0.2.2"]),
            rr("b.a.example.org", RecordType::TXT, Some(600), &["\"deep\""]),
            rr("example.org", RecordType::A, Some(600), &["192.0.2.1"]),
        ]
    );
    let gets: Vec<String> = mock
        .log()
        .entries()
        .into_iter()
        .map(|r| format!("{} {}", r.method, r.path))
        .collect();
    assert_eq!(
        gets,
        [
            "GET /api/v1/domains/example.org",
            "GET /api/v1/domains/example.org/dns-records",
            "GET /api/v1/domains/a.example.org/dns-records",
            "GET /api/v1/domains/b.a.example.org/dns-records",
            "GET /api/v1/domains/empty.example.org/dns-records",
        ]
    );

    mock.faults().push(
        Fault::on("GET", DOMAIN).respond(200, r#"{"domain":{"fqdn":"example.org"}}"#.to_owned()),
    );
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults().push(Fault::on("GET", DOMAIN).respond(
        200,
        r#"{"domain":{"fqdn":"example.org","subdomains":[{"id":1}]}}"#.to_owned(),
    ));
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");

    let body = r#"{"meta":{"total":1},"dns_records":[
        {"id":7,"type":"A","ttl":60,"data":{"subdomain":null,"value":"192.0.2.9"}}]}"#;
    mock.faults().push(
        Fault::on("GET", "/api/v1/domains/a.example.org/dns-records").respond(200, body.to_owned()),
    );
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");

    let e = client
        .list_rrsets(&dn("missing.example"))
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
}

/// A name whose stated form reads two ways (`a.example.org` relative to `example.org` is
/// `a.example.org.example.org.`, and as a full name `a.example.org.`) is placed where its own
/// listing shows it, so the zone's listing agrees with a read of the name, and a record shown by
/// two listings is listed once.
#[tokio::test]
async fn timeweb_cloud_listing_agrees_with_reads_on_ambiguous_names() {
    let (mock, client) = setup().await;
    let odd = rr(
        "a.example.org.example.org",
        RecordType::A,
        Some(300),
        &["192.0.2.1"],
    );
    let plain = rr("a.example.org", RecordType::A, Some(300), &["192.0.2.2"]);
    // New subdomains without the provider's TXT record, so that the listing holds these two sets.
    mock.control().set_subdomain_spf(false);
    for set in [&odd, &plain] {
        client
            .set_rrset(&zone(), set, Expect::Absent)
            .await
            .unwrap();
        assert_eq!(
            client
                .get_rrset(&zone(), set.name(), RecordType::A)
                .await
                .unwrap()
                .as_ref(),
            Some(set)
        );
    }
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets, [plain, odd]);
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
}

// ---- Owner names that read two ways (relative to the zone, or as full names) -----------------

/// Every rrset `list_rrsets` shows is exactly what `get_rrset` returns for its name and type.
async fn assert_listing_matches_reads(client: &TimewebCloud, label: &str) {
    let listing = client.list_rrsets(&zone()).await.unwrap();
    for set in &listing.rrsets {
        assert_eq!(
            client
                .get_rrset(&zone(), set.name(), set.rtype())
                .await
                .unwrap()
                .as_ref(),
            Some(set),
            "{label}"
        );
    }
}

/// A record at `example.org.example.org.` is stated `example.org` relative to the zone, which is
/// also the zone's own name: it is never part of the apex rrset, in reads, in the listing, in
/// deletes (with a mock that deletes by identifier whatever name the path holds, and with one
/// that answers `404` for another name) and in the TXT value operations. In the observed
/// listings each record states where it is. In the forms that were not observed, its own
/// listing proves the relative form; with full names a listing of another subdomain proves it.
#[tokio::test]
async fn timeweb_cloud_lookalike_of_the_apex_is_kept_apart() {
    for form in [
        SubdomainForm::Observed,
        SubdomainForm::Relative,
        SubdomainForm::Full,
    ] {
        for addressing in [Addressing::RecordId, Addressing::OwnName] {
            let label = format!("{form:?} {addressing:?}");
            let (mock, client) = setup().await;
            let control = mock.control();
            control.set_subdomain_form(form);
            control.set_addressing(addressing);
            let odd = "example.org.example.org";
            control.insert_record("example.org", "example.org", "A", "192.0.2.1", Some(300));
            control.insert_record("example.org", odd, "A", "192.0.2.2", Some(300));
            control.insert_record("example.org", odd, "TXT", "odd", Some(300));
            if form == SubdomainForm::Full {
                control.insert_record("example.org", "www.example.org", "A", "192.0.2.3", None);
            }
            let apex = rr("example.org", RecordType::A, Some(300), &["192.0.2.1"]);
            let lookalike = rr(odd, RecordType::A, Some(300), &["192.0.2.2"]);
            assert_eq!(
                client
                    .get_rrset(&zone(), &zone(), RecordType::A)
                    .await
                    .unwrap()
                    .as_ref(),
                Some(&apex),
                "{label}"
            );
            assert_eq!(
                client
                    .get_rrset(&zone(), &dn(odd), RecordType::A)
                    .await
                    .unwrap()
                    .as_ref(),
                Some(&lookalike),
                "{label}"
            );
            let listing = client.list_rrsets(&zone()).await.unwrap();
            assert!(listing.skipped.is_empty(), "{label}: {:?}", listing.skipped);
            assert!(listing.rrsets.contains(&apex), "{label}");
            assert!(listing.rrsets.contains(&lookalike), "{label}");
            assert_listing_matches_reads(&client, &label).await;

            // The TXT value operations at the apex leave the lookalike's value alone.
            assert_eq!(
                client
                    .add_txt_value(&zone(), &zone(), &txt("odd"), None)
                    .await
                    .unwrap(),
                AddOutcome::Created,
                "{label}"
            );
            assert_eq!(
                client
                    .remove_txt_value(&zone(), &zone(), &txt("odd"))
                    .await
                    .unwrap(),
                RemoveOutcome::RrsetDeleted,
                "{label}"
            );
            assert_eq!(control.txt_values(odd), ["odd"], "{label}");

            // Deleting the apex rrset deletes the apex record only, and a repeat finds nothing.
            for outcome in [DeleteOutcome::Deleted, DeleteOutcome::NotPresent] {
                assert_eq!(
                    client
                        .delete_rrset(&zone(), &zone(), RecordType::A, Expect::Any)
                        .await
                        .unwrap(),
                    outcome,
                    "{label}"
                );
            }
            assert!(stored(&mock, "example.org", "A").is_empty(), "{label}");
            assert_eq!(stored(&mock, odd, "A"), ["192.0.2.2"], "{label}");
            // Replacing the apex rrset neither reads nor deletes the lookalike either.
            let new = rr("example.org", RecordType::A, None, &["192.0.2.9"]);
            assert_eq!(
                client
                    .set_rrset(&zone(), &new, Expect::Absent)
                    .await
                    .unwrap(),
                SetOutcome::Created,
                "{label}"
            );
            assert_eq!(stored(&mock, odd, "A"), ["192.0.2.2"], "{label}");
        }
    }
}

/// Where nothing proves the form of the stated names, a name that reads two ways is not
/// guessed: every operation that would read, write or delete a record of its type at either
/// name fails with `Protocol` and writes nothing, and the listing reports the record and every
/// rrset it may belong to in `skipped`. A record of another type at the name counts as data of
/// an unknown type. Once a record proves the form, the same records are placed.
#[tokio::test]
async fn timeweb_cloud_ambiguous_names_are_never_guessed() {
    // Relative names: the lookalike's subdomain is gone, so only the zone's listing shows it,
    // and nothing else is in the zone. Full names: only the apex has records.
    for form in [SubdomainForm::Relative, SubdomainForm::Full] {
        let label = format!("{form:?}");
        let (mock, client) = setup().await;
        let control = mock.control();
        control.set_subdomain_form(form);
        let odd = "example.org.example.org";
        control.insert_record("example.org", "example.org", "A", "192.0.2.1", Some(300));
        control.insert_record("example.org", "example.org", "TXT", "apex", Some(300));
        if form == SubdomainForm::Relative {
            control.insert_record("example.org", odd, "A", "192.0.2.2", Some(300));
            control.remove_subdomain("example.org", odd);
        }
        let before = control.records();
        let apex_a = rr("example.org", RecordType::A, None, &["192.0.2.7"]);
        let odd_a = rr(odd, RecordType::A, None, &["192.0.2.7"]);
        for owner in [zone(), dn(odd)] {
            let e = client
                .get_rrset(&zone(), &owner, RecordType::A)
                .await
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Protocol, "{label} {owner}: {e:?}");
            let e = client
                .delete_rrset(&zone(), &owner, RecordType::A, Expect::Any)
                .await
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Protocol, "{label} {owner}: {e:?}");
        }
        for set in [&apex_a, &odd_a] {
            let e = client
                .set_rrset(&zone(), set, Expect::Any)
                .await
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Protocol, "{label}: {e:?}");
        }
        if form == SubdomainForm::Full {
            // The apex TXT record reads two ways as well.
            for result in [
                client
                    .add_txt_value(&zone(), &zone(), &txt("apex"), None)
                    .await,
                client
                    .remove_txt_value(&zone(), &zone(), &txt("apex"))
                    .await
                    .map(|_| AddOutcome::Created),
            ] {
                assert_eq!(result.unwrap_err().kind(), ErrorKind::Protocol, "{label}");
            }
        } else {
            // Another type at the apex: the TXT records are certain, the A record next to them
            // is data of an unknown type, so a CNAME there cannot be ruled out or in.
            assert_eq!(
                client
                    .get_rrset(&zone(), &zone(), RecordType::TXT)
                    .await
                    .unwrap(),
                Some(rr("example.org", RecordType::TXT, Some(300), &["\"apex\""])),
                "{label}"
            );
            assert_eq!(
                client
                    .add_txt_value(&zone(), &zone(), &txt("apex"), None)
                    .await
                    .unwrap(),
                AddOutcome::AlreadyPresent
            );
        }
        assert_eq!(writes(&mock) + record_writes(&mock), 0, "{label}");
        assert_eq!(control.records(), before, "{label}");

        let listing = client.list_rrsets(&zone()).await.unwrap();
        let mut skipped: Vec<(String, String, SkipReason)> = listing
            .skipped
            .iter()
            .map(|s| (s.name.to_string(), s.type_name.clone(), s.reason))
            .collect();
        skipped.sort_by_key(|s| format!("{s:?}"));
        let mut expected = vec![
            // The ambiguous record, under the zone's name.
            (
                "example.org.".to_owned(),
                "A".to_owned(),
                SkipReason::UnsupportedName,
            ),
        ];
        if form == SubdomainForm::Relative {
            // The apex A rrset it may belong to.
            expected.push((
                "example.org.".to_owned(),
                "A".to_owned(),
                SkipReason::NotPlainRecords,
            ));
        } else {
            expected.push((
                "example.org.".to_owned(),
                "TXT".to_owned(),
                SkipReason::UnsupportedName,
            ));
        }
        expected.sort_by_key(|s| format!("{s:?}"));
        assert_eq!(skipped, expected, "{label}");
        assert!(
            listing.rrsets.iter().all(|s| s.rtype() != RecordType::A),
            "{label}: {:?}",
            listing.rrsets
        );
        assert_listing_matches_reads(&client, &label).await;

        // A record at a name that reads one way proves the form: the records are placed.
        let www = "www.example.org";
        control.insert_record("example.org", www, "A", "192.0.2.3", Some(300));
        assert_eq!(
            client
                .get_rrset(&zone(), &zone(), RecordType::A)
                .await
                .unwrap(),
            Some(rr("example.org", RecordType::A, Some(300), &["192.0.2.1"])),
            "{label}"
        );
        let listing = client.list_rrsets(&zone()).await.unwrap();
        assert!(listing.skipped.is_empty(), "{label}: {:?}", listing.skipped);
        assert_listing_matches_reads(&client, &label).await;
    }
}

/// A record that only the zone's own listing shows (its name is no stated subdomain) is read at
/// its name exactly as the listing shows it, so a `set_rrset` of the same set converges
/// (`Unchanged`, nothing written) instead of adding a copy beside it, and a delete removes it.
/// Through a listing form the live API was not seen to give: a zone's listing that holds the
/// records of every type (`timeweb_cloud_a_record_at_a_name_that_is_no_subdomain_is_read` is
/// the observed case).
#[tokio::test]
async fn timeweb_cloud_a_record_only_the_zone_listing_shows_is_read() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_subdomain_form(SubdomainForm::Relative);
    let hidden = "hidden.example.org";
    control.insert_record("example.org", hidden, "A", "192.0.2.1", Some(300));
    control.remove_subdomain("example.org", hidden);
    let set = rr(hidden, RecordType::A, Some(300), &["192.0.2.1"]);
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets, std::slice::from_ref(&set));
    assert_listing_matches_reads(&client, "hidden").await;
    assert_eq!(
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(record_writes(&mock), 0);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(hidden), RecordType::A, Expect::Matches(&set))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(control.records().is_empty());
}

/// A listing or a read that stops short is an error, never a shorter result, and nothing is
/// written after a short read.
#[tokio::test]
async fn timeweb_cloud_truncated_rrset_listing_is_protocol() {
    let (mock, client) = setup().await;
    let body = r#"{"meta":{"total":2},"dns_records":[
        {"id":1,"type":"A","ttl":60,"data":{"subdomain":"www","value":"192.0.2.1"}}]}"#;
    let short = || Fault::on("GET", RECORDS).respond(200, body.to_owned());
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

/// Records at other names (below the name, so in its listing, and merely ending with its text)
/// and other types at the same name are untouched by every operation, in the observed listings
/// and in either form of stated names that was not observed.
#[tokio::test]
async fn timeweb_cloud_record_operations_touch_only_their_rrset() {
    for form in [
        SubdomainForm::Observed,
        SubdomainForm::Relative,
        SubdomainForm::Full,
    ] {
        let (mock, client) = setup().await;
        let control = mock.control();
        control.set_subdomain_form(form);
        let www = "www.example.org";
        control.insert_record("example.org", www, "TXT", "foreign", Some(300));
        control.insert_record("example.org", www, "AAAA", "2001:db8::1", Some(300));
        control.insert_record(
            "example.org",
            "x.www.example.org",
            "A",
            "192.0.2.1",
            Some(300),
        );
        control.insert_record("example.org", "example.org", "A", "192.0.2.1", Some(300));
        control.insert_record(
            "example.org",
            "wwwx.example.org",
            "A",
            "192.0.2.1",
            Some(300),
        );
        let others = control.records();

        let set = rr(www, RecordType::A, None, &["192.0.2.1"]);
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{form:?}"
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
            Some(set),
            "{form:?}"
        );
        assert_eq!(
            client
                .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
                .await
                .unwrap(),
            DeleteOutcome::Deleted,
            "{form:?}"
        );
        assert_eq!(control.records(), others, "{form:?}");
        // The apex set is not mixed up with the records below it.
        let apex = rr("example.org", RecordType::A, None, &["192.0.2.7"]);
        client.set_rrset(&zone(), &apex, Expect::Any).await.unwrap();
        assert_eq!(stored(&mock, "example.org", "A"), ["192.0.2.7"], "{form:?}");
        assert_eq!(stored(&mock, "x.www.example.org", "A"), ["192.0.2.1"]);
        assert_eq!(stored(&mock, "wwwx.example.org", "A"), ["192.0.2.1"]);
    }
}

/// A replacement creates the missing records before it deletes the surplus ones. A failure part
/// way leaves a superset of the old values, never a subset, and a repeat sends only the rest.
#[tokio::test]
async fn timeweb_cloud_replacement_creates_before_it_deletes() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record("example.org", www, "A", "192.0.2.1", Some(300));
    control.insert_record("example.org", www, "A", "192.0.2.2", Some(300));
    let wanted = rr(www, RecordType::A, None, &["192.0.2.3", "192.0.2.4"]);

    // The second create fails: the old values are all there, with the first new one.
    mock.faults()
        .push(Fault::on("POST", CREATE).skip(1).status(502));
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
    assert_eq!(mock.log().count(Some("POST"), CREATE), 0);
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

/// A CNAME is replaced in place by one update, never by a second record next to the first, and
/// the update carries the record's TTL as read; a record that went away before the update is
/// `Conflict`, and the repeat creates it.
#[tokio::test]
async fn timeweb_cloud_cname_is_replaced_in_place() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let id = control.insert_record("example.org", www, "CNAME", "old.example.net", Some(300));
    let new = rr(www, RecordType::CNAME, None, &["new.example.net."]);
    assert_eq!(
        client.set_rrset(&zone(), &new, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    let records = control.records_at(www, "CNAME");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].id, id);
    assert_eq!(records[0].value, "new.example.net");
    assert_eq!(records[0].ttl, Some(300));
    let patch = mock.log().matching(Some("PATCH"), RECORD).pop().unwrap();
    assert_eq!(
        patch.path,
        format!("/api/v2/domains/www.example.org/dns-records/{id}")
    );
    assert_eq!(
        patch.body_json().unwrap(),
        serde_json::json!({"type": "CNAME", "value": "new.example.net", "ttl": 300})
    );
    assert_eq!(mock.log().count(Some("POST"), CREATE), 0);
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

/// Per-record TTLs (design section 3.6): a set whose records disagree reads with the smallest; a
/// value added without a TTL gets it and the others keep theirs; a requested TTL is set on every
/// record that lacks it, by an update that sends the record's value and priority back exactly as
/// listed; a delete of a record already gone counts as done.
#[tokio::test]
async fn timeweb_cloud_record_ttls() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record("example.org", www, "A", "192.0.2.1", Some(600));
    control.insert_record("example.org", www, "A", "192.0.2.2", Some(300));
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
    let ttls = |control: &zonewright_mock::timeweb_cloud::Control| {
        let mut t: Vec<(String, Option<u64>)> = control
            .records_at(www, "A")
            .into_iter()
            .map(|r| (r.value, r.ttl))
            .collect();
        t.sort();
        t
    };
    assert_eq!(
        ttls(control),
        [
            ("192.0.2.1".to_owned(), Some(600)),
            ("192.0.2.2".to_owned(), Some(300)),
            ("192.0.2.3".to_owned(), Some(300))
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
        serde_json::json!({"type": "A", "value": "192.0.2.1", "ttl": 300})
    );
    assert!(ttls(control).iter().all(|(_, ttl)| *ttl == Some(300)));
    assert_eq!(
        client
            .set_rrset(&zone(), &uniform, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );

    // An update writes back what the listing stated: an MX priority, a TXT value with spaces
    // and a host name spelled in upper case, none of them re-encoded.
    control.insert_record_with(
        "example.org",
        www,
        "MX",
        "Mail.Example.org",
        Some(600),
        Some(10),
    );
    control.insert_record("example.org", www, "TXT", "v=spf1 mx -all", Some(600));
    mock.log().clear();
    let mx = rr(www, RecordType::MX, Some(900), &["10 mail.example.org."]);
    client.set_rrset(&zone(), &mx, Expect::Any).await.unwrap();
    let spf = rr(www, RecordType::TXT, Some(900), &["\"v=spf1 mx -all\""]);
    client.set_rrset(&zone(), &spf, Expect::Any).await.unwrap();
    let bodies: Vec<serde_json::Value> = mock
        .log()
        .matching(Some("PATCH"), RECORD)
        .iter()
        .map(|r| r.body_json().unwrap())
        .collect();
    assert_eq!(
        bodies,
        [
            serde_json::json!({
                "type": "MX", "value": "Mail.Example.org", "priority": 10, "ttl": 900
            }),
            serde_json::json!({"type": "TXT", "value": "v=spf1 mx -all", "ttl": 900}),
        ]
    );
    assert_eq!(mock.log().count(Some("POST"), CREATE), 0);
    assert_eq!(control.records_at(www, "MX")[0].priority, Some(10));
    assert_eq!(control.records_at(www, "TXT")[0].value, "v=spf1 mx -all");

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

    // The domain is created again under new identifiers between the read and a delete: the
    // value is still published, so the delete is not reported done.
    control.insert_record("example.org", www, "A", "192.0.2.1", Some(300));
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("DELETE", RECORD).run(move || hook.recreate_domain("example.org")));
    let e = client
        .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.1"]);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
}

/// A record listed without an identifier can be read and kept, but a write that would change
/// or delete it is refused, and nothing is written.
#[tokio::test]
async fn timeweb_cloud_records_without_identifiers_are_never_written() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let id = control.insert_record("example.org", www, "A", "192.0.2.1", Some(300));
    control.set_null_id(id);
    let read = client
        .get_rrset(&zone(), &dn(www), RecordType::A)
        .await
        .unwrap();
    assert_eq!(
        read,
        Some(rr(www, RecordType::A, Some(300), &["192.0.2.1"]))
    );
    let e = client
        .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    let retuned = rr(www, RecordType::A, Some(600), &["192.0.2.1"]);
    let e = client
        .set_rrset(&zone(), &retuned, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(record_writes(&mock), 0);
    // Adding a value next to it writes only the new record.
    let more = rr(www, RecordType::A, None, &["192.0.2.1", "192.0.2.2"]);
    assert_eq!(
        client.set_rrset(&zone(), &more, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.1", "192.0.2.2"]);
}

/// A replacement that would have to delete a record listed without an identifier is refused
/// before its first request: the create that comes first in the plan is not sent, so the set is
/// not left with old and new values together.
#[tokio::test]
async fn timeweb_cloud_a_plan_with_an_unwritable_step_writes_nothing() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let id = control.insert_record("example.org", www, "A", "192.0.2.1", Some(300));
    control.set_null_id(id);
    let replaced = rr(www, RecordType::A, None, &["192.0.2.2"]);
    let e = client
        .set_rrset(&zone(), &replaced, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!(record_writes(&mock), 0);
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.1"]);
}

/// Two clients sharing a `Context` write one name at once, the first create delayed: the
/// second reads after the first wrote, so its `Expect::Absent` fails.
#[tokio::test]
async fn timeweb_cloud_concurrent_record_writes_are_serialized() {
    let mock = TimewebCloudMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, TOKEN, &ctx);
    let b = client_with(&mock, TOKEN, &ctx);
    mock.faults()
        .push(Fault::on("POST", CREATE).delay(Duration::from_millis(300)));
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

/// Creates and updates are sent once whatever the answer (502, 429, 401); the delete of one
/// record by its identifier is repeated after a 502 only.
#[tokio::test]
async fn timeweb_cloud_record_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let set = rr(www, RecordType::A, None, &["192.0.2.1"]);
    for (fault, kind) in [
        (Fault::on("POST", CREATE).status(502), ErrorKind::Transient),
        (
            Fault::on("POST", CREATE).rate_limited("1"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("POST", CREATE).status(401), ErrorKind::Auth),
    ] {
        mock.log().clear();
        mock.faults().push(fault);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(mock.log().count(Some("POST"), CREATE), 1);
        assert!(control.records().is_empty());
    }
    client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
    let retuned = set
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(900).unwrap()));
    for (fault, kind) in [
        (Fault::on("PATCH", RECORD).status(502), ErrorKind::Transient),
        (
            Fault::on("PATCH", RECORD).rate_limited("1"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("PATCH", RECORD).status(401), ErrorKind::Auth),
    ] {
        mock.log().clear();
        mock.faults().push(fault);
        let e = client
            .set_rrset(&zone(), &retuned, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(mock.log().count(Some("PATCH"), RECORD), 1);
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

/// The record-level requests as the sources describe them: every call addressed to the owner
/// name, the read with `limit` and `offset`, the create with the type's fields, a host name
/// without its trailing dot, always a TTL (the `ttl` setting, 600 by default, where the caller
/// gives none), and no write to a `v1` path but the call that adds a subdomain.
#[tokio::test]
async fn timeweb_cloud_record_request_shapes() {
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
    assert_eq!(get.path, "/api/v1/domains/example.org/dns-records");
    assert_eq!(get.query.as_deref(), Some("limit=100&offset=0"));
    let post = log.matching(Some("POST"), CREATE).pop().unwrap();
    assert_eq!(post.path, "/api/v2/domains/example.org/dns-records");
    assert_eq!(
        post.body_json().unwrap(),
        serde_json::json!({"type": "MX", "value": "mail.example.org", "priority": 10, "ttl": 600})
    );
    let cname = rr(
        "www.example.org",
        RecordType::CNAME,
        Some(3600),
        &["target.example.net."],
    );
    client
        .set_rrset(&zone(), &cname, Expect::Absent)
        .await
        .unwrap();
    let post = mock.log().matching(Some("POST"), CREATE).pop().unwrap();
    assert_eq!(post.path, "/api/v2/domains/www.example.org/dns-records");
    assert_eq!(
        post.body_json().unwrap(),
        serde_json::json!({"type": "CNAME", "value": "target.example.net", "ttl": 3600})
    );
    let aaaa = rr("v6.example.org", RecordType::AAAA, None, &["2001:db8::1"]);
    client
        .set_rrset(&zone(), &aaaa, Expect::Absent)
        .await
        .unwrap();
    let post = mock.log().matching(Some("POST"), CREATE).pop().unwrap();
    assert_eq!(
        post.body_json().unwrap(),
        serde_json::json!({"type": "AAAA", "value": "2001:db8::1", "ttl": 600})
    );
    client
        .delete_rrset(
            &zone(),
            &dn("www.example.org"),
            RecordType::CNAME,
            Expect::Any,
        )
        .await
        .unwrap();
    let delete = mock.log().matching(Some("DELETE"), RECORD).pop().unwrap();
    assert!(
        delete
            .path
            .starts_with("/api/v2/domains/www.example.org/dns-records/"),
        "{}",
        delete.path
    );
    // The configured TTL for a new set.
    let mut config = settings(mock.base_url());
    config.ttl = RrsetTtl::from_secs(120).unwrap();
    let configured = TimewebCloud::new(config, credentials(TOKEN), &context()).unwrap();
    let a = rr("a.example.org", RecordType::A, None, &["192.0.2.1"]);
    configured
        .set_rrset(&zone(), &a, Expect::Absent)
        .await
        .unwrap();
    let post = mock.log().matching(Some("POST"), CREATE).pop().unwrap();
    assert_eq!(
        post.body_json().unwrap(),
        serde_json::json!({"type": "A", "value": "192.0.2.1", "ttl": 120})
    );
    // Every write is a `v2` call, but for the documented call that adds a subdomain.
    let entries = mock.log().entries();
    assert!(
        entries
            .iter()
            .filter(|r| r.method != "GET")
            .all(|r| r.path.starts_with("/api/v2/")
                || (r.method == "POST"
                    && r.path
                        .starts_with("/api/v1/domains/example.org/subdomains/"))),
        "{entries:?}"
    );
}

/// What the echo answers for each record-level request kind.
#[derive(Clone, Copy, Debug)]
enum RecordWrite {
    /// A create: no record at the name.
    Create,
    /// An update in place: a CNAME at the name.
    Update,
    /// A delete: a TXT record with our value at the name.
    Delete,
    /// The domain's answer, the first request of a zone listing, is the echo.
    List,
}

/// The record-level requests against an echo, for every dialect: the create, the update, the
/// delete and the domain's answer. No canary in any error or `Debug`, and the error shows the
/// redaction.
#[tokio::test]
async fn timeweb_cloud_secret_echo_record_level() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    for dialect in dialects() {
        for (kind, statuses) in [
            (RecordWrite::Create, [400, 401, 403, 409, 500].as_slice()),
            (RecordWrite::Update, [400, 401, 403, 409, 500].as_slice()),
            // A 5xx to these idempotent requests is retried with real back-off sleeps; the 5xx
            // body is covered by the create and the update.
            (RecordWrite::Delete, [400, 401, 403].as_slice()),
            (RecordWrite::List, [400, 401, 403].as_slice()),
        ] {
            for &status in statuses {
                let label = format!("{} {:?} {status} {kind:?}", dialect.name, dialect.spelling);
                let existing = match kind {
                    RecordWrite::Create => Some(Existing::Nothing),
                    RecordWrite::Update => Some(Existing::Cname),
                    RecordWrite::Delete => Some(Existing::Ours),
                    RecordWrite::List => None,
                };
                echo.reset(dialect.echo(status).render(answering(
                    dialect.render.clone(),
                    true,
                    existing,
                )));
                let client = echo_client(&echo, &ctx);
                let result = match kind {
                    RecordWrite::Create => {
                        // Not an A or AAAA record: the client refuses those at a name that
                        // begins with an underscore before any request.
                        let set = rr(NAME, RecordType::MX, None, &["10 mx.example.net."]);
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
                    RecordWrite::Create => ("POST", CREATE),
                    RecordWrite::Update => ("PATCH", RECORD),
                    RecordWrite::Delete => ("DELETE", RECORD),
                    RecordWrite::List => ("GET", DOMAIN),
                };
                assert!(
                    echo.log().count(Some(method), path) >= 1,
                    "{label}: the request did not reach the echo"
                );
            }
        }
    }
}

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------

/// The connection check and the listings; writes nothing (`common::live::read_only`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_timeweb_cloud_read_only() {
    common::live::read_only(ProviderId::TimewebCloud).await;
}

/// A zone the account does not hold, an AAAA set, and the bounds of the TTL. Timeweb Cloud
/// does not write NS sets. At a new subdomain, the probe also cleans up the provider's TXT.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_timeweb_cloud_probes() {
    let (client, zone) = common::live::client(ProviderId::TimewebCloud);
    let prefix = live_env("ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_PREFIX");
    let base = zone
        .prepend(&format!("{prefix}-{:016x}", random_u64()))
        .unwrap();
    timeweb_cloud_probes_at(client, zone, &base, common::live::log().clone()).await;
}

/// Runs the standard probes at exact names below `base`. The request log distinguishes a
/// subdomain the test created from one another writer created after the preflight.
#[allow(clippy::print_stderr)]
async fn timeweb_cloud_probes_at(
    client: Arc<AnyProvider>,
    zone: DomainName,
    base: &DomainName,
    log: common::live::RequestLog,
) {
    use common::live::{announce, note, report_cleanup, stop_if_rate_refused};
    use tracing::instrument::WithSubscriber as _;
    use zonewright::TtlSupport;

    const TEST: &str = "probes";
    let capabilities = client.capabilities();
    let TtlSupport::PerRecord { min, max } = capabilities.ttl else {
        panic!("the probe needs the advertised TTL bounds");
    };
    assert!(base.is_within(&zone) && base != &zone);
    let owner = |label| base.prepend(label).unwrap();
    let mut sets = vec![rr(
        owner("v6").as_str(),
        RecordType::AAAA,
        None,
        &["2001:db8::10"],
    )];
    if capabilities.can_write(RecordType::NS) {
        sets.push(rr(
            owner("sub").as_str(),
            RecordType::NS,
            None,
            &["ns.zw-live.example.net."],
        ));
    }
    for (label, ttl) in [("ttl-min", min), ("ttl-max", max)] {
        sets.push(rr(
            owner(label).as_str(),
            RecordType::A,
            Some(ttl),
            &["192.0.2.30"],
        ));
    }
    let names: Vec<_> = sets.iter().map(RrSet::name).collect();

    stop_if_rate_refused(TEST);
    let before = client.list_rrsets(&zone).await.inspect_err(note).unwrap();
    assert!(
        !before.rrsets.iter().any(|set| names.contains(&set.name()))
            && !before
                .skipped
                .iter()
                .any(|entry| names.contains(&&entry.name)),
        "live: {TEST}: an intended owner already holds data"
    );
    announce(TEST, &names);

    let mark = log.mark();
    let body = {
        let (client, zone, sets, log) = (client.clone(), zone.clone(), sets.clone(), log.clone());
        let subscriber = tracing::dispatcher::get_default(Clone::clone);
        let body = async move {
            let missing = dn(&format!("zw-live-{:016x}.invalid", random_u64()));
            stop_if_rate_refused(TEST);
            let mark = log.mark();
            let check = client.check([&missing]).await.inspect_err(note);
            eprintln!("live: {TEST}: check of a zone the account does not hold: {check:?}");
            for sent in log.since(mark) {
                eprintln!("live: {TEST}: missing zone sent {sent:?}");
            }
            assert!(!check.unwrap().zones[0].found);

            stop_if_rate_refused(TEST);
            let mark = log.mark();
            let read = client
                .get_rrset(&missing, &missing, RecordType::A)
                .await
                .inspect_err(note);
            eprintln!("live: {TEST}: read in a zone the account does not hold: {read:?}");
            for sent in log.since(mark) {
                eprintln!("live: {TEST}: missing zone read sent {sent:?}");
            }
            assert!(!matches!(read, Ok(Some(_))), "{read:?}");

            for set in sets {
                stop_if_rate_refused(TEST);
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
                    "live: {TEST}: a create of {} with TTL {:?} gave {outcome:?}",
                    set.rtype(),
                    set.ttl()
                );
                let requests = log.since(mark);
                for sent in &requests {
                    eprintln!("live: {TEST}: {} sent {sent:?}", set.rtype());
                }
                if set.ttl().is_some()
                    && matches!(&outcome, Err(e) if matches!(e.kind(), ErrorKind::InvalidInput | ErrorKind::Rejected))
                {
                    continue;
                }
                assert_eq!(outcome.unwrap(), SetOutcome::Created);
                assert!(timeweb_probe_created(
                    &requests,
                    &timeweb_probe_record_path(set.name())
                ));
                stop_if_rate_refused(TEST);
                let read = client
                    .get_rrset(&zone, set.name(), set.rtype())
                    .await
                    .inspect_err(note)
                    .unwrap();
                eprintln!("live: {TEST}: {} reads back as {read:?}", set.rtype());
                assert_eq!(read.unwrap().records(), set.records());
            }
        };
        tokio::spawn(body.with_subscriber(subscriber)).await
    };
    let body = common::live::body_ended(TEST, &names, body);
    let requests = log.since(mark);
    let mut left = Vec::new();
    for set in &sets {
        let record = timeweb_probe_record_path(set.name());
        if timeweb_probe_created(&requests, &record) {
            cleanup_timeweb_probe_record(&client, &zone, set, &mut left).await;
        } else if timeweb_probe_create_uncertain(&requests, &record) {
            left.push(format!(
                "{} {}: create outcome unknown",
                set.name(),
                set.rtype()
            ));
        }
        let relative = set.name().relative_to(&zone).unwrap();
        let subdomain = format!(
            "/api/v1/domains/{}/subdomains/{relative}",
            zone.without_dot()
        );
        // Observed against the live API of Timeweb Cloud on 2026-12-10
        // (`live_timeweb_cloud_probes`): three new subdomains returned `201`. The probe erased
        // their AAAA and A records, but the post-run listing had three more TXT sets.
        if timeweb_probe_created(&requests, &subdomain) {
            cleanup_timeweb_probe_spf(&client, &zone, set.name(), &mut left).await;
        } else if timeweb_probe_create_uncertain(&requests, &subdomain) {
            left.push(format!(
                "{} TXT: subdomain create outcome unknown",
                set.name()
            ));
        }
    }
    report_cleanup(TEST, &left);
    if let Err(panic) = body {
        std::panic::resume_unwind(panic);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

fn timeweb_probe_record_path(name: &DomainName) -> String {
    format!("/api/v2/domains/{}/dns-records", name.without_dot())
}

fn timeweb_probe_created(requests: &[common::live::Sent], path: &str) -> bool {
    requests.iter().any(|request| {
        request.method == "POST" && request.path == path && request.status == Some(201)
    })
}

fn timeweb_probe_create_uncertain(requests: &[common::live::Sent], path: &str) -> bool {
    requests.iter().any(|request| {
        request.method == "POST"
            && request.path == path
            && matches!(request.status, None | Some(200..=299 | 500..=599))
    })
}

/// Delete only the set this run wrote. A changed set is left for review.
async fn cleanup_timeweb_probe_record(
    client: &AnyProvider,
    zone: &DomainName,
    set: &RrSet,
    left: &mut Vec<String>,
) {
    use common::live::note;
    let (name, rtype) = (set.name(), set.rtype());
    let label = format!("{name} {rtype}");
    if !common::live::cleanup_may_send(left, &label) {
        return;
    }
    match client.get_rrset(zone, name, rtype).await.inspect_err(note) {
        Ok(None) => (),
        Ok(Some(held)) if held.same_records(set) => {
            if common::live::cleanup_may_send(left, &label)
                && let Err(error) = common::live::settle_delete(
                    "probes",
                    "cleanup delete",
                    client,
                    zone,
                    name,
                    rtype,
                    DeleteOutcome::Deleted,
                    || client.delete_rrset(zone, name, rtype, Expect::Matches(&held)),
                )
                .await
            {
                left.push(format!("{label}: {error}"));
            }
        }
        Ok(Some(_)) => left.push(format!("{label}: contents changed, not deleted")),
        Err(error) => left.push(format!("{label}: {error}")),
    }
}

/// Remove the provider's fixed value at the subdomain the probe added. Other TXT values stay.
async fn cleanup_timeweb_probe_spf(
    client: &AnyProvider,
    zone: &DomainName,
    name: &DomainName,
    left: &mut Vec<String>,
) {
    use common::live::note;
    let label = format!("{name} TXT (provider SPF)");
    if !common::live::cleanup_may_send(left, &label) {
        return;
    }
    let value = txt(SUBDOMAIN_SPF);
    if let Err(error) = common::live::settle_value(
        "probes",
        "cleanup removal",
        client,
        zone,
        name,
        &value,
        false,
        RemoveOutcome::Removed,
        || client.remove_txt_value(zone, name, &value),
    )
    .await
    {
        left.push(format!("{label}: {error}"));
        return;
    }
    if !common::live::cleanup_may_send(left, &label) {
        return;
    }
    match client
        .get_rrset(zone, name, RecordType::TXT)
        .await
        .inspect_err(note)
    {
        Ok(Some(held)) if held.records().contains(&value.to_data().unwrap()) => {
            left.push(format!("{label}: the value is still listed"));
        }
        Ok(_) => (),
        Err(error) => left.push(format!("{label}: {error}")),
    }
}

fn live_env(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| panic!("set {key} to run the live test"))
}

/// The test harness itself must remove the provider-added records as well as the three sets.
#[tokio::test]
async fn timeweb_cloud_probes_leave_no_provider_added_records() {
    let (mock, client) = setup().await;
    run_timeweb_mock_probes(client).await;
    for label in ["v6", "ttl-min", "ttl-max"] {
        let name = format!("{label}.probe.example.org");
        assert!(mock.control().txt_values(&name).is_empty(), "{label}");
        assert!(mock.control().records_at(&name, "A").is_empty(), "{label}");
        assert!(
            mock.control().records_at(&name, "AAAA").is_empty(),
            "{label}"
        );
    }
}

/// A pre-existing TXT value at a proposed owner stops the run before any mutation.
#[tokio::test]
async fn timeweb_cloud_probes_refuse_existing_owner() {
    let (mock, client) = setup().await;
    let name = "v6.probe.example.org";
    mock.control()
        .insert_record("example.org", name, "TXT", SUBDOMAIN_SPF, Some(600));
    let error = tokio::spawn(run_timeweb_mock_probes(client))
        .await
        .unwrap_err();
    assert!(error.is_panic());
    assert_eq!(mock.control().txt_values(name), [SUBDOMAIN_SPF]);
    assert_eq!(mock.log().count(Some("POST"), CREATE), 0);
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 0);
}

/// A refusal after the subdomain was added still triggers SPF cleanup. A 409 at the
/// subdomain create establishes no ownership of its TXT record.
#[tokio::test]
async fn timeweb_cloud_probes_clean_only_a_confirmed_subdomain() {
    let name = "v6.probe.example.org";
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("POST", CREATE).skip(1).status(400));
    let error = tokio::spawn(run_timeweb_mock_probes(client))
        .await
        .unwrap_err();
    assert!(error.is_panic());
    assert!(mock.control().txt_values(name).is_empty());

    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("POST", CREATE).skip(1).run(move || {
            hook.insert_record("example.org", name, "TXT", "foreign TXT", Some(600));
        }));
    run_timeweb_mock_probes(client).await;
    assert_eq!(mock.control().txt_values(name), ["foreign TXT"]);
    assert!(mock.control().records_at(name, "AAAA").is_empty());

    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("POST", "/api/v1/domains/*/subdomains/*").run(move || {
            hook.insert_subdomain("example.org", name);
            hook.insert_record("example.org", name, "TXT", SUBDOMAIN_SPF, Some(600));
        }),
    );
    run_timeweb_mock_probes(client).await;
    assert_eq!(mock.control().txt_values(name), [SUBDOMAIN_SPF]);
    assert!(mock.control().records_at(name, "AAAA").is_empty());
}

/// A rate refusal after the subdomain create leaves its TXT for manual cleanup. The probe
/// sends nothing else after the refused request.
#[tokio::test]
async fn timeweb_cloud_probes_do_not_clean_after_rate_refusal() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("POST", CREATE).skip(1).rate_limited("120"));
    let error = tokio::spawn(run_timeweb_mock_probes(client))
        .await
        .unwrap_err();
    assert!(error.is_panic());
    assert_eq!(
        mock.control().txt_values("v6.probe.example.org"),
        [SUBDOMAIN_SPF]
    );
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 0);
    let requests = mock.log().entries();
    let last = requests.last().unwrap();
    assert_eq!(last.method, Method::POST);
    assert_eq!(
        last.path,
        "/api/v2/domains/v6.probe.example.org/dns-records"
    );
}

async fn run_timeweb_mock_probes(client: TimewebCloud) {
    use tracing::instrument::WithSubscriber as _;
    use tracing_subscriber::prelude::*;
    let log = common::live::RequestLog::default();
    let subscriber = tracing_subscriber::registry().with(log.clone());
    timeweb_cloud_probes_at(
        Arc::new(AnyProvider::TimewebCloud(client)),
        zone(),
        &dn("probe.example.org"),
        log,
    )
    .with_subscriber(subscriber)
    .await;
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

/// Adds and removes two values at a challenge name, `_acme-challenge` under a generated label,
/// in the zone the maintainer names, and removes exactly the values it added afterwards, also
/// when the body failed. The first add is what shows that the `v2` create accepts a name with an
/// underscore label that is not a subdomain yet: no subdomain is added, so the test leaves
/// none. The name servers are asked twice, after the adds and after the removals: two waits of
/// up to 1860 s each; the run of 2026-12-07 took 1281 s (21 minutes), expected 15 to 30. About
/// 30 requests. After a rate refusal nothing more is sent and the name is printed.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_timeweb_cloud_add_and_remove() {
    common::live::log();
    let settings = live_env("ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_SETTINGS");
    let credentials = live_env("ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_CREDENTIALS");
    let zone = dn(&live_env("ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_ZONE"));
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = Arc::new(
        AnyProvider::from_json(
            ProviderId::TimewebCloud,
            &settings,
            &SecretString::from(credentials),
            &ctx,
        )
        .unwrap(),
    );
    let tag = random_u64();
    let name = zone
        .prepend(&format!("zw-live-{tag:016x}"))
        .unwrap()
        .prepend("_acme-challenge")
        .unwrap();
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
                    || client.add_txt_value(&zone, &name, a, None),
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
                    || client.add_txt_value(&zone, &name, b, None),
                )
                .await
                .unwrap(),
                AddOutcome::Appended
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
                    AddOutcome::AlreadyPresent,
                    || client.add_txt_value(&zone, &name, b, None),
                )
                .await
                .unwrap(),
                AddOutcome::AlreadyPresent
            );
            // What the API accepted is what the name servers serve.
            let served = values.iter().map(|v| v.to_data().unwrap()).collect();
            common::live::dns(
                ProviderId::TimewebCloud,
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
                    || client.remove_txt_value(&zone, &name, a),
                )
                .await
                .unwrap(),
                RemoveOutcome::Removed
            );
            assert_eq!(
                common::live::settle_value(
                    "add_and_remove",
                    "removal",
                    &client,
                    &zone,
                    &name,
                    a,
                    false,
                    RemoveOutcome::NotPresent,
                    || client.remove_txt_value(&zone, &name, a),
                )
                .await
                .unwrap(),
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
                    || client.remove_txt_value(&zone, &name, b),
                )
                .await
                .unwrap(),
                RemoveOutcome::RrsetDeleted
            );
            common::live::dns(
                ProviderId::TimewebCloud,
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
/// maintainer names: create, read, list, replace, change the TTL, delete. The name servers are
/// asked after the create, after the replacement and the change of the TTL (one wait for both:
/// the change reaches them for the whole zone at once), and after the delete: three waits of up
/// to 1860 s each; the run of 2026-12-07 took 1507 s (25 minutes), expected 20 to 40. About 250
/// requests. The set is written with TTL 60, since a changed or deleted set can be served for
/// the TTL it had. Afterwards it deletes the A rrset at that name, which only this test wrote,
/// also when the body failed, and the TXT record the provider puts at the subdomain the create
/// adds (the client leaves it); after a rate refusal nothing more is sent and the name is
/// printed. The subdomain the client added for the name stays (the client never deletes one)
/// and is printed.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_timeweb_cloud_record_round_trip() {
    common::live::log();
    let settings = live_env("ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_SETTINGS");
    let credentials = live_env("ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_CREDENTIALS");
    let zone = dn(&live_env("ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_ZONE"));
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = Arc::new(
        AnyProvider::from_json(
            ProviderId::TimewebCloud,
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
    let first = set(Some(60), &["192.0.2.1", "192.0.2.2"]);
    let second = set(None, &["192.0.2.2", "192.0.2.3"]);
    let third = set(Some(120), &["192.0.2.2", "192.0.2.3"]);

    common::live::announce("record_round_trip", &[&name]);
    let body = {
        let (client, zone, name) = (client.clone(), zone.clone(), name.clone());
        tokio::spawn(async move {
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
            // The name needed a new subdomain: the provider's TXT record is there, and stays.
            let spf = client
                .get_rrset(&zone, &name, RecordType::TXT)
                .await
                .unwrap();
            assert_eq!(
                spf.as_ref().map(|set| set.records().to_vec()),
                Some(vec![txt(SUBDOMAIN_SPF).to_data().unwrap()]),
                "{spf:?}"
            );
            // What the API accepted is what the name servers serve.
            common::live::dns(
                ProviderId::TimewebCloud,
                &zone,
                &name,
                RecordType::A,
                Dns::Exact(first.records().to_vec()),
            )
            .await;
            let read = client.get_rrset(&zone, &name, RecordType::A).await.unwrap();
            assert_eq!(read.as_ref(), Some(&first));
            let listing = client.list_rrsets(&zone).await.unwrap();
            assert!(listing.rrsets.contains(&first), "{listing:?}");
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
            // An unchanged repeat sends no write.
            let mark = Requests::Live.mark();
            common::live::stop_if_rate_refused("record_round_trip");
            assert_eq!(
                client.set_rrset(&zone, &second, Expect::Any).await.unwrap(),
                SetOutcome::Unchanged
            );
            assert!(!Requests::Live.wrote(mark), "{}", Requests::Live.sent(mark));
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
            // The replacement and the change of the TTL, as the name servers serve them.
            common::live::dns(
                ProviderId::TimewebCloud,
                &zone,
                &name,
                RecordType::A,
                Dns::Exact(third.records().to_vec()),
            )
            .await;
            assert_eq!(
                common::live::settle_delete(
                    "record_round_trip",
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
            common::live::dns(
                ProviderId::TimewebCloud,
                &zone,
                &name,
                RecordType::A,
                Dns::Exact(vec![]),
            )
            .await;
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                None
            );
        })
    };
    let outcome = common::live::body_ended("record_round_trip", &[&name], body.await);

    // Cleanup: the A rrset at the generated name, which nothing but this test wrote, and the
    // TXT record the provider put at the subdomain the test caused there.
    let mut left = Vec::new();
    for rtype in [RecordType::A, RecordType::TXT] {
        if !common::live::cleanup_may_send(&mut left, &format!("{name} {rtype}")) {
            continue;
        }
        if let Err(e) = client.delete_rrset(&zone, &name, rtype, Expect::Any).await {
            common::live::note(&e);
            left.push(format!("{name} {rtype}: {e}"));
        }
    }
    common::live::report_cleanup("record_round_trip", &left);
    live_report_subdomains("record_round_trip", &[&name]);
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

    /// True when a request since `mark` was a write (anything but a `GET`).
    fn wrote(&self, mark: usize) -> bool {
        self.since(mark).iter().any(|(method, _)| method != "GET")
    }

    /// True when the provider refused a request of the run for its rate (`429`): from then on the
    /// run sends nothing more, not even its cleanup (`TESTING_PROVIDERS.md`, section 4, rule 5).
    fn rate_refused(&self) -> bool {
        self.since(0).iter().any(|(_, status)| *status == Some(429))
    }
}

/// Prints a NOT APPLICABLE line of a live test (`TESTING_PROVIDERS.md`, section 1).
#[allow(clippy::print_stderr)]
fn not_applicable(test: &str, what: &str, reason: &str) {
    eprintln!("live: {test}: NOT APPLICABLE: {what}: {reason}");
}

/// What a run of the assumptions writes, built once for the run and for its cleanup: the sets,
/// the name and values of the value operations, and the experiment under a second label.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    base: DomainName,
    tag: String,
    wildcard: DomainName,
    alias: DomainName,
    sets: Vec<RrSet>,
    values_name: DomainName,
    values: Vec<Txt>,
    experiment: Vec<RrSet>,
    /// A CNAME at a name that needs a new subdomain (item 2, the CNAME step).
    new_cname: DomainName,
}

/// The TTL every set of the assumptions is written with: a small one, since a changed or deleted
/// set can be served for the TTL it had. Not the smallest the client accepts (1): the name servers
/// are asked for every set many times over minutes, and 60 is what the earlier runs used.
const PLAN_TTL: u32 = 60;
/// The TTL the changes of the TTL alone ask for.
const PLAN_RAISED_TTL: u32 = 120;

impl Plan {
    fn new(zone: &DomainName, prefix: &str) -> Plan {
        let tag = format!("{:016x}", random_u64());
        let base = zone.prepend(&format!("{prefix}-{tag}")).unwrap();
        assert_ne!(&base, zone);
        let owner = |labels: &str| {
            labels
                .rsplit('.')
                .fold(base.clone(), |name, label| name.prepend(label).unwrap())
        };
        let set = |name: &DomainName, rtype: RecordType, ttl: Option<u32>, texts: &[String]| {
            RrSet::new(
                name.clone(),
                rtype,
                ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
                texts.iter().map(|t| rdata(rtype, t)),
            )
            .unwrap()
        };
        let s = |text: &str| text.to_owned();
        let ttl = Some(PLAN_TTL);
        let wildcard = owner("*");
        // A CNAME at a name that needs a new subdomain would sit next to the provider's TXT
        // record there (`timeweb_cloud_a_cname_at_a_new_subdomain_meets_the_providers_txt_record`):
        // the CNAME below the label is at a name that needs no subdomain.
        let alias = owner("_alias");
        // The TXT classes the client writes (P1 of 2026-12-06 and 2026-12-07).
        let txt_values = [
            txt(&format!("zw-live-{tag}-a")),
            txt(&format!("v=DKIM1; k=rsa; p={tag}")),
            txt(&"z".repeat(255)),
            txt(&format!("zw-live {tag} two words")),
            txt(&format!("zw-live-{tag}-{}", "y".repeat(300))),
        ];
        // The label first: the targets inside the zone point at it.
        let sets = vec![
            set(&base, RecordType::A, ttl, &[s("192.0.2.1"), s("192.0.2.2")]),
            set(
                &base,
                RecordType::AAAA,
                ttl,
                &[s("2001:db8::10"), s("2001:db8::11")],
            ),
            set(
                &base,
                RecordType::MX,
                ttl,
                &[format!("10 {base}"), s("20 mx.example.net.")],
            ),
            RrSet::new(
                base.clone(),
                RecordType::TXT,
                Some(RrsetTtl::from_secs(PLAN_TTL).unwrap()),
                txt_values.iter().map(|v| v.to_data().unwrap()),
            )
            .unwrap(),
            set(&wildcard, RecordType::A, ttl, &[s("192.0.2.20")]),
            set(&alias, RecordType::CNAME, ttl, &[s("target.example.net.")]),
            set(
                &owner("_cname-in"),
                RecordType::CNAME,
                ttl,
                &[base.to_string()],
            ),
            set(
                &owner("_cname-apex"),
                RecordType::CNAME,
                ttl,
                &[zone.to_string()],
            ),
            // The one set without a TTL: it gets the `ttl` setting.
            set(
                &owner("_mx-apex"),
                RecordType::MX,
                None,
                &[format!("10 {zone}")],
            ),
            set(
                &owner("_sip._tcp"),
                RecordType::SRV,
                ttl,
                &[format!("10 0 5060 {base}"), s("20 0 5061 sip.example.net.")],
            ),
            set(
                &owner("_sips._tcp"),
                RecordType::SRV,
                ttl,
                &[format!("10 0 5061 {zone}")],
            ),
        ];
        let values_name = owner("_zw-values");
        let new_cname = owner("alias");
        let values = vec![
            txt(&format!("zw-live-{tag}-value-a")),
            txt(&format!("zw-live {tag} value with spaces")),
            txt(&format!("zw-live-{tag}-{}", "v".repeat(300))),
        ];
        let experiment_base = zone
            .prepend(&format!("{prefix}-{:016x}", random_u64()))
            .unwrap();
        assert_ne!(experiment_base, base);
        let experiment = vec![
            set(
                &experiment_base.prepend("asked-first").unwrap(),
                RecordType::A,
                ttl,
                &[s("192.0.2.30")],
            ),
            set(
                &experiment_base.prepend("*").unwrap(),
                RecordType::A,
                ttl,
                &[s("192.0.2.31")],
            ),
        ];
        Plan {
            zone: zone.clone(),
            base,
            tag,
            wildcard,
            alias,
            sets,
            values_name,
            values,
            experiment,
            new_cname,
        }
    }

    /// Every (name, type) the run may write, and nothing it refuses to write: the cleanup list.
    /// It includes the TXT rrset of every name whose subdomain the run causes: there the
    /// provider puts its own TXT record, which the run removes as an application would.
    fn created(&self) -> Vec<(DomainName, RecordType)> {
        let mut created: Vec<(DomainName, RecordType)> = self
            .sets
            .iter()
            .chain(&self.experiment)
            .map(|s| (s.name().clone(), s.rtype()))
            .collect();
        created.push((self.values_name.clone(), RecordType::TXT));
        created.push((self.new_cname.clone(), RecordType::CNAME));
        for name in self.subdomains() {
            if !created.contains(&(name.clone(), RecordType::TXT)) {
                created.push((name, RecordType::TXT));
            }
        }
        created
    }

    /// The names whose subdomain the client adds on the way: they stay after the run, and the
    /// provider puts its TXT record at each.
    fn subdomains(&self) -> Vec<DomainName> {
        let mut names = vec![
            self.base.clone(),
            self.wildcard.clone(),
            self.new_cname.clone(),
        ];
        names.extend(self.experiment.iter().map(|s| s.name().clone()));
        names
    }
}

/// The three clients of a run: two of different contexts (so with name locks of their own), and
/// one whose token is not a token, for the refusal whose write would stop the publication of the
/// whole zone (if the client ever sent it, the API would refuse it).
struct Clients {
    client: Arc<AnyProvider>,
    other: Arc<AnyProvider>,
    refusing: Arc<AnyProvider>,
}

/// The items of the assumptions (`TESTING_PROVIDERS.md`, section 6), run by
/// `live_timeweb_cloud_assumptions` against the live API and by
/// `timeweb_cloud_assumptions_steps_hold_against_the_mock` against the mock. Returns what did
/// not hold. `dns` asks the zone's name servers; without it every question is printed as not
/// asked. The documentation of the live test says what each item does.
// The output of a run is its record.
#[allow(clippy::print_stderr, clippy::too_many_lines)]
async fn assumptions_steps(
    plan: Plan,
    clients: Clients,
    requests: Requests,
    dns: bool,
) -> Vec<String> {
    const TEST: &str = "assumptions";
    /// Name-server waits that may fail before the rest are skipped: each failed one waits for
    /// the whole propagation timeout.
    const DNS_FAILURES: usize = 2;

    let Clients {
        client,
        other,
        refusing,
    } = clients;
    let Plan {
        zone,
        base,
        tag,
        wildcard,
        alias,
        sets,
        values_name,
        values,
        experiment,
        new_cname,
    } = plan;
    let capabilities = ProviderId::TimewebCloud.meta().capabilities;
    let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
        panic!("the client's record types are not a list");
    };
    // Every type the capabilities say the client writes has a set, and none is at the zone.
    for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
        assert!(
            sets.iter().any(|s| s.rtype() == *rtype),
            "no set of type {rtype}"
        );
    }
    for s in &sets {
        assert!(capabilities.can_write(s.rtype()), "{}", s.rtype());
        assert!(s.name() != &zone, "a set at the zone itself");
    }

    // What did not hold; the run goes on.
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
    let set = |name: &DomainName, rtype: RecordType, texts: &[String]| {
        RrSet::new(
            name.clone(),
            rtype,
            None,
            texts.iter().map(|t| rdata(rtype, t)),
        )
        .unwrap()
    };
    let s = |text: &str| text.to_owned();
    let below = |labels: &str| {
        labels
            .rsplit('.')
            .fold(base.clone(), |name, label| name.prepend(label).unwrap())
    };
    let served = |sets: &[RrSet]| -> Vec<(DomainName, RecordType, Vec<RecordData>)> {
        sets.iter()
            .map(|s| (s.name().clone(), s.rtype(), s.records().to_vec()))
            .collect()
    };
    // One wait for the sets of a phase, or a printed line that they were not asked.
    let ask = |expected: Vec<(DomainName, RecordType, Vec<RecordData>)>, failures: usize| {
        let zone = zone.clone();
        async move {
            if !dns || failures >= DNS_FAILURES {
                for (name, rtype, _) in &expected {
                    eprintln!(
                        "live: dns: NOT ASKED: {name} {rtype} ({})",
                        if dns {
                            "two waits failed before"
                        } else {
                            "a run without the name servers"
                        }
                    );
                }
                return !dns || failures < DNS_FAILURES;
            }
            live_served_all(&zone, &expected).await
        }
    };

    // 1. The zone itself, read only.
    let report = client.check([&zone]).await.unwrap();
    assert!(
        report.credentials_verified && report.zones[0].found,
        "{report:?}"
    );
    for rtype in [RecordType::SOA, RecordType::NS] {
        let read = client.get_rrset(&zone, &zone, rtype).await;
        eprintln!(
            "live: {TEST}: the zone's {rtype} rrset reads as {:?}",
            read.as_ref().map_err(Error::kind)
        );
        note(
            matches!(&read, Err(e) if e.kind() == ErrorKind::UnsupportedRecordType),
            format!("the zone's {rtype} rrset: {read:?}"),
        );
    }
    not_applicable(
        TEST,
        "the zone's SOA and NS rrsets through the API",
        "the API lists neither and the client offers no such type",
    );
    if dns {
        eprintln!("live: {TEST}: the zone's NS and SOA rrsets at the name servers:");
        live_ask(
            &zone,
            &[
                (zone.clone(), RecordType::NS),
                (zone.clone(), RecordType::SOA),
            ],
        )
        .await;
    }

    // 7. Refusals before any write (before the creates, so that a refusal that failed writes at a
    // name the cleanup covers or at none).
    let refused_txt = |text: &str| {
        RrSet::new(
            base.clone(),
            RecordType::TXT,
            None,
            [txt(text).to_data().unwrap()],
        )
        .unwrap()
    };
    let hidden = below("_zw-refused");
    let outside = DomainName::parse(&format!("zw-live-{tag}.example.net")).unwrap();
    let mut refusals: Vec<(String, RrSet)> = vec![
        (
            s("an A set at a name that begins with an underscore"),
            set(&hidden, RecordType::A, &[s("192.0.2.3")]),
        ),
        (
            s("an AAAA set at a name that begins with an underscore"),
            set(&hidden, RecordType::AAAA, &[s("2001:db8::3")]),
        ),
        (
            s("an SRV set at a name without the service labels"),
            set(
                &below("refused"),
                RecordType::SRV,
                &[s("10 0 5060 sip.example.net.")],
            ),
        ),
        (
            s("an SRV set with the weight 5"),
            set(
                &below("_sip._tcp"),
                RecordType::SRV,
                &[s("10 5 5060 sip.example.net.")],
            ),
        ),
        (
            s("a CNAME target of one label"),
            set(&below("refused"), RecordType::CNAME, &[s("localhost.")]),
        ),
        (
            s("a CAA set (a type the client does not write)"),
            set(&base, RecordType::CAA, &[s("0 issue \"ca.example.net\"")]),
        ),
        (
            s("a name outside the zone"),
            set(&outside, RecordType::A, &[s("192.0.2.1")]),
        ),
        (
            s("a TTL of 0"),
            set(&base, RecordType::A, &[s("192.0.2.1")]).with_ttl(secs(0)),
        ),
        (
            s("the provider's default TTL"),
            set(&base, RecordType::A, &[s("192.0.2.1")]).with_ttl(Some(RrsetTtl::ProviderDefault)),
        ),
    ];
    not_applicable(
        TEST,
        "a TTL above the bounds",
        "the client's largest TTL, 2147483647, is the largest a record can carry",
    );
    let refused_values = [
        ("a double quote", format!("zw-live-{tag}-say-\"hi\"")),
        ("a backslash", format!("zw-live-{tag}-back\\slash")),
        ("text outside ASCII", format!("zw-live-{tag}-café")),
        ("a space at the start", format!(" zw-live-{tag}")),
        ("a space at the end", format!("zw-live-{tag} ")),
        ("two spaces in a row", format!("zw-live-{tag}  two")),
        ("a tab", format!("zw-live-{tag}\tx")),
    ];
    for (what, value) in &refused_values {
        refusals.push((format!("a TXT value with {what}"), refused_txt(value)));
    }
    for (what, rrset) in &refusals {
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(&zone, rrset, Expect::Any).await;
        eprintln!(
            "live: {TEST}: refusal of {what}: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        note(
            matches!(&outcome, Err(e) if matches!(e.kind(),
                ErrorKind::InvalidInput | ErrorKind::UnsupportedRecordType
                    | ErrorKind::NameOutsideZone))
                && !requests.wrote(mark),
            format!("{what} was not refused before a write: {outcome:?}"),
        );
    }
    for (what, value) in &refused_values {
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.add_txt_value(&zone, &base, &txt(value), None).await;
        eprintln!(
            "live: {TEST}: add_txt_value with {what}: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
                && !requests.wrote(mark),
            format!("add_txt_value with {what} was not refused before a write"),
        );
    }
    {
        let srv = set(
            &hidden.prepend("_tcp").unwrap().prepend("_sip").unwrap(),
            RecordType::SRV,
            &[s("10 0 5060 sip.example.net.")],
        );
        let mark = requests.mark();
        let outcome = refusing.set_rrset(&zone, &srv, Expect::Any).await;
        eprintln!(
            "live: {TEST}: refusal of an SRV set whose service belongs to a name that begins \
             with an underscore: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
                && requests.since(mark).is_empty(),
            format!(
                "an SRV set whose service belongs to an underscore name was not refused before \
                 any request: {outcome:?}"
            ),
        );
    }

    // 2. Every set: created, read back equal and canonical, unchanged on a repeat.
    // The provider's TXT record at each new subdomain, as read; the client leaves it.
    let provider_spf = |name: &DomainName| {
        RrSet::new(
            name.clone(),
            RecordType::TXT,
            None,
            [txt(SUBDOMAIN_SPF).to_data().unwrap()],
        )
        .unwrap()
    };
    let mut provider: Vec<RrSet> = Vec::new();
    let mut written: Vec<RrSet> = Vec::new();
    for set in &sets {
        let (name, rtype) = (set.name(), set.rtype());
        // A TXT rrset at a name that holds the provider's record: `set_rrset` writes the whole
        // rrset as asked, so the caller's own replacement removes the provider's record.
        let replaces = provider
            .iter()
            .position(|p| p.name() == name && rtype == RecordType::TXT);
        let expected_provider = replaces.map(|_| provider_spf(name));
        let mark = requests.mark();
        let outcome = match &expected_provider {
            Some(spf) => {
                common::live::settle_set(
                    TEST,
                    "replacement",
                    &client,
                    &zone,
                    set,
                    SetOutcome::Replaced,
                    || client.set_rrset(&zone, set, Expect::Matches(spf)),
                )
                .await
            }
            None => {
                common::live::settle_set(
                    TEST,
                    "create",
                    &client,
                    &zone,
                    set,
                    SetOutcome::Created,
                    || client.set_rrset(&zone, set, Expect::Absent),
                )
                .await
            }
        };
        eprintln!(
            "live: {TEST}: {} {name} {rtype} {:?}: {outcome:?}, sent {}",
            if replaces.is_some() {
                "replace the provider's TXT record with"
            } else {
                "create"
            },
            set.records(),
            requests.sent(mark)
        );
        let wanted = if replaces.is_some() {
            SetOutcome::Replaced
        } else {
            SetOutcome::Created
        };
        if !note(
            matches!(&outcome, Ok(o) if *o == wanted),
            format!("create {name} {rtype}: {outcome:?}"),
        ) {
            continue;
        }
        if let Some(index) = replaces {
            provider.remove(index);
        }
        written.push(set.clone());
        // The first record at a new subdomain: the provider's TXT record is there, and stays.
        let first_at_name = written.iter().filter(|w| w.name() == name).count() == 1;
        if first_at_name && rtype != RecordType::TXT && !name.as_str().starts_with('_') {
            let spf = client.get_rrset(&zone, name, RecordType::TXT).await;
            eprintln!(
                "live: {TEST}: after the first create at {name} TXT reads {spf:?} (the provider's \
                 record of the new subdomain)"
            );
            if note(
                matches!(&spf, Ok(Some(read)) if read.same_records(&provider_spf(name))),
                format!("the provider's TXT record is not at {name} after the create: {spf:?}"),
            ) && let Ok(Some(read)) = spf
            {
                provider.push(read);
            }
        }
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
        if let Ok(Some(read)) = &read {
            match set.ttl() {
                Some(asked) => {
                    note(
                        read.ttl() == Some(asked),
                        format!(
                            "{name} {rtype} written with TTL {asked:?} reads {:?}",
                            read.ttl()
                        ),
                    );
                }
                None => eprintln!(
                    "live: {TEST}: {name} {rtype}, written without a TTL, reads TTL {:?} (the \
                     `ttl` setting)",
                    read.ttl()
                ),
            }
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
    not_applicable(
        TEST,
        "NS, CAA and every other type",
        "the API documents A, AAAA, CNAME, MX, SRV and TXT only",
    );
    not_applicable(
        TEST,
        "a set with the provider's default TTL",
        "every record has a TTL of its own (`ProviderDefaultTtl::Absent`)",
    );
    // The values of the value operations, at a name of their own.
    let mut values_added = true;
    for (index, value) in values.iter().enumerate() {
        let expected_add = if index == 0 {
            AddOutcome::Created
        } else {
            AddOutcome::Appended
        };
        let added = common::live::settle_value(
            TEST,
            "add",
            &client,
            &zone,
            &values_name,
            value,
            true,
            expected_add,
            || client.add_txt_value(&zone, &values_name, value, secs(PLAN_TTL)),
        )
        .await;
        eprintln!("live: {TEST}: add value {index} at {values_name}: {added:?}");
        let expected = if index == 0 {
            AddOutcome::Created
        } else {
            AddOutcome::Appended
        };
        values_added &= note(
            matches!(&added, Ok(outcome) if *outcome == expected),
            format!("add value {index} at {values_name}: {added:?}"),
        );
    }
    let values_set = RrSet::new(
        values_name.clone(),
        RecordType::TXT,
        secs(PLAN_TTL),
        values.iter().map(|v| v.to_data().unwrap()),
    )
    .unwrap();
    let read = client.get_rrset(&zone, &values_name, RecordType::TXT).await;
    eprintln!("live: {TEST}: the values at {values_name} read {read:?}");
    note(
        matches!(&read, Ok(Some(read)) if read.same_records(&values_set)),
        format!("the values at {values_name} do not read back as added: {read:?}"),
    );
    if values_added {
        written.push(values_set.clone());
    }
    if requests.rate_refused() {
        note(
            false,
            "the provider refused a request for its rate".to_owned(),
        );
        return failed;
    }

    // 3. The listing of the zone. The provider's listing shows no record other than TXT at a
    // name that is no subdomain, and a name that begins with an underscore cannot be one.
    let listable = |set: &RrSet| {
        let at = if set.rtype() == RecordType::SRV {
            set.name().parent().and_then(|p| p.parent())
        } else {
            Some(set.name().clone())
        };
        set.rtype() == RecordType::TXT || at.is_some_and(|at| !at.as_str().starts_with('_'))
    };
    let mark = requests.mark();
    let listing = client.list_rrsets(&zone).await;
    eprintln!(
        "live: {TEST}: the listing: {:?}, {} requests: {}",
        listing
            .as_ref()
            .map(|l| (l.rrsets.len(), l.skipped.len()))
            .map_err(ToString::to_string),
        requests.since(mark).len(),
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
            let under: Vec<&RrSet> = listing
                .rrsets
                .iter()
                .filter(|l| {
                    l.name() == &base || l.name().as_str().ends_with(&format!(".{}", base.as_str()))
                })
                .collect();
            for listed in &under {
                eprintln!(
                    "live: {TEST}: listed {} {} TTL {:?}: {:?}",
                    listed.name(),
                    listed.rtype(),
                    listed.ttl(),
                    listed.records()
                );
            }
            let mut expected = 0_usize;
            for set in &written {
                let shown = under.iter().any(|listed| {
                    listed.same_records(set) && (set.ttl().is_none() || listed.ttl() == set.ttl())
                });
                if listable(set) {
                    expected += 1;
                    note(
                        shown,
                        format!(
                            "{} {} is not in the listing as written",
                            set.name(),
                            set.rtype()
                        ),
                    );
                } else {
                    if shown {
                        expected += 1;
                    }
                    not_applicable(
                        TEST,
                        &format!(
                            "{} {} in the listing ({})",
                            set.name(),
                            set.rtype(),
                            if shown { "shown" } else { "not shown" }
                        ),
                        "the provider's listing holds no record other than TXT at a name that \
                         is no subdomain",
                    );
                }
            }
            for set in &provider {
                expected += 1;
                note(
                    under.iter().any(|listed| listed.same_records(set)),
                    format!("the provider's TXT record at {} is not listed", set.name()),
                );
            }
            note(
                under.len() == expected,
                format!(
                    "the listing holds {} rrsets under the label, {expected} were expected",
                    under.len()
                ),
            );
        }
        Err(e) => {
            note(false, format!("the listing failed: {e:?}"));
        }
    }

    // 4. The name servers, in one wait: the sets written, and the provider's records.
    let mut all_written = written.clone();
    all_written.extend(provider.iter().cloned());
    if !ask(served(&all_written), dns_failures).await {
        dns_failures += 1;
        note(
            false,
            "the name servers do not serve every set as written".to_owned(),
        );
    }

    // 5. Replacements that keep the TTL, each read back.
    let mut changed: Vec<RrSet> = Vec::new();
    let replacements = [
        set(&base, RecordType::A, &[s("192.0.2.2"), s("192.0.2.3")]),
        set(&alias, RecordType::CNAME, &[base.to_string()]),
        set(
            &base,
            RecordType::MX,
            &[format!("30 {base}"), s("20 mx.example.net.")],
        ),
        set(
            &below("_sip._tcp"),
            RecordType::SRV,
            &[format!("10 0 5070 {base}"), s("20 0 5061 sip.example.net.")],
        ),
        set(
            &below("_sips._tcp"),
            RecordType::SRV,
            &[s("10 0 5061 sips.example.net.")],
        ),
        {
            let mut texts: Vec<RecordData> = sets
                .iter()
                .find(|s| s.name() == &base && s.rtype() == RecordType::TXT)
                .map(|s| s.records().to_vec())
                .unwrap_or_default();
            if let Some(first) = texts.first_mut() {
                *first = txt(&format!("zw-live-{tag}-changed")).to_data().unwrap();
            }
            RrSet::new(base.clone(), RecordType::TXT, None, texts).unwrap()
        },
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
                read.ttl() == secs(PLAN_TTL),
                format!(
                    "{name} {rtype} replaced without a TTL reads {:?}, the set had {PLAN_TTL}",
                    read.ttl()
                ),
            );
        }
        if let (true, Some(slot)) = (ok, written.get_mut(position)) {
            *slot = after.clone().with_ttl(secs(PLAN_TTL));
            changed.push(slot.clone());
        }
    }

    // 6. A change of the TTL alone, on one set of every type.
    let mut retuned_types = Vec::new();
    for (name, rtype) in [
        (wildcard.clone(), RecordType::A),
        (base.clone(), RecordType::AAAA),
        (below("_cname-apex"), RecordType::CNAME),
        (below("_mx-apex"), RecordType::MX),
        (below("_sip._tcp"), RecordType::SRV),
        (base.clone(), RecordType::TXT),
    ] {
        let Some(position) = written
            .iter()
            .position(|w| w.name() == &name && w.rtype() == rtype)
        else {
            continue;
        };
        let Some(retuned) = written
            .get(position)
            .map(|w| w.clone().with_ttl(secs(PLAN_RAISED_TTL)))
        else {
            continue;
        };
        let mark = requests.mark();
        let outcome = common::live::settle(
            TEST,
            "change of the TTL",
            &client,
            &zone,
            &name,
            rtype,
            |read| read.is_some_and(|r| r.same_records(&retuned) && r.ttl() == retuned.ttl()),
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
            && matches!(&read, Ok(Some(read))
                if read.same_records(&retuned) && read.ttl() == retuned.ttl());
        note(
            ok,
            format!(
                "a TTL change of {name} {rtype} did not leave the set with the new TTL and \
                 nothing else changed"
            ),
        );
        if ok {
            retuned_types.push(rtype);
            if let Some(slot) = written.get_mut(position) {
                *slot = retuned.clone();
            }
            changed.retain(|c| !(c.name() == &name && c.rtype() == rtype));
            changed.push(retuned);
        }
    }
    for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
        note(
            retuned_types.contains(rtype),
            format!("no TTL change of a set of type {rtype} held"),
        );
    }
    // 2, continued. A CNAME at a name that needs a new subdomain (decided by the maintainer on
    // 2026-12-07: allowed, and documented). The provider's TXT record arrives with the subdomain
    // and stays next to the CNAME; the client refuses a later write of the CNAME set until it is
    // gone; the application deletes it, and the change goes through.
    {
        let first = set(&new_cname, RecordType::CNAME, &[s("target.example.net.")])
            .with_ttl(secs(PLAN_TTL));
        let outcome = common::live::settle_set(
            TEST,
            "create",
            &client,
            &zone,
            &first,
            SetOutcome::Created,
            || client.set_rrset(&zone, &first, Expect::Absent),
        )
        .await;
        eprintln!("live: {TEST}: CNAME at a new subdomain {new_cname}: {outcome:?}");
        if note(
            matches!(outcome, Ok(SetOutcome::Created)),
            format!("create {new_cname} CNAME: {outcome:?}"),
        ) {
            let spf = client.get_rrset(&zone, &new_cname, RecordType::TXT).await;
            eprintln!("live: {TEST}: next to the CNAME, {new_cname} TXT reads {spf:?}");
            note(
                matches!(&spf, Ok(Some(read)) if read.same_records(&provider_spf(&new_cname))),
                format!("the provider's TXT record is not next to the CNAME: {spf:?}"),
            );
            let after = set(&new_cname, RecordType::CNAME, &[base.to_string()]);
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            let refused = client.set_rrset(&zone, &after, Expect::Any).await;
            // An observation: the client's refusal (RFC 1034 section 3.6.2), with no write.
            eprintln!(
                "live: {TEST}: OBSERVATION: a change of the CNAME next to the provider's TXT \
                 record: {:?}, sent {}",
                refused.as_ref().map_err(|e| (e.kind(), e.to_string())),
                requests.sent(mark)
            );
            common::live::stop_if_rate_refused(TEST);
            let deleted = client
                .delete_rrset(
                    &zone,
                    &new_cname,
                    RecordType::TXT,
                    Expect::Matches(&provider_spf(&new_cname)),
                )
                .await;
            eprintln!(
                "live: {TEST}: the provider's TXT record at {new_cname} deleted: {deleted:?}"
            );
            note(
                matches!(deleted, Ok(DeleteOutcome::Deleted)),
                format!("delete {new_cname} TXT: {deleted:?}"),
            );
            let changed_cname = common::live::settle_set(
                TEST,
                "replacement",
                &client,
                &zone,
                &after,
                SetOutcome::Replaced,
                || client.set_rrset(&zone, &after, Expect::Any),
            )
            .await;
            eprintln!("live: {TEST}: then the change of the CNAME: {changed_cname:?}");
            if note(
                matches!(changed_cname, Ok(SetOutcome::Replaced)),
                format!("change {new_cname} CNAME after the TXT record is gone: {changed_cname:?}"),
            ) {
                // Asked at the name servers with the other changes, deleted with the other sets.
                let now = after.clone().with_ttl(secs(PLAN_TTL));
                written.push(now.clone());
                changed.push(now);
            }
        }
    }

    // 7, continued. A CNAME next to other data is refused after the read, before a write.
    {
        let cname = set(&base, RecordType::CNAME, &[s("target.example.net.")]);
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(&zone, &cname, Expect::Any).await;
        eprintln!(
            "live: {TEST}: a CNAME next to other data: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
                && !requests.wrote(mark),
            format!("a CNAME next to other data was not refused: {outcome:?}"),
        );
    }

    // 8. Value operations on the set the record level wrote, and two clients at once.
    if let Some(txt_set) = written
        .iter()
        .find(|w| w.name() == &base && w.rtype() == RecordType::TXT)
        .cloned()
    {
        let joined = txt(&format!("zw-live-{tag}-joined"));
        let mark = requests.mark();
        let added = common::live::settle_value(
            TEST,
            "add",
            &client,
            &zone,
            &base,
            &joined,
            true,
            AddOutcome::Appended,
            || client.add_txt_value(&zone, &base, &joined, None),
        )
        .await;
        eprintln!(
            "live: {TEST}: a value added to {base} TXT: {added:?}, sent {}",
            requests.sent(mark)
        );
        note(
            matches!(added, Ok(AddOutcome::Appended)),
            format!("a value added to the TXT set: {added:?}"),
        );
        let read = client.get_rrset(&zone, &base, RecordType::TXT).await;
        eprintln!("live: {TEST}: with the value {base} TXT reads {read:?}");
        note(
            matches!(&read, Ok(Some(read))
                if read.records().len() == txt_set.records().len() + 1
                && read.contains(&joined.to_data().unwrap())
                && txt_set.records().iter().all(|r| read.contains(r))
                && read.ttl() == txt_set.ttl()),
            "the TXT set does not hold its values and the added one".to_owned(),
        );
        let mark = requests.mark();
        let removed = common::live::settle_value(
            TEST,
            "removal",
            &client,
            &zone,
            &base,
            &joined,
            false,
            RemoveOutcome::Removed,
            || client.remove_txt_value(&zone, &base, &joined),
        )
        .await;
        eprintln!(
            "live: {TEST}: the value removed from {base} TXT: {removed:?}, sent {}",
            requests.sent(mark)
        );
        note(
            matches!(removed, Ok(RemoveOutcome::Removed)),
            format!("the value removed from the TXT set: {removed:?}"),
        );
        let read = client.get_rrset(&zone, &base, RecordType::TXT).await;
        note(
            matches!(&read, Ok(Some(read))
                if read.same_records(&txt_set) && read.ttl() == txt_set.ttl()),
            format!("after the removal the TXT set reads {read:?}"),
        );
    }
    if values_added {
        let both = txt(&format!("zw-live-{tag}-both"));
        let mark = requests.mark();
        let (a, b) = tokio::join!(
            client.add_txt_value(&zone, &values_name, &both, None),
            other.add_txt_value(&zone, &values_name, &both, None),
        );
        eprintln!(
            "live: {TEST}: two clients add one value at once: {a:?} and {b:?}, sent {}",
            requests.sent(mark)
        );
        note(
            a.is_ok() && b.is_ok(),
            format!("two clients adding one value at once: {a:?} and {b:?}"),
        );
        let read = client.get_rrset(&zone, &values_name, RecordType::TXT).await;
        eprintln!(
            "live: {TEST}: after both adds {values_name} TXT reads {read:?} (an rrset holds a \
             value once, whatever number of records hold it)"
        );
        note(
            matches!(&read, Ok(Some(read)) if read.contains(&both.to_data().unwrap())),
            format!("the value both clients added is not there: {read:?}"),
        );
        let removed = common::live::settle_value(
            TEST,
            "removal",
            &client,
            &zone,
            &values_name,
            &both,
            false,
            RemoveOutcome::Removed,
            || client.remove_txt_value(&zone, &values_name, &both),
        )
        .await;
        eprintln!("live: {TEST}: the value both clients added, removed: {removed:?}");
        note(
            matches!(removed, Ok(RemoveOutcome::Removed)),
            format!("the value both clients added, removed: {removed:?}"),
        );
        let read = client.get_rrset(&zone, &values_name, RecordType::TXT).await;
        note(
            matches!(&read, Ok(Some(read)) if read.same_records(&values_set)),
            format!("after the removal {values_name} TXT reads {read:?}"),
        );
    }
    if requests.rate_refused() {
        note(
            false,
            "the provider refused a request for its rate".to_owned(),
        );
        return failed;
    }

    // 5 and 6, at the name servers: one wait for every set the replacements and the changes of
    // the TTL left.
    if !ask(served(&changed), dns_failures).await {
        dns_failures += 1;
        note(
            false,
            "the name servers do not serve every set as changed".to_owned(),
        );
    }

    // 11. The experiment starts: its name asked for before it exists, then it and a wildcard
    // next to it created.
    let mut experiment_written = Vec::new();
    if dns {
        eprintln!(
            "live: {TEST}: experiment: {} A asked for before it exists",
            experiment[0].name()
        );
        live_ask(&zone, &[(experiment[0].name().clone(), RecordType::A)]).await;
    }
    let experiment_created = std::time::Instant::now();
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
        if note(
            matches!(outcome, Ok(SetOutcome::Created)),
            format!("experiment: create {} A: {outcome:?}", set.name()),
        ) {
            experiment_written.push(set.clone());
        }
    }

    // 9. Deletes, and a read at once after each.
    let mut deleted: Vec<RrSet> = Vec::new();
    for set in &written {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        let ok = if name == &values_name {
            let mut all = true;
            for (index, value) in values.iter().enumerate() {
                let expected_outcome = if index + 1 == values.len() {
                    RemoveOutcome::RrsetDeleted
                } else {
                    RemoveOutcome::Removed
                };
                let removed = common::live::settle_value(
                    TEST,
                    "removal",
                    &client,
                    &zone,
                    name,
                    value,
                    false,
                    expected_outcome,
                    || client.remove_txt_value(&zone, name, value),
                )
                .await;
                let expected = if index + 1 == values.len() {
                    RemoveOutcome::RrsetDeleted
                } else {
                    RemoveOutcome::Removed
                };
                all &= note(
                    matches!(&removed, Ok(outcome) if *outcome == expected),
                    format!("remove value {index} at {name}: {removed:?}"),
                );
            }
            eprintln!(
                "live: {TEST}: the values at {name} removed one by one, sent {}",
                requests.sent(mark)
            );
            all
        } else if rtype == RecordType::TXT {
            // Two clients that do not share a lock: both read the records, both delete them,
            // and the slower one may be answered that a record is not there.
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
            )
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
            )
        };
        let read = client.get_rrset(&zone, name, rtype).await;
        let gone = note(
            matches!(read, Ok(None)),
            format!("a read at once after the delete of {name} {rtype}: {read:?}"),
        );
        if ok && gone {
            deleted.push(set.clone());
        } else {
            eprintln!("live: dns: NOT ASKED: the absence of {name} {rtype} (its delete failed)");
        }
    }
    // The provider's TXT records the run caused: removed as an application would, by value.
    for set in &provider {
        let name = set.name();
        let spf = txt(SUBDOMAIN_SPF);
        let removed = common::live::settle_value(
            TEST,
            "removal",
            &client,
            &zone,
            name,
            &spf,
            false,
            RemoveOutcome::RrsetDeleted,
            || client.remove_txt_value(&zone, name, &spf),
        )
        .await;
        eprintln!("live: {TEST}: the provider's TXT record at {name} removed: {removed:?}");
        let ok = note(
            matches!(removed, Ok(RemoveOutcome::RrsetDeleted)),
            format!("the provider's TXT record at {name} removed: {removed:?}"),
        );
        let read = client.get_rrset(&zone, name, RecordType::TXT).await;
        if note(
            matches!(read, Ok(None)),
            format!("a read at once after the removal at {name}: {read:?}"),
        ) && ok
        {
            deleted.push(set.clone());
        }
    }
    eprintln!("live: {TEST}: a read at once after each delete found nothing, unless noted above");
    if requests.rate_refused() {
        note(
            false,
            "the provider refused a request for its rate".to_owned(),
        );
        return failed;
    }

    // 9, at the name servers: one wait for the absence of every deleted set, and the experiment
    // observed during it (11), so that it adds no wait of its own.
    let gone: Vec<(DomainName, RecordType, Vec<RecordData>)> = deleted
        .iter()
        .map(|s| (s.name().clone(), s.rtype(), Vec::new()))
        .collect();
    let observed = async {
        if !dns {
            return;
        }
        for set in &experiment_written {
            eprintln!(
                "live: {TEST}: experiment: {} A observed from {:?} after the creates",
                set.name(),
                experiment_created.elapsed()
            );
        }
        // One after the other: once the first is served, the second, written with it, is
        // normally served too.
        for set in &experiment_written {
            live_observe(
                &zone,
                set.name(),
                RecordType::A,
                set.records().to_vec(),
                live_dns_timeout(),
            )
            .await;
        }
        eprintln!(
            "live: {TEST}: experiment: observed until {:?} after the creates",
            experiment_created.elapsed()
        );
    };
    let (absent, ()) = tokio::join!(ask(gone, dns_failures), observed);
    if !absent {
        note(
            false,
            "the name servers still serve a set after its delete".to_owned(),
        );
    }
    // The experiment's sets are deleted, and the provider's TXT records of their subdomains
    // removed; their removal is not waited for.
    for set in &experiment_written {
        common::live::stop_if_rate_refused(TEST);
        let outcome = client
            .delete_rrset(&zone, set.name(), RecordType::A, Expect::Matches(set))
            .await;
        note(
            matches!(outcome, Ok(DeleteOutcome::Deleted)),
            format!("experiment: delete {} A: {outcome:?}", set.name()),
        );
        common::live::stop_if_rate_refused(TEST);
        let removed = client
            .remove_txt_value(&zone, set.name(), &txt(SUBDOMAIN_SPF))
            .await;
        note(
            matches!(removed, Ok(RemoveOutcome::RrsetDeleted)),
            format!(
                "experiment: the provider's TXT record at {} removed: {removed:?}",
                set.name()
            ),
        );
    }
    failed
}

/// Exercises every assumption of the client at once, by the standard procedure
/// (`TESTING_PROVIDERS.md`, section 6), in the zone `ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_ZONE` under
/// one generated label `<ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_PREFIX>-<16 hex digits>` (the experiment
/// under a second one); it writes nothing at the zone itself, whose SPF TXT record must stay.
/// Its items are [`assumptions_steps`], which `timeweb_cloud_assumptions_steps_hold_against_the_mock`
/// runs against the mock. Every item prints what it met (`live: assumptions: ...`); a check that
/// does not hold is printed as `FAILED`, the run goes on, and the test fails at its end with
/// the list.
///
/// A change reaches the zone's name servers for the whole zone at once and took up to 871 s.
/// So the name servers are asked once per phase, for every set the phase wrote, changed or
/// removed: after the creates, after the replacements and changes of the TTL, after the
/// deletes; the experiment is observed during the third wait. Sets are written with TTL 60 and
/// changed to 120.
///
/// 1. The zone itself: its SOA and NS through `get_rrset` (`UnsupportedRecordType`: the API
///    lists neither), and the NS and SOA rrsets at the name servers, an observation.
/// 2. One set or more of every type the client writes (A, AAAA, CNAME, MX, SRV, TXT), created
///    with `Expect::Absent`, read back equal, canonical and with its TTL, and `Unchanged` with
///    no write when set again: at the label (A, AAAA, MX and TXT) and a wildcard below it, each a
///    new subdomain, where the provider's TXT record `v=spf1 include:_spf.timeweb.ru ~all` must
///    be found after the first create (the client leaves it); the TXT set at the label is written
///    with `Expect::Matches` of that record and `Replaced`: `set_rrset` writes the whole rrset,
///    so the caller's own replacement removes the provider's record. `_sip._tcp` and
///    `_sips._tcp` below the label, and names that begin with an underscore (three CNAME sets and
///    an MX set, no subdomain), and a CNAME at `alias` below the label, a name that needs a new
///    subdomain: the provider's TXT record must be next to it, a change of the CNAME is refused by
///    the client (printed as an observation), the TXT rrset is deleted with `delete_rrset`, and
///    the change then goes through and is asked at the name servers with the other changes; two
///    members for A, AAAA, MX and SRV, five
///    TXT values (plain; `;` and `=`; 255 octets; spaces inside; 300 octets); CNAME, MX and SRV
///    targets outside the zone, inside it and the zone itself; one set without a TTL (the `ttl`
///    setting). Then three values added with `add_txt_value` at a name of their own.
/// 3. `list_rrsets` holds every set as written and the provider's TXT record at the wildcard,
///    and nothing else under the label; records other than TXT at names that are no subdomain
///    are NOT APPLICABLE (the listing rule).
/// 4. One wait: every name server serves exactly each set, the wildcard asked by its own name,
///    and the provider's record at the wildcard.
/// 5. Replacements that keep the TTL: an A set that keeps one member and loses one, a CNAME
///    target, an MX priority, an SRV port, an SRV target, one TXT value.
/// 6. The TTL alone on one set of every type. Then one wait for every set 5 and 6 left.
/// 7. Refusals before any write: A and AAAA at an underscore name; an SRV set whose service
///    belongs to one (through a client whose token is not a token: that record would stop the
///    publication of the whole zone); an SRV set without service labels, one with a weight; a
///    CNAME target of one label; CAA; a name outside the zone; a TTL of 0 and the provider's
///    default; TXT values with `"`, `\`, non-ASCII text, a space at either end, two spaces in a
///    row and a tab, through `set_rrset` and `add_txt_value`; a CNAME next to other data.
/// 8. A value joins and leaves the TXT set the record level wrote; two clients of different
///    contexts add one value at once (the API refuses the second create with `409`
///    `dns_record_exists`, and that client reads again and finds the value).
/// 9. Deletes: the TXT set by two clients at once, the values one by one, every other set with
///    `Expect::Matches`, the provider's record at the wildcard with `remove_txt_value` (as an
///    application that does not want it would), a read at once after each; one wait for the
///    absence of every set whose delete succeeded.
/// 10. The unobserved assumptions of `src/providers/timeweb_cloud/` are NOT COVERED, below.
/// 11. The experiment: `asked-first` A under the second label is asked for before it exists;
///     it and a wildcard next to it are created and observed during the wait of 9, each server's
///     time printed; both are deleted, with the provider's TXT records of their subdomains, and
///     their removal is not waited for.
///
/// NOT APPLICABLE: the zone's SOA and NS through the API (the API lists neither); NS, CAA and
/// every other type (the API documents A, AAAA, CNAME, MX, SRV and TXT only); a set with the
/// provider's default TTL (every record has its own); a TTL above the bounds (the client's
/// largest is the largest a record can carry); records other than TXT at names that are no
/// subdomain in the listing (the provider's listing does not hold them).
///
/// NOT COVERED: a listing that states names relative to a subdomain, a record without an
/// identifier or a TTL, a `data.subdomain` beside an `fqdn` other than the zone (the API was not
/// seen to give any of these); `404` for the listing of a subdomain deleted after the domain's
/// answer named it (the client never deletes a subdomain); records at the zone itself (the test
/// writes none; probes of plain requests on 2026-12-08 settled their listings); an SRV service
/// that repeats itself (the client cannot write one); a rate-limit answer, a refused or expired
/// token (not reached on an ordinary run; the mock tests cover them); what the name servers serve
/// for a name that holds a CNAME next to a TXT record (the run removes the TXT record before it
/// asks them; the probe `cnametxt` of 2026-12-08 saw the CNAME served alone). A listing
/// of more than one page is not part of this test: `live_timeweb_cloud_read_only` after the
/// probe that made 115 TXT records listed 137 rrsets once each in 32 requests (2026-12-07).
///
/// About 4200 requests (every read lists the zone and each of its subdomains), spaced by the
/// client's pacing (60 ms by default, about four minutes in all). Three waits at the name servers
/// of up to 1860 s each; on 2026-12-07 the run took 2405 s (40 minutes): expected 40 to 55
/// minutes, at most about 100 when every wait runs out. Writes whose answer leaves the outcome
/// open are settled by a read (`common::live::settle`).
/// Everything it created is deleted afterwards by name and type, also when an item failed; after
/// a rate refusal nothing more is sent and the announced names are printed. The subdomains the
/// client added (the label, the wildcard and the experiment's two names) stay, by design, and
/// are printed (`SUBDOMAIN LEFT`); the provider's TXT records in them are removed.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_timeweb_cloud_assumptions() {
    const TEST: &str = "assumptions";
    let id = ProviderId::TimewebCloud;
    let (client, zone) = common::live::client(id);
    let (other, _) = common::live::client(id);
    let refusing = Arc::new(
        AnyProvider::from_json(
            id,
            &common::live::env("ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_SETTINGS"),
            &SecretString::from(r#"{"token":"zw-live-not-a-token"}"#.to_owned()),
            &Context::new(zonewright::ContextOptions::default()).unwrap(),
        )
        .unwrap(),
    );
    let plan = Plan::new(
        &zone,
        &common::live::env("ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_PREFIX"),
    );
    let created = plan.created();
    let mut announced: Vec<&DomainName> = created.iter().map(|(name, _)| name).collect();
    announced.dedup();
    common::live::announce(TEST, &announced);

    let body = tokio::spawn(assumptions_steps(
        plan.clone(),
        Clients {
            client: client.clone(),
            other,
            refusing,
        },
        Requests::Live,
        true,
    ));
    let outcome = common::live::body_ended(TEST, &announced, body.await);

    // Cleanup: every name and type the test may have written at, by name, since a listing does
    // not show every name that begins with an underscore.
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
    let subdomains = plan.subdomains();
    live_report_subdomains(TEST, &subdomains.iter().collect::<Vec<_>>());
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

/// The twin of `live_timeweb_cloud_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2):
/// the same items against the mock, without the name servers. Every item holds, and after the
/// cleanup no record is left under the labels.
#[tokio::test]
async fn timeweb_cloud_assumptions_steps_hold_against_the_mock() {
    let (mock, _client) = setup().await;
    let build = |token: &str| {
        Arc::new(
            AnyProvider::from_json(
                ProviderId::TimewebCloud,
                &settings_json(&mock),
                &SecretString::from(serde_json::json!({ "token": token }).to_string()),
                // A context each, as two processes would have: the clients share no name
                // locks, so the items of two clients at once race as in the live run.
                &context(),
            )
            .unwrap(),
        )
    };
    let client = build(TOKEN);
    let plan = Plan::new(&zone(), "zwlive");
    let failed = assumptions_steps(
        plan.clone(),
        Clients {
            client: client.clone(),
            other: build(TOKEN),
            refusing: build("zw-live-not-a-token"),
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
    let labels = [
        plan.base.clone(),
        plan.experiment[0].name().parent().unwrap(),
    ];
    let left: Vec<_> = mock
        .control()
        .records()
        .into_iter()
        .filter(|r| {
            let owner = if r.subdomain.is_empty() {
                r.domain.clone()
            } else {
                format!("{}.{}", r.subdomain, r.domain)
            };
            labels.iter().any(|label| dn(&owner).is_within(label))
        })
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

/// The wait for the name servers: `ZONEWRIGHT_LIVE_DNS_TIMEOUT_SECS`, else the provider's
/// default propagation timeout, as `common::live::dns` takes it.
fn live_dns_timeout() -> Duration {
    std::env::var("ZONEWRIGHT_LIVE_DNS_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_secs)
        .or(ProviderId::TimewebCloud.meta().default_propagation_timeout)
        .unwrap_or(Duration::from_secs(300))
}

/// `common::live::dns` with `Dns::Exact` for many rrsets in one wait, as a result instead of a
/// panic: every authoritative name server of `zone` is asked every question in every round,
/// until each answers each exactly as expected (an empty list: the rrset is gone) or the wait of
/// `live_dns_timeout` has passed. A change at this provider reaches the name servers for the
/// whole zone at once and takes minutes (`src/providers/timeweb_cloud/meta.rs`), so the sets a
/// step wrote are asked for together: one wait, not one per set. Prints the time each server
/// took and, on a timeout, each server's last answers. `ZONEWRIGHT_LIVE_DNS=off` skips it.
#[cfg(feature = "inspector")]
// The output of a live run is its record.
#[allow(clippy::print_stderr)]
async fn live_served_all(
    zone: &DomainName,
    expected: &[(DomainName, RecordType, Vec<RecordData>)],
) -> bool {
    use zonewright::inspector::{
        Condition, Expectation, Inspector, InspectorConfig, InspectorError, Question, Report,
        WaitOptions,
    };

    if std::env::var("ZONEWRIGHT_LIVE_DNS").is_ok_and(|v| v == "off") {
        for (name, rtype, _) in expected {
            eprintln!("live: dns: SKIPPED for {name} {rtype} (ZONEWRIGHT_LIVE_DNS=off)");
        }
        return true;
    }
    let timeout = live_dns_timeout();
    let rows = |report: &Report| {
        for row in &report.servers {
            eprintln!(
                "live: dns:   {:?} {:?}: satisfied={} after={:?} not_asked={:?} answers={:?}",
                row.server.name,
                row.server.addr,
                row.satisfied,
                row.first_satisfied_after,
                row.server.not_asked,
                row.answers
            );
        }
    };
    let inspector = match Inspector::new(InspectorConfig::default()) {
        Ok(inspector) => inspector,
        Err(e) => {
            eprintln!("live: dns: no inspector: {e:?}");
            return false;
        }
    };
    let mut all = true;
    // The inspector takes at most 32 expectations in one wait (its default limit).
    for chunk in expected.chunks(32) {
        let expectations: Vec<Expectation> = chunk
            .iter()
            .map(|(name, rtype, records)| {
                Expectation::new(
                    Question::new(name.clone(), *rtype),
                    Condition::Exact(records.clone()),
                )
            })
            .collect();
        for (name, rtype, records) in chunk {
            eprintln!("live: dns: asking for {name} {rtype}, expecting exactly {records:?}");
        }
        match inspector
            .wait(zone, &expectations, &WaitOptions::new(timeout))
            .await
        {
            Ok(report) => {
                eprintln!(
                    "live: dns: the {} sets above are as expected at every name server after \
                     {:?} ({} rounds)",
                    chunk.len(),
                    report.elapsed,
                    report.rounds
                );
                rows(&report);
            }
            Err(InspectorError::Timeout { report, .. }) => {
                eprintln!(
                    "live: dns: the {} sets above are NOT as expected at every name server \
                     within {timeout:?}",
                    chunk.len()
                );
                rows(&report);
                all = false;
            }
            Err(e) => {
                eprintln!("live: dns: the name servers could not be asked: {e:?}");
                all = false;
            }
        }
    }
    all
}

/// Without the `inspector` feature the name servers are not asked; the skip is printed.
#[cfg(not(feature = "inspector"))]
#[allow(clippy::print_stderr)]
async fn live_served_all(
    _zone: &DomainName,
    expected: &[(DomainName, RecordType, Vec<RecordData>)],
) -> bool {
    for (name, rtype, _) in expected {
        eprintln!("live: dns: SKIPPED for {name} {rtype} (built without the inspector feature)");
    }
    true
}

/// One round of questions at every authoritative name server of `zone`, each answer printed:
/// an observation that judges nothing. `ZONEWRIGHT_LIVE_DNS=off` skips it.
#[cfg(feature = "inspector")]
#[allow(clippy::print_stderr)]
async fn live_ask(zone: &DomainName, questions: &[(DomainName, RecordType)]) {
    use zonewright::inspector::{Inspector, InspectorConfig, Question};

    if std::env::var("ZONEWRIGHT_LIVE_DNS").is_ok_and(|v| v == "off") {
        eprintln!("live: dns: SKIPPED a look at the name servers (ZONEWRIGHT_LIVE_DNS=off)");
        return;
    }
    let questions: Vec<Question> = questions
        .iter()
        .map(|(name, rtype)| Question::new(name.clone(), *rtype))
        .collect();
    let inspector = match Inspector::new(InspectorConfig::default()) {
        Ok(inspector) => inspector,
        Err(e) => {
            eprintln!("live: dns: no inspector: {e:?}");
            return;
        }
    };
    match inspector.observe(zone, &questions).await {
        Ok(rows) => {
            for (server, answers) in rows {
                eprintln!(
                    "live: dns:   {:?} {:?} not_asked={:?}: {questions:?} answered {answers:?}",
                    server.name, server.addr, server.not_asked
                );
            }
        }
        Err(e) => eprintln!("live: dns: the name servers could not be asked: {e:?}"),
    }
}

#[cfg(not(feature = "inspector"))]
#[allow(clippy::print_stderr)]
async fn live_ask(_zone: &DomainName, _questions: &[(DomainName, RecordType)]) {
    eprintln!(
        "live: dns: SKIPPED a look at the name servers (built without the inspector feature)"
    );
}

/// Prints the names at which the client added a subdomain for a live test: the client never
/// deletes one (`src/providers/timeweb_cloud/subdomains.rs`), so after a run they stay, empty,
/// until somebody removes them (the provider's panel, or a script of plain requests that
/// deletes the empty subdomains of these exact names).
#[allow(clippy::print_stderr)]
fn live_report_subdomains(test: &str, names: &[&DomainName]) {
    for name in names {
        eprintln!(
            "live: {test}: SUBDOMAIN LEFT: {name} (the client never deletes a subdomain; delete \
             it, empty, by hand)"
        );
    }
}

/// Asks every authoritative name server of `zone` for `name` and `rtype` until each answers
/// exactly `expected` or `timeout` has passed, and prints what each server answered last and when
/// it first answered as expected. An observation: it fails nothing, whatever the servers say.
#[cfg(feature = "inspector")]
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

/// Every record at the provider has a TTL of its own (`ProviderDefaultTtl::Absent`; observed
/// against the live API on 2026-12-06: a record written without `ttl` gets 600 and is listed
/// with it): a request for the provider's default is refused before any request, at both
/// levels; a set written without a TTL gets the `ttl` setting, 600 by default, stated in every
/// create, and reads back with it; the same set again changes nothing; and the `ttl` setting is
/// a number, with `null` and a missing key meaning 600 and `"provider_default"` refused.
#[tokio::test]
async fn timeweb_cloud_every_record_has_a_ttl() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let default = Some(RrsetTtl::ProviderDefault);
    let secs = |secs: u32| Some(RrsetTtl::from_secs(secs).unwrap());
    let www = "www.example.org";
    control.insert_subdomain("example.org", www);
    let set = |ttl: Option<RrsetTtl>| {
        rr(www, RecordType::A, None, &["192.0.2.1", "192.0.2.2"]).with_ttl(ttl)
    };

    // The provider's default cannot be asked for.
    let e = client
        .set_rrset(&zone(), &set(default), Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e}");
    let e = client
        .add_txt_value(&zone(), &name(), &txt("AAA"), default)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e}");
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());

    // Without a TTL: the setting, stated in each create.
    assert_eq!(
        client
            .set_rrset(&zone(), &set(None), Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let posts = mock.log().matching(Some("POST"), CREATE);
    assert_eq!(posts.len(), 2);
    assert!(posts.iter().all(|p| p.body_json().unwrap()["ttl"] == 600));
    let read = client
        .get_rrset(&zone(), &dn(www), RecordType::A)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, set(secs(600)));
    let before = record_writes(&mock);
    for wanted in [read.clone(), set(None)] {
        assert_eq!(
            client
                .set_rrset(&zone(), &wanted, Expect::Matches(&read))
                .await
                .unwrap(),
            SetOutcome::Unchanged
        );
    }
    assert_eq!(record_writes(&mock), before);
    // To another number: an update of each record with it.
    assert_eq!(
        client
            .set_rrset(&zone(), &set(secs(3600)), Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(mock.log().count(Some("PATCH"), RECORD), 2);
    assert!(
        control
            .records_at(www, "A")
            .iter()
            .all(|r| r.ttl == Some(3600))
    );

    // The setting: `null` and a missing key are 600, a number keeps its meaning, and
    // "provider_default" is refused when the client is built.
    let build = |ttl: Option<serde_json::Value>| {
        let mut settings: serde_json::Value = serde_json::from_str(&settings_json(&mock)).unwrap();
        match &ttl {
            Some(value) => settings["ttl"] = value.clone(),
            None => {
                settings.as_object_mut().unwrap().remove("ttl");
            }
        }
        AnyProvider::from_json(
            ProviderId::TimewebCloud,
            &settings.to_string(),
            &format!(r#"{{"token":"{TOKEN}"}}"#).into(),
            &context(),
        )
    };
    let e = build(Some(serde_json::json!("provider_default"))).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e}");
    let spellings = [
        (Some(serde_json::Value::Null), 600),
        (None, 600),
        (Some(serde_json::json!(300)), 300),
    ];
    for (index, (ttl, stored)) in spellings.into_iter().enumerate() {
        let configured = build(ttl.clone()).unwrap();
        let owner = format!("n{index}.example.org");
        control.insert_subdomain("example.org", &owner);
        mock.log().clear();
        configured
            .set_rrset(
                &zone(),
                &rr(&owner, RecordType::A, None, &["192.0.2.9"]),
                Expect::Absent,
            )
            .await
            .unwrap();
        assert_eq!(
            control.records_at(&owner, "A").first().and_then(|r| r.ttl),
            Some(stored),
            "{ttl:?}"
        );
        let post = mock.log().matching(Some("POST"), CREATE).pop().unwrap();
        assert_eq!(post.body_json().unwrap()["ttl"], stored, "{ttl:?}");
    }
}

/// A record listed without a TTL, a form the listing's schema allows and the live API was not
/// seen to give (there a record written without `ttl` lists with 600): the set reads with no
/// TTL stated, the set as read changes nothing, a value that joins it is created with the `ttl`
/// setting, and a requested number is an update of the record.
#[tokio::test]
async fn timeweb_cloud_a_record_listed_without_a_ttl_states_none() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_default_ttl(None);
    let www = "www.example.org";
    control.insert_record("example.org", www, "A", "192.0.2.1", None);
    let read = client
        .get_rrset(&zone(), &dn(www), RecordType::A)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, rr(www, RecordType::A, None, &["192.0.2.1"]));
    assert_eq!(
        client.set_rrset(&zone(), &read, Expect::Any).await.unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(record_writes(&mock), 0);
    let two = rr(www, RecordType::A, None, &["192.0.2.1", "192.0.2.2"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &two, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let post = mock.log().matching(Some("POST"), CREATE).pop().unwrap();
    assert_eq!(post.body_json().unwrap()["ttl"], 600);
    assert_eq!(mock.log().count(Some("PATCH"), RECORD), 0);
    let retuned = two.with_ttl(Some(RrsetTtl::from_secs(900).unwrap()));
    client
        .set_rrset(&zone(), &retuned, Expect::Any)
        .await
        .unwrap();
    assert!(
        control
            .records_at(www, "A")
            .iter()
            .all(|r| r.ttl == Some(900))
    );
}

// ---- What the live API was observed to do on 2026-12-06 ----------------------------------------

/// One request to the mock without the client, with the seed's token: the status and the
/// body as JSON (`null` for an empty body). `url` is `http://<address><path and query>`.
async fn raw(
    method: Method,
    url: String,
    body: Option<serde_json::Value>,
) -> (u16, serde_json::Value) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let rest = url.strip_prefix("http://").unwrap();
    let (address, path) = rest.split_once('/').unwrap();
    let body = body
        .filter(|body| !body.is_null())
        .map(|body| body.to_string())
        .unwrap_or_default();
    let request = format!(
        "{method} /{path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {TOKEN}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.unwrap();
    let answer = String::from_utf8(answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    assert!(
        !head.to_ascii_lowercase().contains("transfer-encoding"),
        "{head}"
    );
    let body = if body.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_str(body).unwrap()
    };
    (status, body)
}

/// The paths of the `GET`s of record listings the mock received, in order.
fn listed_paths(mock: &TimewebCloudMock) -> Vec<String> {
    mock.log()
        .matching(Some("GET"), RECORDS)
        .iter()
        .map(|r| r.path.clone())
        .collect()
}

/// A TXT record and an A record at one name come from two listings: the zone's, which holds
/// the TXT records of every name, and the name's own, which holds its other records. Both are
/// read back, each by its type, and the zone listing shows both.
#[tokio::test]
async fn timeweb_cloud_txt_and_a_at_one_name_come_from_two_listings() {
    let (mock, client) = setup().await;
    let www = "www.example.org";
    // A subdomain without the provider's TXT record.
    mock.control().insert_subdomain("example.org", www);
    let a = rr(www, RecordType::A, Some(300), &["192.0.2.1"]);
    client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap();
    assert_eq!(
        client
            .add_txt_value(&zone(), &dn(www), &txt("token"), None)
            .await
            .unwrap(),
        AddOutcome::Created
    );
    let txt_set = rr(www, RecordType::TXT, Some(600), &["\"token\""]);

    mock.log().clear();
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(www), RecordType::A)
            .await
            .unwrap(),
        Some(a.clone())
    );
    assert_eq!(
        listed_paths(&mock),
        [
            ZONE_LISTING.to_owned(),
            format!("/api/v1/domains/{www}/dns-records")
        ]
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(www), RecordType::TXT)
            .await
            .unwrap(),
        Some(txt_set.clone())
    );
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets, [a.clone(), txt_set.clone()]);
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
    assert_listing_matches_reads(&client, "two listings").await;

    // Each is removed without the other.
    assert_eq!(
        client
            .remove_txt_value(&zone(), &dn(www), &txt("token"))
            .await
            .unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(www), RecordType::A)
            .await
            .unwrap(),
        Some(a)
    );
}

/// A record of a type other than TXT at a name that is no subdomain (its leftmost label begins
/// with an underscore): no listing the zone's read makes holds it, so `list_rrsets` does not
/// show it; `get_rrset` and every write ask the listing of the name itself and find it.
#[tokio::test]
async fn timeweb_cloud_a_record_at_a_name_that_is_no_subdomain_is_read() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let alias = "_acme-challenge.www.example.org";
    let listing_of_alias = format!("/api/v1/domains/{alias}/dns-records");
    // Nothing there yet: the listing of the name is answered "not found".
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(alias), RecordType::CNAME)
            .await
            .unwrap(),
        None
    );
    let get = mock
        .log()
        .matching(Some("GET"), &listing_of_alias)
        .pop()
        .unwrap();
    assert_eq!(get.status, Some(404));

    // Created by another writer; the name does not become a subdomain.
    control.insert_record(
        "example.org",
        alias,
        "CNAME",
        "validation.example.net",
        Some(300),
    );
    assert!(control.subdomains().is_empty());
    let cname = rr(
        alias,
        RecordType::CNAME,
        Some(300),
        &["validation.example.net."],
    );
    mock.log().clear();
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(alias), RecordType::CNAME)
            .await
            .unwrap(),
        Some(cname.clone())
    );
    assert_eq!(
        listed_paths(&mock),
        [ZONE_LISTING.to_owned(), listing_of_alias.clone()]
    );
    // The zone listing cannot find it, and says nothing about it.
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.rrsets.is_empty(), "{:?}", listing.rrsets);
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);

    // A write sees it: the same set changes nothing, other data beside the CNAME is refused,
    // the target is replaced in place, and a delete removes it.
    assert_eq!(
        client
            .set_rrset(&zone(), &cname, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    let e = client
        .set_rrset(
            &zone(),
            &rr(alias, RecordType::A, None, &["192.0.2.1"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(record_writes(&mock), 0);
    let other = rr(alias, RecordType::CNAME, None, &["other.example.net."]);
    assert_eq!(
        client
            .set_rrset(&zone(), &other, Expect::Matches(&cname))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(control.records().len(), 1);
    assert_eq!(control.records()[0].value, "other.example.net");
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(alias), RecordType::CNAME, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(control.records().is_empty());

    // The client creates one there without a subdomain as well.
    assert_eq!(
        client
            .set_rrset(&zone(), &cname, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    assert!(control.subdomains().is_empty());
    assert_eq!(mock.log().count(Some("POST"), "/api/v1/**"), 0);
}

/// An SRV rrset: the service and the protocol are the two leftmost labels of its name and go
/// into the body, every path names the rest of the name, and the body has no weight. The record
/// reads back with the weight 0 from the three listings that show it (the zone's, which states
/// it without a name, that of the name its service belongs to and that of its own name), once,
/// also in the listing of the zone; a TTL change sends the whole SRV object; a delete goes through the same path.
#[tokio::test]
async fn timeweb_cloud_srv_round_trip() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let owner = "_sip._tcp.voice.example.org";
    let path = "/api/v2/domains/voice.example.org/dns-records";
    let srv = rr(
        owner,
        RecordType::SRV,
        None,
        &["10 0 5060 sip.example.net."],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &srv, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    // The name the service belongs to became the subdomain, and nothing but the record is left
    // there.
    assert_eq!(control.subdomains(), ["voice.example.org"]);
    let posts = mock.log().matching(Some("POST"), CREATE);
    assert!(posts.iter().all(|post| post.path == path), "{posts:?}");
    assert_eq!(
        posts.last().unwrap().body_json().unwrap(),
        serde_json::json!({
            "type": "SRV", "service": "_sip", "protocol": "_tcp",
            "priority": 10, "port": 5060, "host": "sip.example.net", "ttl": 600
        })
    );
    // The SRV record, and the provider's TXT record of the new subdomain.
    assert_eq!(control.txt_values("voice.example.org"), [SUBDOMAIN_SPF]);
    let records: Vec<_> = control
        .records()
        .into_iter()
        .filter(|r| r.rtype == "SRV")
        .collect();
    assert_eq!(records.len(), 1, "{records:?}");
    let stored = &records[0];
    assert_eq!(
        (stored.subdomain.as_str(), stored.owner().as_str()),
        ("voice", "_sip._tcp.voice")
    );
    assert_eq!(stored.protocol.as_deref(), Some("_TCP"));

    // Read from the listing of `voice.example.org` (a subdomain) and from the listing of the
    // owner name, which state one identifier.
    let read_as = srv
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(600).unwrap()));
    mock.log().clear();
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(owner), RecordType::SRV)
            .await
            .unwrap(),
        Some(read_as.clone())
    );
    assert_eq!(
        listed_paths(&mock),
        [
            ZONE_LISTING.to_owned(),
            "/api/v1/domains/voice.example.org/dns-records".to_owned(),
            format!("/api/v1/domains/{owner}/dns-records"),
        ]
    );
    // The SRV set, and the provider's TXT record of the new subdomain `voice`.
    let listing = client.list_rrsets(&zone()).await.unwrap();
    let provider_txt = rr(
        "voice.example.org",
        RecordType::TXT,
        Some(600),
        &[&format!("\"{SUBDOMAIN_SPF}\"")],
    );
    assert_eq!(listing.rrsets, [read_as.clone(), provider_txt]);
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
    // Nothing is at the name the service belongs to.
    assert_eq!(
        client
            .get_rrset(&zone(), &dn("voice.example.org"), RecordType::SRV)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &read_as, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );

    // A second value, then a TTL for both: the update is the SRV object with the fields as
    // listed and the new TTL.
    let two = rr(
        owner,
        RecordType::SRV,
        Some(300),
        &["10 0 5060 sip.example.net.", "20 0 5061 sip2.example.net."],
    );
    mock.log().clear();
    assert_eq!(
        client
            .set_rrset(&zone(), &two, Expect::Matches(&read_as))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let patch = mock.log().matching(Some("PATCH"), RECORD).pop().unwrap();
    assert_eq!(patch.path, format!("{path}/{}", stored.id));
    assert_eq!(
        patch.body_json().unwrap(),
        serde_json::json!({
            "type": "SRV", "service": "_sip", "protocol": "_tcp",
            "priority": 10, "port": 5060, "host": "sip.example.net", "ttl": 300
        })
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(owner), RecordType::SRV)
            .await
            .unwrap(),
        Some(two.clone())
    );

    // The delete of each record goes through the path of the name the service belongs to.
    mock.log().clear();
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(owner), RecordType::SRV, Expect::Matches(&two))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    let deletes = mock.log().matching(Some("DELETE"), RECORD);
    assert_eq!(deletes.len(), 2);
    assert!(
        deletes
            .iter()
            .all(|delete| delete.path.starts_with(&format!("{path}/"))),
        "{deletes:?}"
    );
    // The provider's TXT record of the subdomain `voice` is all that is left.
    assert_eq!(control.records().len(), 1);
    assert_eq!(control.txt_values("voice.example.org"), [SUBDOMAIN_SPF]);

    // At the zone itself the path is the zone's.
    let apex = rr(
        "_imaps._tcp.example.org",
        RecordType::SRV,
        Some(300),
        &["0 0 993 mail.example.net."],
    );
    client
        .set_rrset(&zone(), &apex, Expect::Absent)
        .await
        .unwrap();
    let post = mock.log().matching(Some("POST"), CREATE).pop().unwrap();
    assert_eq!(post.path, "/api/v2/domains/example.org/dns-records");
    assert_eq!(
        client
            .get_rrset(&zone(), apex.name(), RecordType::SRV)
            .await
            .unwrap(),
        Some(apex.clone())
    );
    let rrsets = client.list_rrsets(&zone()).await.unwrap().rrsets;
    assert_eq!(rrsets.len(), 2, "{rrsets:?}");
    assert_eq!(rrsets[0], apex);
    // The other is the provider's TXT record of the subdomain `voice`.
    assert_eq!(rrsets[1].rtype(), RecordType::TXT);
}

/// An SRV rrset whose service or protocol label lacks its underscore is refused before any
/// request: the service `sip` was accepted by the live API and stopped the publication of the
/// whole zone (observed on 2026-12-07 and 2026-12-08). One that another writer made is read at
/// its owner name and deleted through that name's path, the one path the live API took for it.
#[tokio::test]
async fn timeweb_cloud_an_srv_service_without_its_underscore_is_never_written() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_subdomain("example.org", "voice");
    for owner in [
        "sip._tcp.voice.example.org",
        "_sip.tcp.voice.example.org",
        "sip._tcp.example.org",
    ] {
        let set = rr(
            owner,
            RecordType::SRV,
            Some(300),
            &["10 0 5060 sip.example.net."],
        );
        let err = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{owner}: {err}");
        assert!(mock.log().is_empty(), "{owner}: {:?}", mock.log().entries());
    }
    // Another writer's record, as the probe of 2026-12-07 left one.
    let id = control.insert_srv(
        "example.org",
        "voice.example.org",
        "sip",
        "_tcp",
        10,
        5060,
        "sip.example.net",
        Some(60),
    );
    let owner = dn("sip._tcp.voice.example.org");
    let read = client
        .get_rrset(&zone(), &owner, RecordType::SRV)
        .await
        .unwrap()
        .expect("the record is read at its owner name");
    assert_eq!(read.records().len(), 1);
    client
        .delete_rrset(&zone(), &owner, RecordType::SRV, Expect::Any)
        .await
        .unwrap();
    assert!(
        control
            .records_at("sip._tcp.voice.example.org", "SRV")
            .is_empty(),
        "record {id} is still there"
    );
    let deletes: Vec<String> = mock
        .log()
        .entries()
        .into_iter()
        .filter(|r| r.method == "DELETE")
        .map(|r| format!("{} {}", r.path, r.status.unwrap_or(0)))
        .collect();
    assert_eq!(
        deletes,
        [format!(
            "/api/v2/domains/sip._tcp.voice.example.org/dns-records/{id} 204"
        )]
    );
}

/// An SRV record another writer made is read with the weight 0 at the name of its service and
/// protocol, from the listing of a subdomain and from the listing of its own name alike. One
/// that only the zone's listing shows to a read of the zone is never put at a name.
#[tokio::test]
async fn timeweb_cloud_srv_is_placed_from_either_listing() {
    let (mock, client) = setup().await;
    let control = mock.control();
    // The name the service belongs to is a subdomain: its listing shows the record.
    control.insert_srv(
        "example.org",
        "voice.example.org",
        "_sip",
        "_tcp",
        10,
        5060,
        "sip.example.net",
        Some(300),
    );
    // The name the service belongs to is no subdomain: only the listing of the owner name
    // shows the record.
    control.insert_srv(
        "example.org",
        "_tls.example.org",
        "_xmpp",
        "_tcp",
        5,
        5223,
        "xmpp.example.net",
        Some(300),
    );
    assert_eq!(control.subdomains(), ["voice.example.org"]);
    let voice = rr(
        "_sip._tcp.voice.example.org",
        RecordType::SRV,
        Some(300),
        &["10 0 5060 sip.example.net."],
    );
    let hidden = rr(
        "_xmpp._tcp._tls.example.org",
        RecordType::SRV,
        Some(300),
        &["5 0 5223 xmpp.example.net."],
    );
    for set in [&voice, &hidden] {
        assert_eq!(
            client
                .get_rrset(&zone(), set.name(), RecordType::SRV)
                .await
                .unwrap()
                .as_ref(),
            Some(set)
        );
    }
    // The zone listing finds the one whose name is listed. The other one it knows of, because
    // the zone's own listing states every SRV record without its name (observed against the
    // live API on 2026-12-06), and cannot place: it asks the listing of the same service at
    // the zone itself, which does not have it, and reports the record in `skipped` instead of
    // putting it at a name.
    mock.log().clear();
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets, std::slice::from_ref(&voice));
    let skipped: Vec<(String, String, SkipReason)> = listing
        .skipped
        .iter()
        .map(|s| (s.name.to_string(), s.type_name.clone(), s.reason))
        .collect();
    assert_eq!(
        skipped,
        [(
            "example.org.".to_owned(),
            "SRV".to_owned(),
            SkipReason::UnsupportedName
        )]
    );
    assert_eq!(
        listed_paths(&mock),
        [
            ZONE_LISTING,
            "/api/v1/domains/voice.example.org/dns-records",
            "/api/v1/domains/_xmpp._tcp.example.org/dns-records",
        ]
    );
    // It is at no other name: neither at the zone's `_xmpp._tcp` nor in the way of other
    // operations, which read the zone's listing with it in it.
    assert_eq!(
        client
            .get_rrset(&zone(), &dn("_xmpp._tcp.example.org"), RecordType::SRV)
            .await
            .unwrap(),
        None
    );
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    let a = rr("new.example.org", RecordType::A, Some(300), &["192.0.2.1"]);
    assert_eq!(
        client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap(),
        SetOutcome::Created
    );
    assert_eq!(control.txt_values("new.example.org"), [SUBDOMAIN_SPF]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    client
        .delete_rrset(&zone(), a.name(), RecordType::A, Expect::Any)
        .await
        .unwrap();
    // A write at the zone's `_xmpp._tcp` creates a record of its own and leaves that one.
    let apex = rr(
        "_xmpp._tcp.example.org",
        RecordType::SRV,
        Some(300),
        &["1 0 5222 other.example.net."],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &apex, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    assert_eq!(
        client
            .delete_rrset(
                &zone(),
                apex.name(),
                RecordType::SRV,
                Expect::Matches(&apex)
            )
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert_eq!(control.records().len(), 3);
    // A delete of the other one goes through the path of its owner name: the name its service
    // belongs to begins with an underscore, and a delete through that path is "not found"
    // (observed against the live API on 2026-12-06).
    assert_eq!(
        client
            .delete_rrset(&zone(), hidden.name(), RecordType::SRV, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    let delete = mock.log().matching(Some("DELETE"), RECORD).pop().unwrap();
    assert!(
        delete
            .path
            .starts_with("/api/v2/domains/_xmpp._tcp._tls.example.org/dns-records/"),
        "{}",
        delete.path
    );
    assert_eq!(control.records().len(), 2);
}

/// The provider puts a TXT record at a subdomain it has just added, and the client leaves it
/// there (decided by the maintainer on 2026-12-07; design section 13.3, decision 129): a create
/// at a new name is the create, the subdomain and the create again, with no other write, and an
/// `INFO` event says that a subdomain was added. Another writer's TXT records at the name, from
/// before or added in that moment, are never touched. The application removes the provider's
/// value with `remove_txt_value` when it wants the TXT rrset to hold its own values only.
#[tokio::test]
async fn timeweb_cloud_the_spf_record_of_a_new_subdomain_is_left() {
    let (capture, _guard) = LogCapture::install();
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let a = rr(www, RecordType::A, Some(300), &["192.0.2.1"]);
    assert_eq!(
        client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap(),
        SetOutcome::Created
    );
    let requests: Vec<String> = mock
        .log()
        .entries()
        .into_iter()
        .map(|r| format!("{} {} {}", r.method, r.path, r.status.unwrap_or(0)))
        .collect();
    assert_eq!(
        requests,
        [
            // The read: the domain, the zone's listing, the listing of the name.
            "GET /api/v1/domains/example.org 200",
            "GET /api/v1/domains/example.org/dns-records 200",
            "GET /api/v1/domains/www.example.org/dns-records 404",
            // The create, refused: the name is no subdomain. The zone exists.
            "POST /api/v2/domains/www.example.org/dns-records 404",
            "GET /api/v1/domains/example.org/dns-records 200",
            // The subdomain, and the create again.
            "POST /api/v1/domains/example.org/subdomains/www 201",
            "POST /api/v2/domains/www.example.org/dns-records 201",
        ]
    );
    assert!(
        capture.text().contains("INFO")
            && capture
                .text()
                .contains("a subdomain was added for a create"),
        "{}",
        capture.text()
    );
    // The record asked for, and the provider's.
    assert_eq!(control.records_at(www, "A").len(), 1);
    assert_eq!(control.txt_values(www), [SUBDOMAIN_SPF]);
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(www), RecordType::TXT)
            .await
            .unwrap()
            .map(|set| set.records().to_vec()),
        Some(vec![txt(SUBDOMAIN_SPF).to_data().unwrap()])
    );
    assert_eq!(control.subdomains(), [www]);
    // A value added there joins the provider's; the application removes the provider's value.
    assert_eq!(
        client
            .add_txt_value(&zone(), &dn(www), &txt("mine"), None)
            .await
            .unwrap(),
        AddOutcome::Appended
    );
    assert_eq!(
        client
            .remove_txt_value(&zone(), &dn(www), &txt(SUBDOMAIN_SPF))
            .await
            .unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.txt_values(www), ["mine"]);

    // Each name needs its own subdomain, also below one that exists; and the TXT value
    // operations do the same: the provider's record arrives beside the value.
    let deep = "a.www.example.org";
    assert_eq!(
        client
            .add_txt_value(&zone(), &dn(deep), &txt("deep"), None)
            .await
            .unwrap(),
        AddOutcome::Created
    );
    assert_eq!(control.subdomains(), [deep, www]);
    let mut values = control.txt_values(deep);
    values.sort();
    assert_eq!(values, ["deep", SUBDOMAIN_SPF]);

    // Another writer's TXT records, from before and added while the subdomain is added: no
    // delete is sent.
    let other = "other.example.org";
    control.insert_record("example.org", other, "TXT", "kept", Some(300));
    control.remove_subdomain("example.org", other);
    let hook = control.clone();
    mock.faults().push(
        Fault::on("POST", "/api/v1/domains/example.org/subdomains/other").run(move || {
            hook.insert_record("example.org", "other", "TXT", "v=spf1 -all", Some(300));
            hook.insert_record("example.org", "other", "TXT", SUBDOMAIN_SPF, Some(300));
            hook.remove_subdomain("example.org", "other");
        }),
    );
    mock.log().clear();
    let b = rr(other, RecordType::A, Some(300), &["192.0.2.2"]);
    assert_eq!(
        client.set_rrset(&zone(), &b, Expect::Absent).await.unwrap(),
        SetOutcome::Created
    );
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 0);
    let mut left = control.txt_values(other);
    left.sort();
    assert_eq!(left, ["kept", "v=spf1 -all", SUBDOMAIN_SPF, SUBDOMAIN_SPF]);
}

/// A CNAME at a name that needs a new subdomain: the provider's TXT record arrives with the
/// subdomain, before the CNAME is created, so the name holds a CNAME next to other data. The
/// live API was seen to accept that pair (a probe of 2026-12-06: a CNAME created, `201`, and
/// changed, `200`, at a subdomain that held the provider's record), and the mock does the same;
/// allowed and documented by the maintainer's decision of 2026-12-07. The client creates the CNAME as asked and deletes nothing;
/// a later write of a CNAME set at that name is refused before any write (RFC 1034 section
/// 3.6.2) until the TXT record is removed, which only the caller can decide.
#[tokio::test]
async fn timeweb_cloud_a_cname_at_a_new_subdomain_meets_the_providers_txt_record() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let first = rr(www, RecordType::CNAME, Some(3600), &["one.example.net."]);
    assert_eq!(
        client
            .set_rrset(&zone(), &first, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    assert_eq!(control.txt_values(www), [SUBDOMAIN_SPF]);
    assert_eq!(control.records_at(www, "CNAME").len(), 1);
    let second = rr(www, RecordType::CNAME, None, &["two.example.net."]);
    let e = client
        .set_rrset(&zone(), &second, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    // Once the caller removes the provider's value, the CNAME can be written again.
    client
        .remove_txt_value(&zone(), &dn(www), &txt(SUBDOMAIN_SPF))
        .await
        .unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &second, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
}

/// A subdomain that exists by the time the client asks for it (`409`, observed against the live
/// API on 2026-12-06) was added by someone else: the client deletes nothing and creates its
/// record.
#[tokio::test]
async fn timeweb_cloud_a_subdomain_added_by_someone_else_is_left_as_it_is() {
    const ADD_SUBDOMAIN: &str = "/api/v1/domains/example.org/subdomains/www";
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    // The other writer's subdomain, with the provider's record for it, appears after the
    // client's create was refused.
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("POST", ADD_SUBDOMAIN).run(move || {
            hook.insert_record("example.org", "www", "TXT", SUBDOMAIN_SPF, None);
        }));
    let a = rr(www, RecordType::A, Some(300), &["192.0.2.1"]);
    assert_eq!(
        client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap(),
        SetOutcome::Created
    );
    let add = mock
        .log()
        .matching(Some("POST"), ADD_SUBDOMAIN)
        .pop()
        .unwrap();
    assert_eq!(add.status, Some(409));
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 0);
    assert_eq!(control.txt_values(www), [SUBDOMAIN_SPF]);
    assert_eq!(control.records_at(www, "A").len(), 1);
}

/// TXT values with spaces inside and of more than 255 octets (observed against the live API on
/// 2026-12-06: accepted, listed as one `value`, served as sent, the long one as two strings):
/// written at both levels as one `value`, read back as the one value each is, and removed. The
/// mock trims a space at either end as the live API does, which is why the client refuses such
/// a value.
#[tokio::test]
async fn timeweb_cloud_txt_values_with_spaces_and_long_values_round_trip() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let long = "a".repeat(300);
    let spaced = "v=spf1 include:_spf.example.net ~all";
    for value in [spaced, long.as_str()] {
        assert_eq!(add(&client, value).await.unwrap(), AddOutcome::Created);
        let post = mock.log().matching(Some("POST"), CREATE).pop().unwrap();
        assert_eq!(
            post.body_json().unwrap(),
            serde_json::json!({"type": "TXT", "value": value, "ttl": 600})
        );
        assert_eq!(control.txt_values(NAME), [value]);
        assert_eq!(
            add(&client, value).await.unwrap(),
            AddOutcome::AlreadyPresent
        );
        let read = client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.records(), [txt(value).to_data().unwrap()]);
        assert_eq!(
            remove(&client, value).await.unwrap(),
            RemoveOutcome::RrsetDeleted
        );
    }
    // The same through the record level, both in one set.
    let set = RrSet::new(
        name(),
        RecordType::TXT,
        Some(RrsetTtl::from_secs(300).unwrap()),
        [
            txt(spaced).to_data().unwrap(),
            txt(&long).to_data().unwrap(),
        ],
    )
    .unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap(),
        Some(set.clone())
    );
    assert_eq!(
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
        SetOutcome::Unchanged
    );

    // What the mock would have made of a space at either end.
    let url = format!("{}/v2/domains/{NAME}/dns-records", mock.base_url());
    let body = serde_json::json!({"type": "TXT", "value": " lead and trail "});
    let answer = raw(Method::POST, url, Some(body)).await;
    assert_eq!(answer.0, 201);
    assert_eq!(answer.1["dns_record"]["data"]["value"], "lead and trail");
}

/// Records the API accepts and its name servers do not publish (observed against the live API
/// on 2026-12-06) are refused before any request: an A or AAAA record at a name that begins
/// with an underscore, which is listed and never served, and an SRV record whose service
/// belongs to such a name, which stops the publication of the whole zone while it exists. One
/// that somebody else made is read and deleted. CNAME, MX and TXT records at such names are
/// written (they were served).
#[tokio::test]
async fn timeweb_cloud_records_the_provider_does_not_publish_are_refused() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for owner in ["_u.example.org", "_u.www.example.org"] {
        for set in [
            rr(owner, RecordType::A, Some(300), &["192.0.2.1"]),
            rr(owner, RecordType::AAAA, Some(300), &["2001:db8::1"]),
            rr(
                &format!("_sip._tcp.{owner}"),
                RecordType::SRV,
                Some(300),
                &["10 0 5060 sip.example.net."],
            ),
        ] {
            let e = client
                .set_rrset(&zone(), &set, Expect::Any)
                .await
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
            assert!(!e.maybe_applied());
        }
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
    // What is served at such a name is written.
    let mx = rr(
        "_m.example.org",
        RecordType::MX,
        Some(300),
        &["10 mx.example.net."],
    );
    client
        .set_rrset(&zone(), &mx, Expect::Absent)
        .await
        .unwrap();
    client
        .delete_rrset(&zone(), mx.name(), RecordType::MX, Expect::Any)
        .await
        .unwrap();
    // A label that only holds an underscore further in is an ordinary name.
    let plain = rr("a_b.example.org", RecordType::A, Some(300), &["192.0.2.1"]);
    client
        .set_rrset(&zone(), &plain, Expect::Absent)
        .await
        .unwrap();

    // Somebody else's record of that kind: read and deleted.
    control.insert_record("example.org", "_u", "A", "192.0.2.9", Some(300));
    let foreign = rr("_u.example.org", RecordType::A, Some(300), &["192.0.2.9"]);
    assert_eq!(
        client
            .get_rrset(&zone(), foreign.name(), RecordType::A)
            .await
            .unwrap(),
        Some(foreign.clone())
    );
    assert_eq!(
        client
            .delete_rrset(
                &zone(),
                foreign.name(),
                RecordType::A,
                Expect::Matches(&foreign)
            )
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(control.records_at("_u", "A").is_empty());
}

/// A wildcard name is a name like any other (observed against the live API on 2026-12-06): the
/// create is `404` until the wildcard itself is a subdomain, also below a subdomain that
/// exists; the client adds it, and reads the record from the listing of the wildcard's own
/// name. The `*` goes into both paths percent-encoded.
#[tokio::test]
async fn timeweb_cloud_a_wildcard_needs_its_own_subdomain() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_subdomain("example.org", "w");
    let wildcard = rr("*.w.example.org", RecordType::A, Some(300), &["192.0.2.23"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wildcard, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    assert_eq!(control.subdomains(), ["*.w.example.org", "w.example.org"]);
    // The record asked for, and the provider's TXT record of the new subdomain, which stays.
    assert_eq!(control.records().len(), 2);
    assert_eq!(control.txt_values("*.w.example.org"), [SUBDOMAIN_SPF]);
    let creates: Vec<(String, Option<u16>)> = mock
        .log()
        .matching(Some("POST"), "/api/**")
        .iter()
        .map(|r| (r.path.clone(), r.status))
        .collect();
    assert_eq!(
        creates,
        [
            (
                "/api/v2/domains/%2A.w.example.org/dns-records".to_owned(),
                Some(404)
            ),
            (
                "/api/v1/domains/example.org/subdomains/%2A.w".to_owned(),
                Some(201)
            ),
            (
                "/api/v2/domains/%2A.w.example.org/dns-records".to_owned(),
                Some(201)
            ),
        ]
    );
    mock.log().clear();
    assert_eq!(
        client
            .get_rrset(&zone(), wildcard.name(), RecordType::A)
            .await
            .unwrap(),
        Some(wildcard.clone())
    );
    assert_eq!(
        listed_paths(&mock),
        [
            ZONE_LISTING,
            "/api/v1/domains/%2A.w.example.org/dns-records",
            "/api/v1/domains/w.example.org/dns-records",
        ]
    );
    let provider_txt = rr(
        "*.w.example.org",
        RecordType::TXT,
        Some(600),
        &[&format!("\"{SUBDOMAIN_SPF}\"")],
    );
    assert_eq!(
        client.list_rrsets(&zone()).await.unwrap().rrsets,
        [wildcard, provider_txt]
    );
}

/// The call that adds a subdomain ends without a usable answer (a `502`, or a redirect, which
/// the transport does not follow): the subdomain, and with it the provider's TXT record, may or
/// may not exist, and the operation ends with an error that says it may have been applied. A
/// repeat that finds the subdomain in place creates the record, and nothing is deleted. A
/// refusal of the call is not applied.
#[tokio::test]
async fn timeweb_cloud_an_unknown_outcome_of_the_subdomain_call_is_settled_by_a_repeat() {
    const ADD_SUBDOMAIN: &str = "/api/v1/domains/example.org/subdomains/www";
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let a = rr(www, RecordType::A, Some(300), &["192.0.2.1"]);

    mock.faults()
        .push(Fault::on("POST", ADD_SUBDOMAIN).status(400));
    let e = client
        .set_rrset(&zone(), &a, Expect::Absent)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");

    // A redirect: not followed, may have been applied.
    for status in [301, 302, 303, 307, 308] {
        mock.faults()
            .push(Fault::on("POST", ADD_SUBDOMAIN).redirect(status, "/api/v1/domains/example.org"));
        let e = client
            .set_rrset(&zone(), &a, Expect::Absent)
            .await
            .unwrap_err();
        assert!(e.maybe_applied(), "{status}: {e:?}");
    }

    // The subdomain is added, with the provider's record, and the answer is lost.
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("POST", ADD_SUBDOMAIN).status(502).run(move || {
            hook.insert_record("example.org", "www", "TXT", SUBDOMAIN_SPF, None);
        }));
    let e = client
        .set_rrset(&zone(), &a, Expect::Absent)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert!(control.records_at(www, "A").is_empty());

    // The repeat: the record is created, the provider's record stays, nothing is deleted.
    mock.log().clear();
    assert_eq!(
        client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap(),
        SetOutcome::Created
    );
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 0);
    assert_eq!(control.txt_values(www), [SUBDOMAIN_SPF]);
    assert_eq!(control.records_at(www, "A").len(), 1);
}

/// An update does not keep a TTL it does not state (observed against the live API on
/// 2026-12-06: a `PATCH` without `ttl` set 600), so every update the client sends carries the
/// TTL the record is to keep: a CNAME target replaced in place keeps its TTL.
#[tokio::test]
async fn timeweb_cloud_a_value_change_keeps_the_ttl() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    // A subdomain without the provider's TXT record (`timeweb_cloud_a_cname_at_a_new_subdomain_
    // meets_the_providers_txt_record` covers a new one).
    control.insert_subdomain("example.org", www);
    let first = rr(www, RecordType::CNAME, Some(3600), &["one.example.net."]);
    client
        .set_rrset(&zone(), &first, Expect::Absent)
        .await
        .unwrap();
    // No TTL in the request: the record's own is to stay.
    let second = rr(www, RecordType::CNAME, None, &["two.example.net."]);
    assert_eq!(
        client
            .set_rrset(&zone(), &second, Expect::Matches(&first))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let patch = mock.log().matching(Some("PATCH"), RECORD).pop().unwrap();
    assert_eq!(
        patch.body_json().unwrap(),
        serde_json::json!({"type": "CNAME", "value": "two.example.net", "ttl": 3600})
    );
    let records = control.records_at(www, "CNAME");
    assert_eq!(records.len(), 1);
    assert_eq!(
        (records[0].value.as_str(), records[0].ttl),
        ("two.example.net", Some(3600))
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(www), RecordType::CNAME)
            .await
            .unwrap(),
        Some(second.with_ttl(Some(RrsetTtl::from_secs(3600).unwrap())))
    );

    // The mock answers as the live API did: an update without `ttl` would have set 600.
    let id = records[0].id;
    let url = format!("{}/v2/domains/{www}/dns-records/{id}", mock.base_url());
    let answer = raw(
        Method::PATCH,
        url,
        Some(serde_json::json!({"type": "CNAME", "value": "two.example.net"})),
    )
    .await;
    assert_eq!(answer.0, 200);
    assert_eq!(answer.1["dns_record"]["ttl"], 600);
    assert_eq!(control.records_at(www, "CNAME")[0].ttl, Some(600));
}

/// The answers of the mock that follow the probes of plain requests against the live API on
/// 2026-12-07, asked without the client: `ttl` 0 refused, a TTL above 2147483647 stored as that,
/// host names with a trailing dot or of one label refused and upper case stored in lower case,
/// TXT values with a control character or of 2100 to 4096 octets refused, 2048 octets taken, a
/// TXT value already at the name refused with `409` `dns_record_exists`; the SRV service and
/// protocol forms, a null MX and NS refused, the messages of the body and paging checks, an
/// update that changes the type. And what the client does
/// with the host rule: a target of one label is refused after the read and before any write.
#[tokio::test]
async fn timeweb_cloud_mock_answers_as_probed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_subdomain("example.org", "www");
    let base = mock.base_url();
    let post = |body: serde_json::Value| {
        raw(
            Method::POST,
            format!("{base}/v2/domains/www.example.org/dns-records"),
            Some(body),
        )
    };
    let code = |answer: &(u16, serde_json::Value)| {
        (
            answer.0,
            answer.1["error_code"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        )
    };
    use serde_json::json;

    let answer = post(json!({"type": "A", "value": "192.0.2.1", "ttl": 0})).await;
    assert_eq!(code(&answer), (400, "bad_request".to_owned()));
    assert_eq!(
        answer.1["message"],
        json!(["ttl must be a positive number"])
    );
    let answer = post(json!({"type": "A", "value": "192.0.2.1", "ttl": 2_147_483_648_u64})).await;
    assert_eq!(answer.0, 201);
    assert_eq!(answer.1["dns_record"]["ttl"], 2_147_483_647);

    for value in ["target.example.net.", "relative"] {
        let answer = post(json!({"type": "CNAME", "value": value})).await;
        assert_eq!(
            code(&answer),
            (400, "validation_error".to_owned()),
            "{value}"
        );
    }
    let answer = post(json!({"type": "MX", "value": "Mx.Example.NET", "priority": 10})).await;
    assert_eq!(answer.0, 201);
    assert_eq!(answer.1["dns_record"]["data"]["value"], "mx.example.net");

    for value in [
        "tab\there",
        "bell\u{1}here",
        "del\u{7f}here",
        &"x".repeat(2100),
        &"x".repeat(4095),
        &"x".repeat(4096),
    ] {
        let answer = post(json!({"type": "TXT", "value": value})).await;
        assert_eq!(
            code(&answer),
            (400, "validation_error".to_owned()),
            "{value}"
        );
    }
    let long = "y".repeat(2048);
    assert_eq!(post(json!({"type": "TXT", "value": long})).await.0, 201);
    let answer = post(json!({"type": "TXT", "value": long})).await;
    assert_eq!(code(&answer), (409, "dns_record_exists".to_owned()));
    assert_eq!(answer.1["message"], "Record already exists");

    // SRV service and protocol forms (2026-12-07): `sip` without its underscore is taken (and
    // is what stopped the zone's publication); `_SIP`, `_xyz` and a long service are refused.
    let srv = |service: &str, protocol: &str| {
        json!({"type": "SRV", "service": service, "protocol": protocol, "priority": 10,
               "port": 5060, "host": "sip.example.net", "ttl": 60})
    };
    let answer = post(srv("sip", "_tcp")).await;
    assert_eq!(answer.0, 201);
    assert_eq!(answer.1["dns_record"]["data"]["service"], "sip");
    let sip = answer.1["dns_record"]["id"].as_u64().unwrap();
    for (service, protocol) in [("_SIP", "_tcp"), ("_sip", "_xyz")] {
        assert_eq!(
            code(&post(srv(service, protocol)).await),
            (400, "validation_error".to_owned()),
            "{service} {protocol}"
        );
    }
    let answer = post(srv(&format!("_{}", "a".repeat(62)), "_tcp")).await;
    assert_eq!(code(&answer), (400, "bad_request".to_owned()));
    assert_eq!(
        answer.1["message"],
        json!(["service must be shorter than or equal to 24 characters"])
    );
    // Its delete goes through its owner name only (2026-12-08).
    let delete = |at: &str| {
        raw(
            Method::DELETE,
            format!("{base}/v2/domains/{at}/dns-records/{sip}"),
            None,
        )
    };
    assert_eq!(delete("www.example.org").await.0, 404);
    assert_eq!(delete("sip._tcp.www.example.org").await.0, 204);

    // A null MX and an exchange of one label; NS refused, CAA taken (2026-12-07).
    for value in [".", "mx"] {
        let answer = post(json!({"type": "MX", "value": value, "priority": 0})).await;
        assert_eq!(
            code(&answer),
            (400, "validation_error".to_owned()),
            "{value}"
        );
    }
    let answer = post(json!({"type": "NS", "value": "ns.example.net"})).await;
    assert_eq!(code(&answer), (400, "validation_error".to_owned()));

    // Bodies and parameters (2026-12-07).
    let answer = post(json!({"type": "TXT", "value": "b", "ttl": 60, "foo": 1})).await;
    assert_eq!(
        answer.1["message"],
        json!(["property foo should not exist"])
    );
    let answer = post(json!({"type": "TXT", "value": "b", "ttl": "abc"})).await;
    assert_eq!(
        answer.1["message"],
        json!([
            "ttl must be a positive number",
            "ttl must be an integer number"
        ])
    );
    let answer = post(json!({"type": "MX", "value": "mx.example.net", "priority": 70000})).await;
    assert_eq!(
        answer.1["message"],
        json!(["priority must not be greater than 65535"])
    );
    for (query, message) in [
        ("limit=0&offset=0", json!(["limit must not be less than 1"])),
        (
            "limit=1&offset=-1",
            json!(["offset must not be less than 0"]),
        ),
        (
            "limit=abc&offset=0",
            json!([
                "limit must not be greater than 500",
                "limit must not be less than 1",
                "limit must be an integer number"
            ]),
        ),
    ] {
        let answer = raw(
            Method::GET,
            format!("{base}/v1/domains/example.org/dns-records?{query}"),
            None,
        )
        .await;
        assert_eq!(code(&answer), (400, "bad_request".to_owned()), "{query}");
        assert_eq!(answer.1["message"], message, "{query}");
    }
    let answer = post(json!({"type": "TXT", "value": "changes-type", "ttl": 60})).await;
    let id = answer.1["dns_record"]["id"].as_u64().unwrap();
    let answer = raw(
        Method::PATCH,
        format!("{base}/v2/domains/www.example.org/dns-records/{id}"),
        Some(json!({"type": "A", "value": "192.0.2.9", "ttl": 60})),
    )
    .await;
    assert_eq!(answer.0, 200);
    assert_eq!(answer.1["dns_record"]["type"], "A");

    // A domain the account does not have, and a subdomain that does not exist.
    let answer = raw(
        Method::GET,
        format!("{base}/v1/domains/nosuch.example"),
        None,
    )
    .await;
    assert_eq!(code(&answer), (404, "not_found".to_owned()));
    assert_eq!(answer.1["message"], "Not found");
    let answer = raw(
        Method::GET,
        format!("{base}/v1/domains/nosuch.example/dns-records"),
        None,
    )
    .await;
    assert_eq!(code(&answer), (404, "not_found".to_owned()));
    assert_eq!(answer.1["message"], "Domain not found");
    let answer = raw(
        Method::DELETE,
        format!("{base}/v1/domains/example.org/subdomains/nothing"),
        None,
    )
    .await;
    assert_eq!(code(&answer), (404, "not_found".to_owned()));
    assert_eq!(answer.1["message"], "Domain or subdomain not found");

    // A target of one label cannot be written in any form: refused before any write.
    mock.log().clear();
    let cname = rr("c.example.org", RecordType::CNAME, None, &["localhost."]);
    let e = client
        .set_rrset(&zone(), &cname, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(record_writes(&mock), 0);
}

/// The answers of the mock that follow what the live API was observed to give on 2026-12-06,
/// asked without the client: the limit of a page, the TXT values that are refused, the body
/// keys that are refused, a listing of a name with nothing, a missing record, an existing
/// subdomain.
#[tokio::test]
async fn timeweb_cloud_mock_answers_as_observed() {
    let (mock, _client) = setup().await;
    let base = mock.base_url();
    let get = |path: &str| raw(Method::GET, format!("{base}{path}"), None);
    let post = |path: &str, body: serde_json::Value| {
        raw(Method::POST, format!("{base}{path}"), Some(body))
    };
    let code = |answer: &(u16, serde_json::Value)| {
        (
            answer.0,
            answer.1["error_code"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        )
    };

    // Paging.
    for limit in [101, 500] {
        let answer = get(&format!(
            "/v1/domains/example.org/dns-records?limit={limit}"
        ))
        .await;
        assert_eq!(answer.0, 200, "{limit}");
    }
    let answer = get("/v1/domains/example.org/dns-records?limit=1000").await;
    assert_eq!(code(&answer), (400, "bad_request".to_owned()));
    assert_eq!(
        answer.1["message"],
        serde_json::json!(["limit must not be greater than 500"])
    );

    // A name with nothing; a create at a name that is no subdomain.
    let answer = get("/v1/domains/nosuch.example.org/dns-records").await;
    assert_eq!(code(&answer), (404, "not_found".to_owned()));
    assert_eq!(answer.1["message"], "Domain not found");
    let a = serde_json::json!({"type": "A", "value": "192.0.2.1"});
    let answer = post("/v2/domains/www.example.org/dns-records", a.clone()).await;
    assert_eq!(code(&answer), (404, "domain_not_found".to_owned()));
    // An underscore name needs none, and is listed by its own name without becoming one.
    let answer = post("/v2/domains/_u.example.org/dns-records", a.clone()).await;
    assert_eq!(answer.0, 201);
    assert_eq!(
        answer.1["dns_record"],
        serde_json::json!({
            "id": answer.1["dns_record"]["id"], "type": "A", "fqdn": "example.org", "ttl": 600,
            "data": {"value": "192.0.2.1", "subdomain": "_u"}
        })
    );
    let answer = get("/v1/domains/_u.example.org/dns-records").await;
    assert_eq!(answer.1["meta"]["total"], 1);
    assert_eq!(answer.1["dns_records"][0]["fqdn"], "_u.example.org");
    assert!(
        answer.1["dns_records"][0]["data"]
            .get("subdomain")
            .is_none()
    );
    assert!(mock.control().subdomains().is_empty());
    let answer = get("/v1/domains/example.org/dns-records").await;
    assert_eq!(answer.1["meta"]["total"], 0);
    // An underscore name that holds a TXT record only: an empty listing, not "not found".
    let t = serde_json::json!({"type": "TXT", "value": "underscore-txt"});
    assert_eq!(
        post("/v2/domains/_t.example.org/dns-records", t).await.0,
        201
    );
    let answer = get("/v1/domains/_t.example.org/dns-records").await;
    assert_eq!(
        (
            answer.0,
            &answer.1["meta"]["total"],
            &answer.1["dns_records"]
        ),
        (200, &serde_json::json!(0), &serde_json::json!([]))
    );

    // A subdomain: added, there already, and the TXT record it got.
    let answer = post(
        "/v1/domains/example.org/subdomains/www",
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(answer.0, 201);
    assert_eq!(answer.1["subdomain"]["fqdn"], "www.example.org");
    let answer = post(
        "/v1/domains/example.org/subdomains/www",
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(code(&answer), (409, "entity_already_exists".to_owned()));
    let answer = get("/v1/domains/example.org/dns-records").await;
    assert_eq!(answer.1["meta"]["total"], 2);
    let spf = &answer.1["dns_records"][1];
    assert_eq!(
        (
            &spf["data"]["subdomain"],
            &spf["data"]["value"],
            &spf["fqdn"]
        ),
        (
            &serde_json::json!("www"),
            &serde_json::json!(SUBDOMAIN_SPF),
            &serde_json::json!("example.org")
        )
    );
    let answer = get("/v1/domains/www.example.org/dns-records").await;
    assert_eq!(
        (answer.0, &answer.1["meta"]["total"]),
        (200, &serde_json::json!(0))
    );

    // TXT values.
    for accepted in [
        "two words".to_owned(),
        "semi;colon".to_owned(),
        "v=spf1 include:_spf.example.net ~all".to_owned(),
        "a".repeat(300),
    ] {
        let body = serde_json::json!({"type": "TXT", "value": accepted});
        let answer = post("/v2/domains/www.example.org/dns-records", body).await;
        assert_eq!(answer.0, 201, "{accepted}");
    }
    for refused in ["\"quoted\"", "in\"ner", "back\\slash", "юникод"] {
        let body = serde_json::json!({"type": "TXT", "value": refused});
        let answer = post("/v2/domains/www.example.org/dns-records", body).await;
        assert_eq!(
            code(&answer),
            (400, "validation_error".to_owned()),
            "{refused}"
        );
        assert_eq!(answer.1["message"], "Validation error");
    }

    // SRV: no weight; listed at the name of the path and at the owner name, one identifier.
    let srv = serde_json::json!({
        "type": "SRV", "service": "_sip", "protocol": "_tcp",
        "priority": 10, "port": 5060, "host": "sip.example.net"
    });
    let mut weighted = srv.clone();
    weighted["weight"] = serde_json::json!(20);
    let answer = post("/v2/domains/www.example.org/dns-records", weighted).await;
    assert_eq!(code(&answer), (400, "bad_request".to_owned()));
    assert_eq!(
        answer.1["message"],
        serde_json::json!(["property weight should not exist"])
    );
    let answer = post("/v2/domains/www.example.org/dns-records", srv).await;
    assert_eq!(answer.0, 201);
    let id = answer.1["dns_record"]["id"].clone();
    assert_eq!(
        answer.1["dns_record"]["data"],
        serde_json::json!({
            "priority": 10, "subdomain": "www", "host": "sip.example.net", "port": 5060,
            "service": "_sip", "protocol": "_TCP"
        })
    );
    // The domain's own listing states it too, with the domain in `fqdn` and no name.
    let answer = get("/v1/domains/example.org/dns-records").await;
    let in_zone: Vec<&serde_json::Value> = answer.1["dns_records"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["type"] == "SRV")
        .collect();
    assert_eq!(
        in_zone,
        [&serde_json::json!({
            "data": {"host": "sip.example.net", "port": 5060, "priority": 10,
                     "protocol": "_TCP", "service": "_sip"},
            "id": id, "ttl": 600, "type": "SRV", "fqdn": "example.org"
        })]
    );
    for fqdn in ["www.example.org", "_sip._tcp.www.example.org"] {
        let answer = get(&format!("/v1/domains/{fqdn}/dns-records")).await;
        assert_eq!(
            answer.1["dns_records"],
            serde_json::json!([{
                "data": {"host": "sip.example.net", "port": 5060, "priority": 10,
                         "protocol": "_TCP", "service": "_sip"},
                "id": id, "ttl": 600, "type": "SRV", "fqdn": fqdn
            }]),
            "{fqdn}"
        );
    }

    // A record that does not exist.
    let url = format!("{base}/v2/domains/www.example.org/dns-records/1");
    let answer = raw(Method::DELETE, url.clone(), None).await;
    assert_eq!(code(&answer), (404, "dns_record_not_found".to_owned()));
    let answer = raw(Method::PATCH, url, Some(a.clone())).await;
    assert_eq!(code(&answer), (404, "dns_record_not_found".to_owned()));

    // An SRV record created through an underscore name that is no subdomain: that name does
    // not exist for a listing or a delete, the owner name does.
    let hidden = serde_json::json!({
        "type": "SRV", "service": "_sip", "protocol": "_tcp",
        "priority": 10, "port": 5060, "host": "sip.example.net"
    });
    let answer = post("/v2/domains/_p.example.org/dns-records", hidden).await;
    assert_eq!(answer.0, 201);
    let hidden_id = answer.1["dns_record"]["id"].as_u64().unwrap();
    let answer = get("/v1/domains/_p.example.org/dns-records").await;
    assert_eq!(code(&answer), (404, "not_found".to_owned()));
    let answer = get("/v1/domains/_sip._tcp._p.example.org/dns-records").await;
    assert_eq!(answer.1["meta"]["total"], 1);
    let url = format!("{base}/v2/domains/_p.example.org/dns-records/{hidden_id}");
    let answer = raw(Method::DELETE, url, None).await;
    assert_eq!(code(&answer), (404, "domain_not_found".to_owned()));
    let url = format!("{base}/v2/domains/_sip._tcp._p.example.org/dns-records/{hidden_id}");
    assert_eq!(raw(Method::DELETE, url, None).await.0, 204);

    // A subdomain is deleted with the documented call, and its records with it.
    let before = mock.control().records().len();
    assert!(before > 0);
    let url = format!("{base}/v1/domains/example.org/subdomains/www");
    assert_eq!(raw(Method::DELETE, url, None).await.0, 204);
    assert!(mock.control().subdomains().is_empty());
    assert!(
        mock.control()
            .records()
            .iter()
            .all(|r| r.subdomain != "www")
    );
    let answer = get("/v1/domains/www.example.org/dns-records").await;
    assert_eq!(code(&answer), (404, "not_found".to_owned()));
    let answer = post("/v2/domains/www.example.org/dns-records", a.clone()).await;
    assert_eq!(code(&answer), (404, "domain_not_found".to_owned()));
    // A subdomain call for a domain the account does not hold.
    let answer = post(
        "/v1/domains/example.net/subdomains/x",
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(code(&answer), (404, "entity_not_found".to_owned()));
}

// ---- Served over DNS ---------------------------------------------------------------------------

/// What the mock holds, answered by a DNS mock through a link.
#[cfg(feature = "inspector")]
mod over_dns {
    use zonewright::{Expect, Provider, RecordType};
    use zonewright_mock::dns::{DnsMock, Role};
    use zonewright_mock::link::{LinkOptions, link};

    use super::common::link::{ask, is_absent, rd, txt, txt_round_trip, values};
    use super::{NAME, SUBDOMAIN_SPF, add, rr, setup, zone};

    #[tokio::test]
    async fn timeweb_cloud_txt_value_is_served_over_dns() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = txt_round_trip(&mock, &client, &dns).await;
        // Records of names below the domain are listed apart from the domain's, host names in
        // `value` lack the trailing dot; what is published is absolute. The TXT record the
        // provider puts at the subdomain the client adds for `a.b` is deleted again, so only
        // the value written is served there.
        for set in [
            rr(
                "www.example.org",
                RecordType::CNAME,
                Some(300),
                &["target.example.net."],
            ),
            rr(
                "mail.example.org",
                RecordType::MX,
                Some(600),
                &["10 mx1.example.net."],
            ),
            rr("a.b.example.org", RecordType::TXT, None, &["\"deep\""]),
        ] {
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap();
        }
        link.settled().await;
        assert_eq!(
            values(ask(dns.addr(), "www.example.org", RecordType::CNAME).await),
            [rd(RecordType::CNAME, "target.example.net.")]
        );
        assert_eq!(
            values(ask(dns.addr(), "mail.example.org", RecordType::MX).await),
            [rd(RecordType::MX, "10 mx1.example.net.")]
        );
        // The provider's TXT record arrived with the new subdomain, after the read of the
        // `set_rrset`, and is served beside the value.
        assert_eq!(
            values(ask(dns.addr(), "a.b.example.org", RecordType::TXT).await),
            [txt("deep"), txt(SUBDOMAIN_SPF)]
        );
        assert_eq!(link.skipped(), 0);
    }

    #[tokio::test]
    async fn timeweb_cloud_reset_returns_the_mock_to_its_seed() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        add(&client, "before-reset").await.unwrap();
        link.settled().await;
        assert!(!is_absent(&ask(dns.addr(), NAME, RecordType::TXT).await));

        mock.control().reset();
        link.settled().await;
        assert!(mock.control().records().is_empty());
        assert!(mock.control().subdomains().is_empty());
        let answer = ask(dns.addr(), NAME, RecordType::TXT).await;
        assert!(is_absent(&answer), "{answer:?}");
        assert!(mock.log().is_empty());

        add(&client, "after-reset").await.unwrap();
        assert_eq!(mock.control().txt_values(NAME), ["after-reset"]);
    }
}

// ---- What is not offered ------------------------------------------------------------------------

/// What Timeweb Cloud does not offer is `Unsupported` before any request (a TXT record is the value
/// itself, one string, its API has no SOA, and an NS record is not written): the kept reading of
/// TXT (with the part `TxtBoundariesKept` where the operation itself is offered), `get_soa`,
/// `update_soa`, and a write of the NS rrset at the zone apex (with the part `ApexNs` where NS can
/// be written, `UnsupportedRecordType` where it cannot).
#[tokio::test]
async fn timeweb_cloud_extras_not_offered_send_nothing() {
    use zonewright::{Operation, OperationPart, TxtBoundaries};
    let (mock, client) = setup().await;
    let caps = &zonewright::ProviderId::TimewebCloud.meta().capabilities;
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
