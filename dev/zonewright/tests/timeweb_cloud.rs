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
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome,
    SkipReason, Txt,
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

/// Settings pointed at `base_url`.
fn settings(base_url: String) -> TimewebCloudConfig {
    let mut config = TimewebCloudConfig::default();
    config.base_url = base_url;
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
    for ttl in [10, 59, 86_401] {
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
    assert_eq!(mock.control().txt_values(WWW), ["AAA"]);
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
    let ttl = |name: &str| mock.control().txt_records(name)[0].ttl;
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
        (with("ttl", serde_json::json!(10)), token.clone(), "ttl"),
        (with("ttl", serde_json::json!(86_401)), token.clone(), "ttl"),
        (with("ttl", serde_json::json!(0)), token.clone(), "ttl"),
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
/// 0, an SRV set at a name without the service and protocol labels, a TTL outside 60 to 86400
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

    for ttl in [59, 86_401] {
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
    for ttl in [60, 86_400] {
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
    let (_mock, client) = setup().await;
    let odd = rr(
        "a.example.org.example.org",
        RecordType::A,
        Some(300),
        &["192.0.2.1"],
    );
    let plain = rr("a.example.org", RecordType::A, Some(300), &["192.0.2.2"]);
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
    // and a host name spelled with a trailing dot, none of them re-encoded.
    control.insert_record_with(
        "example.org",
        www,
        "MX",
        "Mail.Example.org.",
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
                "type": "MX", "value": "Mail.Example.org.", "priority": 10, "ttl": 900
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

/// A zone the account does not hold, an AAAA and an NS set, the bounds of the TTL
/// (`common::live::probes`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_timeweb_cloud_probes() {
    common::live::probes(ProviderId::TimewebCloud).await;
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

/// Adds and removes two values at a challenge name, `_acme-challenge` under a generated label,
/// in the zone the maintainer names, and removes exactly the values it added afterwards, also
/// when the body failed. The first add is what shows that the `v2` create accepts a name with an
/// underscore label that is not a subdomain yet.
///
/// The provider may keep the subdomain the create made after its last record is gone (the
/// `v2` create is documented to need one); this test does not delete subdomains, so look for
/// `_acme-challenge.zw-live-…` and `zw-live-…` in the zone's subdomains afterwards and report
/// what is there.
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
                ProviderId::TimewebCloud,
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
                ProviderId::TimewebCloud,
                &zone,
                &name,
                RecordType::TXT,
                Dns::Exact(vec![]),
            )
            .await;
        })
    };
    let outcome = body.await;

    // Cleanup: exactly the values this test added, with the value operations.
    let mut cleanup = Vec::new();
    for value in &values {
        if let Err(e) = client.remove_txt_value(&zone, &name, value).await {
            cleanup.push(format!("{e}"));
        }
    }
    common::live::report_cleanup("add_and_remove", &cleanup);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}

/// A record-level round trip on a name it creates under a generated label in the zone the
/// maintainer names: create, read, list, replace, change the TTL, delete. Afterwards it deletes
/// the A rrset at that name, which only this test wrote, also when the body failed. Like the
/// test above, it leaves the subdomain the create may have made; look for `zw-live-…` in the
/// zone's subdomains afterwards and report whether the listing found the records there.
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
    let first = set(Some(300), &["192.0.2.1", "192.0.2.2"]);
    let second = set(None, &["192.0.2.2", "192.0.2.3"]);
    let third = set(Some(600), &["192.0.2.2", "192.0.2.3"]);

    common::live::announce("record_round_trip", &[&name]);
    let body = {
        let (client, zone, name) = (client.clone(), zone.clone(), name.clone());
        tokio::spawn(async move {
            assert_eq!(
                client
                    .set_rrset(&zone, &first, Expect::Absent)
                    .await
                    .unwrap(),
                SetOutcome::Created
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
                client
                    .set_rrset(&zone, &second, Expect::Matches(&first))
                    .await
                    .unwrap(),
                SetOutcome::Replaced
            );
            assert_eq!(
                client.set_rrset(&zone, &second, Expect::Any).await.unwrap(),
                SetOutcome::Unchanged
            );
            assert_eq!(
                client.set_rrset(&zone, &third, Expect::Any).await.unwrap(),
                SetOutcome::Replaced
            );
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                Some(third.clone())
            );
            assert_eq!(
                client
                    .delete_rrset(&zone, &name, RecordType::A, Expect::Matches(&third))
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
    let outcome = body.await;

    // Cleanup: the A rrset at the generated name, which nothing but this test wrote.
    let cleanup = client
        .delete_rrset(&zone, &name, RecordType::A, Expect::Any)
        .await;
    let left: Vec<String> = cleanup
        .as_ref()
        .err()
        .map(|e| format!("{name} A: {e}"))
        .into_iter()
        .collect();
    common::live::report_cleanup("record_round_trip", &left);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
    assert!(cleanup.is_ok(), "cleanup failed: {cleanup:?}");
}

/// What the client assumes since the observations of 2026-12-06, against the live API, at one
/// generated name: after an A write at a fresh name no TXT record is left there (the provider's
/// SPF record of the new subdomain is deleted); a TXT value and the A record at that name are
/// both read, each by its type, and both are in the zone's listing; a CNAME at a name below it
/// that begins with an underscore is created without a subdomain and read back by `get_rrset`;
/// an SRV rrset is created, read back with the weight 0, served, given another TTL (an update
/// of an SRV record, which no earlier run sent) and deleted. Since the second probe of that
/// day: TXT values with a space inside and of more than 255 octets are written, read back and
/// served as the values they are; a wildcard A record below the name gets its own subdomain
/// (the `*` percent-encoded in the path) and answers for a name it covers; an A and an AAAA
/// record at a name that begins with an underscore, and an SRV record whose service belongs to
/// such a name, are refused before any request; and a CNAME, an MX and a TXT rrset are updated
/// in place.
///
/// Everything it creates is at the generated name or below it. The subdomain the client adds
/// for that name stays: the client never deletes one.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_timeweb_cloud_assumptions() {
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
    let alias = name.prepend("_acme-challenge").unwrap();
    let service = name.prepend("_tcp").unwrap().prepend("_sip").unwrap();
    let secs = |secs: u32| Some(RrsetTtl::from_secs(secs).unwrap());
    let set = |owner: &DomainName, rtype: RecordType, ttl: u32, texts: &[&str]| {
        RrSet::new(
            owner.clone(),
            rtype,
            secs(ttl),
            texts.iter().map(|t| rdata(rtype, t)),
        )
        .unwrap()
    };
    let a = set(&name, RecordType::A, 300, &["192.0.2.1"]);
    let value = txt(&format!("zw-live-{tag:016x}"));
    let cname = set(&alias, RecordType::CNAME, 300, &["zw-live.example.net."]);
    let srv = set(
        &service,
        RecordType::SRV,
        300,
        &["10 0 5060 zw-live.example.net."],
    );
    let srv_retuned = srv.clone().with_ttl(secs(900));
    let spaced = txt(&format!("zw-live {tag:016x} with spaces"));
    let long = txt(&format!("zw-live-{tag:016x}-{}", "a".repeat(280)));
    let wildcard_name = name.prepend("*").unwrap();
    let covered = name.prepend("zw-covered").unwrap();
    let wildcard = set(&wildcard_name, RecordType::A, 300, &["192.0.2.2"]);
    let unpublished = set(
        &name.prepend("_zw-live").unwrap(),
        RecordType::A,
        300,
        &["192.0.2.3"],
    );

    common::live::announce("assumptions", &[&name, &alias, &service, &wildcard_name]);
    let body = {
        let (client, zone, name, alias, service) = (
            client.clone(),
            zone.clone(),
            name.clone(),
            alias.clone(),
            service.clone(),
        );
        let (a, value, cname, srv, srv_retuned) = (
            a.clone(),
            value.clone(),
            cname.clone(),
            srv.clone(),
            srv_retuned.clone(),
        );
        let (spaced, long, wildcard, wildcard_name, covered, unpublished) = (
            spaced.clone(),
            long.clone(),
            wildcard.clone(),
            wildcard_name.clone(),
            covered.clone(),
            unpublished.clone(),
        );
        tokio::spawn(async move {
            // An A or AAAA record at a name that begins with an underscore would be accepted
            // and never served, and an SRV record whose service belongs to such a name would
            // stop the publication of the zone: each refused before any request.
            let hidden = unpublished.name().clone();
            let refused = [
                unpublished.clone(),
                RrSet::new(
                    hidden.clone(),
                    RecordType::AAAA,
                    None,
                    [rdata(RecordType::AAAA, "2001:db8::3")],
                )
                .unwrap(),
                RrSet::new(
                    hidden.prepend("_tcp").unwrap().prepend("_sip").unwrap(),
                    RecordType::SRV,
                    None,
                    [rdata(RecordType::SRV, "10 0 5060 zw-live.example.net.")],
                )
                .unwrap(),
            ];
            let mark = common::live::log().mark();
            for set in &refused {
                let e = client.set_rrset(&zone, set, Expect::Any).await.unwrap_err();
                assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
            }
            assert!(common::live::log().since(mark).is_empty());

            // An A record at a fresh name: the subdomain is added on the way, and the TXT
            // record the provider puts there is deleted again.
            assert_eq!(
                client.set_rrset(&zone, &a, Expect::Absent).await.unwrap(),
                SetOutcome::Created
            );
            assert_eq!(
                client
                    .get_rrset(&zone, &name, RecordType::TXT)
                    .await
                    .unwrap(),
                None,
                "a TXT record was left at the new name"
            );

            // TXT and A at one name, read from two listings.
            assert_eq!(
                client
                    .add_txt_value(&zone, &name, &value, secs(300))
                    .await
                    .unwrap(),
                AddOutcome::Created
            );
            let txt_set = RrSet::new(
                name.clone(),
                RecordType::TXT,
                secs(300),
                [value.to_data().unwrap()],
            )
            .unwrap();
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                Some(a.clone())
            );
            assert_eq!(
                client
                    .get_rrset(&zone, &name, RecordType::TXT)
                    .await
                    .unwrap(),
                Some(txt_set.clone())
            );
            // A value with spaces inside and one of more than 255 octets join it and read
            // back as the values they are.
            for extra in [&spaced, &long] {
                assert_eq!(
                    client
                        .add_txt_value(&zone, &name, extra, None)
                        .await
                        .unwrap(),
                    AddOutcome::Appended
                );
            }
            let txt_set = RrSet::new(
                name.clone(),
                RecordType::TXT,
                secs(300),
                [&value, &spaced, &long].map(|v| v.to_data().unwrap()),
            )
            .unwrap();
            assert_eq!(
                client
                    .get_rrset(&zone, &name, RecordType::TXT)
                    .await
                    .unwrap(),
                Some(txt_set.clone())
            );
            // Exactly the values written are served: not the provider's SPF text beside
            // them, and the long one as the same octets.
            common::live::dns(
                ProviderId::TimewebCloud,
                &zone,
                &name,
                RecordType::TXT,
                Dns::Exact(txt_set.records().to_vec()),
            )
            .await;

            // A wildcard below the name: its own subdomain, read back by its own name, and
            // the answer for a name it covers.
            assert_eq!(
                client
                    .set_rrset(&zone, &wildcard, Expect::Absent)
                    .await
                    .unwrap(),
                SetOutcome::Created
            );
            assert_eq!(
                client
                    .get_rrset(&zone, &wildcard_name, RecordType::A)
                    .await
                    .unwrap(),
                Some(wildcard.clone())
            );
            assert_eq!(
                client
                    .get_rrset(&zone, &wildcard_name, RecordType::TXT)
                    .await
                    .unwrap(),
                None,
                "a TXT record was left at the wildcard"
            );
            common::live::dns(
                ProviderId::TimewebCloud,
                &zone,
                &covered,
                RecordType::A,
                Dns::Exact(wildcard.records().to_vec()),
            )
            .await;

            // A CNAME at a name that begins with an underscore: no subdomain, and `get_rrset`
            // finds it.
            assert_eq!(
                client
                    .set_rrset(&zone, &cname, Expect::Absent)
                    .await
                    .unwrap(),
                SetOutcome::Created
            );
            assert_eq!(
                client
                    .get_rrset(&zone, &alias, RecordType::CNAME)
                    .await
                    .unwrap(),
                Some(cname.clone())
            );

            // Updates through the client: a CNAME target replaced in place, an MX rrset and
            // the TXT rrset given another TTL (an update of each record), each read back.
            let cname_after = RrSet::new(
                alias.clone(),
                RecordType::CNAME,
                None,
                [rdata(RecordType::CNAME, "zw-live-after.example.net.")],
            )
            .unwrap();
            assert_eq!(
                client
                    .set_rrset(&zone, &cname_after, Expect::Matches(&cname))
                    .await
                    .unwrap(),
                SetOutcome::Replaced
            );
            assert_eq!(
                client
                    .get_rrset(&zone, &alias, RecordType::CNAME)
                    .await
                    .unwrap(),
                Some(cname_after.with_ttl(secs(300)))
            );
            let mx = RrSet::new(
                name.clone(),
                RecordType::MX,
                secs(300),
                [rdata(RecordType::MX, "10 zw-live.example.net.")],
            )
            .unwrap();
            assert_eq!(
                client.set_rrset(&zone, &mx, Expect::Absent).await.unwrap(),
                SetOutcome::Created
            );
            let txt_set = txt_set.with_ttl(secs(900));
            for retuned in [mx.clone().with_ttl(secs(900)), txt_set.clone()] {
                assert_eq!(
                    client
                        .set_rrset(&zone, &retuned, Expect::Any)
                        .await
                        .unwrap(),
                    SetOutcome::Replaced
                );
                assert_eq!(
                    client
                        .get_rrset(&zone, retuned.name(), retuned.rtype())
                        .await
                        .unwrap(),
                    Some(retuned)
                );
            }

            // An SRV rrset: created, read back, served, retuned, read back.
            assert_eq!(
                client.set_rrset(&zone, &srv, Expect::Absent).await.unwrap(),
                SetOutcome::Created
            );
            assert_eq!(
                client
                    .get_rrset(&zone, &service, RecordType::SRV)
                    .await
                    .unwrap(),
                Some(srv.clone())
            );
            common::live::dns(
                ProviderId::TimewebCloud,
                &zone,
                &service,
                RecordType::SRV,
                Dns::Exact(srv.records().to_vec()),
            )
            .await;
            assert_eq!(
                client
                    .set_rrset(&zone, &srv_retuned, Expect::Matches(&srv))
                    .await
                    .unwrap(),
                SetOutcome::Replaced
            );
            assert_eq!(
                client
                    .get_rrset(&zone, &service, RecordType::SRV)
                    .await
                    .unwrap(),
                Some(srv_retuned.clone())
            );

            // The zone's listing shows the A, TXT and SRV rrsets as the reads do. Whether it
            // shows the CNAME is printed, not asserted: its name is no subdomain, so the
            // client expects not to find it there.
            let listing = client.list_rrsets(&zone).await.unwrap();
            for expected in [&a, &txt_set, &srv_retuned] {
                assert!(listing.rrsets.contains(expected), "{expected:?}");
            }
            eprintln!(
                "live: assumptions: the zone listing {} the CNAME at {alias}",
                if listing.rrsets.contains(&cname) {
                    "shows"
                } else {
                    "does not show"
                }
            );

            assert_eq!(
                client
                    .delete_rrset(
                        &zone,
                        &service,
                        RecordType::SRV,
                        Expect::Matches(&srv_retuned)
                    )
                    .await
                    .unwrap(),
                DeleteOutcome::Deleted
            );
            assert_eq!(
                client
                    .get_rrset(&zone, &service, RecordType::SRV)
                    .await
                    .unwrap(),
                None
            );
        })
    };
    let outcome = body.await;

    // Cleanup: the rrsets at the generated names, which nothing but this test wrote. Each step
    // is tried whatever became of the others, and everything that stayed is reported. A fault
    // in the client's reading of the zone fails every step alike, since each begins with that
    // read: the report then lists all of them, and the records are removed by hand.
    let mut left = Vec::new();
    for (owner, rtype) in [
        (&service, RecordType::SRV),
        (&alias, RecordType::CNAME),
        (&wildcard_name, RecordType::A),
        (&name, RecordType::MX),
        (&name, RecordType::TXT),
        (&name, RecordType::A),
    ] {
        if let Err(e) = client.delete_rrset(&zone, owner, rtype, Expect::Any).await {
            left.push(format!("{owner} {rtype}: {e}"));
        }
    }
    common::live::report_cleanup("assumptions", &left);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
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
    let records = control.records();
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
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets, std::slice::from_ref(&read_as));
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
    assert!(control.records().is_empty());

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
    assert_eq!(client.list_rrsets(&zone()).await.unwrap().rrsets, [apex]);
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
    assert!(control.txt_values("new.example.org").is_empty());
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
    assert_eq!(control.records().len(), 2);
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
    assert_eq!(control.records().len(), 1);
}

/// The provider puts a TXT record at a subdomain it has just added; the client deletes exactly
/// that record. The requests of a first write at a new name, in order.
#[tokio::test]
async fn timeweb_cloud_the_spf_record_of_a_new_subdomain_is_deleted() {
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
    let spf_id = control.records()[0].id - 1;
    assert_eq!(
        requests,
        [
            // The read: the domain, the zone's listing, the listing of the name.
            "GET /api/v1/domains/example.org 200".to_owned(),
            "GET /api/v1/domains/example.org/dns-records 200".to_owned(),
            "GET /api/v1/domains/www.example.org/dns-records 404".to_owned(),
            // The create, refused: the name is no subdomain. The zone exists.
            "POST /api/v2/domains/www.example.org/dns-records 404".to_owned(),
            "GET /api/v1/domains/example.org/dns-records 200".to_owned(),
            // The TXT records at the name before, the subdomain, the TXT records after, the
            // delete of the one the provider made, and the create again.
            "GET /api/v1/domains/example.org/dns-records 200".to_owned(),
            "POST /api/v1/domains/example.org/subdomains/www 201".to_owned(),
            "GET /api/v1/domains/example.org/dns-records 200".to_owned(),
            format!("DELETE /api/v2/domains/www.example.org/dns-records/{spf_id} 204"),
            "POST /api/v2/domains/www.example.org/dns-records 201".to_owned(),
        ]
    );
    // Only the record that was asked for is at the name.
    let records = control.records();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(
        (records[0].rtype.as_str(), records[0].value.as_str()),
        ("A", "192.0.2.1")
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(www), RecordType::TXT)
            .await
            .unwrap(),
        None
    );
    assert_eq!(control.subdomains(), [www]);

    // Each name needs its own subdomain, also below one that exists; and the TXT value
    // operations do the same.
    let deep = "a.www.example.org";
    assert_eq!(
        client
            .add_txt_value(&zone(), &dn(deep), &txt("deep"), None)
            .await
            .unwrap(),
        AddOutcome::Created
    );
    assert_eq!(control.subdomains(), [deep, www]);
    assert_eq!(control.txt_values(deep), ["deep"]);
    assert_eq!(control.records().len(), 2);
}

/// Only the record the provider has just made is deleted: a TXT record that was at the name
/// before the subdomain was added stays, whatever its value, and so does a record that appears
/// in the same moment and does not begin with `v=spf1 `.
#[tokio::test]
async fn timeweb_cloud_only_the_new_spf_record_is_deleted() {
    const ADD_SUBDOMAIN: &str = "/api/v1/domains/example.org/subdomains/www";
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    // TXT records at the name from before, one of them the same SPF text; the name is no
    // subdomain (it was deleted, say).
    control.insert_record("example.org", www, "TXT", SUBDOMAIN_SPF, Some(300));
    control.insert_record("example.org", www, "TXT", "v=spf1 mx -all", Some(300));
    control.insert_record("example.org", www, "TXT", "kept", Some(300));
    control.remove_subdomain("example.org", www);
    // Another writer adds a TXT record while the subdomain is being added.
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("POST", ADD_SUBDOMAIN).run(move || {
            hook.insert_record("example.org", "www", "TXT", "foreign", Some(300));
            // The record alone: the name is still no subdomain when the client asks for it.
            hook.remove_subdomain("example.org", "www");
        }));
    let a = rr(www, RecordType::A, Some(300), &["192.0.2.1"]);
    assert_eq!(
        client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap(),
        SetOutcome::Created
    );
    // One delete: the provider's new record.
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1);
    let mut left = control.txt_values(www);
    left.sort();
    assert_eq!(left, ["foreign", "kept", SUBDOMAIN_SPF, "v=spf1 mx -all"]);
    assert_eq!(control.records_at(www, "A").len(), 1);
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

/// The cleanup after a new subdomain fails: the operation ends with that error, the record that
/// was asked for is not created, and the error says that something was changed (the subdomain
/// exists). A repeat creates the record and leaves the provider's record where it is.
#[tokio::test]
async fn timeweb_cloud_a_failed_spf_cleanup_is_reported() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let a = rr(www, RecordType::A, Some(300), &["192.0.2.1"]);
    for (fault, kind) in [
        // The delete of the provider's record is refused.
        (Fault::on("DELETE", RECORD).status(400), ErrorKind::Rejected),
        // The listing after the subdomain was added cannot be read.
        (
            Fault::on("GET", ZONE_LISTING)
                .skip(3)
                .respond(200, "<html>oops</html>".to_owned()),
            ErrorKind::Protocol,
        ),
    ] {
        control.reset();
        mock.faults().push(fault);
        let e = client
            .set_rrset(&zone(), &a, Expect::Absent)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert!(e.maybe_applied(), "{e:?}");
        assert_eq!(control.subdomains(), [www]);
        assert!(control.records_at(www, "A").is_empty());
        assert_eq!(control.txt_values(www), [SUBDOMAIN_SPF]);
        assert_eq!(mock.log().count(Some("POST"), CREATE), 1);

        // The repeat: the subdomain is there, the record is created, nothing is deleted.
        mock.faults().clear();
        mock.log().clear();
        assert_eq!(
            client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap(),
            SetOutcome::Created
        );
        assert_eq!(mock.log().count(Some("DELETE"), RECORD), 0);
        assert_eq!(control.txt_values(www), [SUBDOMAIN_SPF]);
        assert_eq!(control.records_at(www, "A").len(), 1);
    }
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
    // Only the record asked for is at the name: the provider's TXT record is deleted again.
    assert_eq!(control.records().len(), 1);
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
    assert_eq!(
        client.list_rrsets(&zone()).await.unwrap().rrsets,
        [wildcard]
    );
}

/// The call that adds a subdomain ends without a usable answer: the subdomain, and with it the
/// provider's TXT record, may or may not exist. The operation ends with that error and a
/// warning; a repeat that finds the subdomain in place creates the record and deletes nothing,
/// since the client did not see the subdomain being added. A refusal of the call changes
/// nothing and warns of nothing.
#[tokio::test]
async fn timeweb_cloud_an_unknown_outcome_of_the_subdomain_call_is_reported() {
    const ADD_SUBDOMAIN: &str = "/api/v1/domains/example.org/subdomains/www";
    let (capture, _guard) = LogCapture::install();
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
    assert!(
        !capture.text().contains("the TXT record the provider puts"),
        "{}",
        capture.text()
    );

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
    assert_eq!(mock.log().count(Some("POST"), ADD_SUBDOMAIN), 2);
    assert!(control.records_at(www, "A").is_empty());
    assert!(
        capture
            .text()
            .contains("the call that adds a subdomain ended without a usable answer"),
        "{}",
        capture.text()
    );

    // The repeat: the record is created, the provider's record stays, and the application
    // removes it by its value.
    mock.log().clear();
    assert_eq!(
        client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap(),
        SetOutcome::Created
    );
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 0);
    assert_eq!(control.txt_values(www), [SUBDOMAIN_SPF]);
    assert_eq!(
        client
            .remove_txt_value(&zone(), &dn(www), &txt(SUBDOMAIN_SPF))
            .await
            .unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.txt_values(www).is_empty());
}

/// An update does not keep a TTL it does not state (observed against the live API on
/// 2026-12-06: a `PATCH` without `ttl` set 600), so every update the client sends carries the
/// TTL the record is to keep: a CNAME target replaced in place keeps its TTL.
#[tokio::test]
async fn timeweb_cloud_a_value_change_keeps_the_ttl() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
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
    use super::{NAME, add, rr, setup, zone};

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
        assert_eq!(
            values(ask(dns.addr(), "a.b.example.org", RecordType::TXT).await),
            [txt("deep")]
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
