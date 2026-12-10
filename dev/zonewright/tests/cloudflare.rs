//! Tests of the Cloudflare client (`cloudflare`) against its mock.
#![cfg(feature = "cloudflare")]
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
use zonewright::providers::cloudflare::{Cloudflare, CloudflareConfig, CloudflareCredentials};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderDefaultTtl, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet,
    RrsetTtl, SetOutcome, SkipReason, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::axum;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::cloudflare::{CloudflareMock, Seed};
use zonewright_mock::echo::{EchoServer, Echoed, Render};

use common::echo::{CANARY_TOKEN, LogCapture, REDACTED, assert_clean, dialects};
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The token of the standard seed.
const TOKEN: &str = "cf-test-token";

/// The owner name most tests write to.
const NAME: &str = "_acme-challenge.example.org";

/// The owner name of most record-level tests.
const REC: &str = "rec.example.org";

/// Fault patterns of the mock's paths.
const ZONES: &str = "/client/v4/zones";
const RECORDS: &str = "/client/v4/zones/*/dns_records";
const RECORD: &str = "/client/v4/zones/*/dns_records/*";

fn zone() -> DomainName {
    dn("example.org")
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// Settings for the standard seed, pointed at `mock`.
fn settings(mock: &CloudflareMock) -> CloudflareConfig {
    let mut config = CloudflareConfig::default();
    config.base_url = mock.base_url();
    config
}

fn credentials(token: &str) -> CloudflareCredentials {
    CloudflareCredentials::new(SecretString::from(token.to_owned()))
}

fn client_with(mock: &CloudflareMock, token: &str, ctx: &Context) -> Cloudflare {
    Cloudflare::new(settings(mock), credentials(token), ctx).unwrap()
}

async fn setup() -> (CloudflareMock, Cloudflare) {
    let mock = CloudflareMock::start(Seed::standard()).await;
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
fn writes(mock: &CloudflareMock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), RECORDS) + log.count(Some("DELETE"), RECORD)
}

/// Number of record-level write requests (create, update, delete) the mock received.
fn record_writes(mock: &CloudflareMock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), RECORDS)
        + log.count(Some("PATCH"), RECORD)
        + log.count(Some("DELETE"), RECORD)
}

/// The write requests in the order the mock received them, as `METHOD id-or-body-summary`.
fn write_sequence(mock: &CloudflareMock) -> Vec<String> {
    mock.log()
        .entries()
        .into_iter()
        .filter(|r| r.method != Method::GET)
        .map(|r| {
            let body = r.body_json().unwrap_or_default();
            let what = body["content"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| body.get("ttl").map(|t| format!("ttl={t}")))
                .unwrap_or_default();
            format!("{} {what}", r.method)
        })
        .collect()
}

/// Canonical record data.
fn rd(rtype: RecordType, text: &str) -> RecordData {
    RecordData::parse(rtype, text).unwrap()
}

/// An rrset of canonical members.
fn rrset(name: &str, rtype: RecordType, ttl: Option<u32>, texts: &[&str]) -> RrSet {
    RrSet::new(
        dn(name),
        rtype,
        ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
        texts.iter().map(|t| rd(rtype, t)),
    )
    .unwrap()
}

/// The content of the records of `name` and `rtype` at the mock, sorted.
fn contents(mock: &CloudflareMock, name: &str, rtype: &str) -> Vec<String> {
    let mut out: Vec<String> = mock
        .control()
        .records_of(name, rtype)
        .into_iter()
        .map(|r| r.content)
        .collect();
    out.sort();
    out
}

/// The settings JSON of `from_json` for the standard seed.
fn settings_json(mock: &CloudflareMock) -> String {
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

assert_not_impl!(Cloudflare: std::fmt::Display, serde::Serialize);
assert_not_impl!(CloudflareCredentials: std::fmt::Display, serde::Serialize);

/// A renderer that answers the zone and record listings like the API (one zone and the given
/// TXT records) and every other request with `errors`.
fn listings_then(errors: Render, records: Vec<serde_json::Value>) -> Render {
    Arc::new(move |e: &Echoed| {
        if e.method != Method::GET {
            return errors(e);
        }
        let result = if e.path.ends_with("/zones") {
            serde_json::json!([{
                "id": "00000000000000000000000000000001",
                "name": "example.org",
                "status": "active"
            }])
        } else {
            serde_json::Value::Array(records.clone())
        };
        let body = serde_json::json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": result,
            "result_info": {"page": 1, "per_page": 100, "count": 1, "total_count": 1, "total_pages": 1},
        });
        (StatusCode::OK, axum::Json(body)).into_response()
    })
}

/// The record of the foreign value and the one of `v1`, as the API lists them.
fn echo_records(with_ours: bool) -> Vec<serde_json::Value> {
    let record = |id: &str, content: &str| {
        serde_json::json!({
            "id": id,
            "type": "TXT",
            "name": NAME,
            "content": content,
            "ttl": 120
        })
    };
    let mut records = vec![record("00000000000000000000000000000010", "\"foreign\"")];
    if with_ours {
        records.push(record("00000000000000000000000000000011", "\"v1\""));
    }
    records
}

/// The envelope the API puts its errors in, with the echoed request as the message.
fn envelope_errors() -> Render {
    Arc::new(|e: &Echoed| {
        let body = serde_json::json!({
            "success": false,
            "errors": [{"code": 1000, "message": e.text}],
            "messages": [],
            "result": null,
        });
        (e.status, axum::Json(body)).into_response()
    })
}

fn echo_client(echo: &EchoServer, ctx: &Context) -> Cloudflare {
    let mut config = CloudflareConfig::default();
    config.base_url = echo.url("/client/v4");
    Cloudflare::new(config, credentials(CANARY_TOKEN), ctx).unwrap()
}

/// What an echo round does for its write.
#[derive(Clone, Copy, Debug)]
enum Write {
    Add,
    Remove,
}

async fn echo_round(label: &str, client: &Cloudflare, write: Write) {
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
    let error = match result {
        Ok(outcome) => panic!("{label}: the echo accepted a write: {outcome}"),
        Err(e) => format!("{e} | {e:?}"),
    };
    assert!(
        error.contains(REDACTED),
        "{label}: the echo did not reach the error: {error}"
    );
    texts.push(error);
    for text in &texts {
        assert_clean(label, text, &[CANARY_TOKEN]);
    }
}

/// `check` and a write against an echo that quotes every request back, for every dialect: no
/// canary in any error, `ZoneCheck::detail` or `Debug`, and the write's error shows the
/// redaction. The writes reach their request: a create (the listings answer normally) and a
/// delete (the listing holds our value).
#[tokio::test]
async fn cloudflare_secret_echo() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    let mut all = dialects();
    // The API's own error envelope, with the echo in `errors[].message`.
    all.push(common::echo::Dialect {
        name: "cloudflare_envelope",
        spelling: zonewright_mock::echo::Spelling::Verbatim,
        render: envelope_errors(),
    });
    for dialect in all {
        for status in [400, 401, 403] {
            let label = format!("{} {:?} {status} read", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status));
            let client = echo_client(&echo, &ctx);
            echo_round(&label, &client, Write::Add).await;
            assert!(echo.api_requests() > 0, "{label}: the API was not reached");
        }
        for status in [400, 403, 422, 500] {
            for write in [Write::Add, Write::Remove] {
                // A 5xx to a delete by identifier is repeated by the transport, with back-off:
                // it adds time and no coverage.
                if status == 500 && matches!(write, Write::Remove) {
                    continue;
                }
                let label = format!(
                    "{} {:?} {status} write {write:?}",
                    dialect.name, dialect.spelling
                );
                let records = echo_records(matches!(write, Write::Remove));
                echo.reset(
                    dialect
                        .echo(status)
                        .render_under(ZONES, listings_then(dialect.render.clone(), records)),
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
async fn cloudflare_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.token = CANARY_TOKEN.into();
    let mock = CloudflareMock::start(seed).await;
    let client = client_with(&mock, CANARY_TOKEN, &context());
    let mut texts = Vec::new();

    add(&client, "v1").await.unwrap();

    mock.faults()
        .push(Fault::on("GET", RECORDS).always().status(401));
    let e = add(&client, "v2").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?}"));
    mock.faults().clear();

    mock.faults().push(Fault::on("POST", RECORDS).status(500));
    let e = add(&client, "v2").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    let wrong = client_with(&mock, "not-the-token", &context());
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
        assert_clean("cloudflare logs and errors", text, &[CANARY_TOKEN]);
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request: another zone, a name that merely
/// ends with the zone's text, the zone's text inside another name, and a sibling zone.
#[tokio::test]
async fn cloudflare_name_outside_zone_sends_nothing() {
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
        let e = client
            .set_rrset(&zone, &set, Expect::Any)
            .await
            .unwrap_err();
        assert!(matches!(e, Error::NameOutsideZone { .. }), "{e:?}");
        let e = client
            .delete_rrset(&zone, &name, RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        assert!(matches!(e, Error::NameOutsideZone { .. }), "{e:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

/// `Created`, `Appended` for a second value (the apex and the wildcard of one certificate share
/// a name), then `AlreadyPresent` without a write.
#[tokio::test]
async fn cloudflare_add_is_idempotent() {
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
/// reason to delete anything. Another type at the name, and our value at another name, are not
/// touched.
#[tokio::test]
async fn cloudflare_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "TXT", "\"foreign\"", 600);
    // A value the API returns unquoted.
    control.insert_record("example.org", NAME, "TXT", "raw-foreign", 1);
    control.insert_record("example.org", NAME, "MX", "10 mail.example.org", 300);
    control.insert_record("example.org", "other.example.org", "TXT", "\"AAA\"", 300);
    let original = control.records();

    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 0);

    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.records(), original);

    // Removing a value that a foreign record holds removes that record and nothing else: the
    // other TXT record, the other type and the other name stay.
    assert_eq!(
        remove(&client, "foreign").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.txt_values(NAME), ["raw-foreign"]);
    assert_eq!(control.records_of("other.example.org", "TXT").len(), 1);
    assert_eq!(control.records_of(NAME, "MX").len(), 1);
}

/// Removing the last value deletes its record, by identifier, and reports the rrset gone.
#[tokio::test]
async fn cloudflare_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    let id = mock.control().records()[0].id.clone();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().records().is_empty());
    let deletes = mock.log().matching(Some("DELETE"), RECORD);
    assert_eq!(deletes.len(), 1);
    assert!(deletes[0].path.ends_with(&id), "{}", deletes[0].path);
}

#[tokio::test]
async fn cloudflare_remove_is_idempotent() {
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

/// A delete by identifier is repeated when it gets no answer. When the repeat is then refused,
/// the refusal answers the repeat only: the first attempt may have removed the record, and the
/// error says that the call may have changed the zone (`Error::maybe_applied`), whatever its
/// kind. The same refusal of the first attempt says that nothing was changed.
#[tokio::test]
async fn cloudflare_refused_repeat_of_a_lost_delete_may_have_been_applied() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();

    // The first attempt is cut off without an answer; the repeat is throttled for longer than
    // the transport waits.
    mock.faults()
        .push(Fault::on("DELETE", RECORD).drop_connection());
    mock.faults()
        .push(Fault::on("DELETE", RECORD).rate_limited("60"));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), Some(Duration::from_secs(60)));
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 2);

    // Throttled at once: the delete was never attempted before the refusal.
    mock.log().clear();
    mock.faults()
        .push(Fault::on("DELETE", RECORD).rate_limited("60"));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1);

    // The repeat of the call removes the value.
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
}

/// If the provider holds several records with our value, removal removes all of them.
#[tokio::test]
async fn cloudflare_remove_deletes_every_record_with_the_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "TXT", "\"dup\"", 120);
    control.insert_record("example.org", NAME, "TXT", "dup", 120);
    control.insert_record("example.org", NAME, "TXT", "\"keep\"", 120);
    assert_eq!(
        remove(&client, "dup").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.txt_values(NAME), ["keep"]);
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 2);
}

/// Two clients sharing a `Context` add to one name at once, the first write delayed: both values
/// end up in the rrset, one created and one appended. Without the name lock both would read "no
/// record" and both would report `Created`.
#[tokio::test]
async fn cloudflare_concurrent_adds_are_serialized() {
    let mock = CloudflareMock::start(Seed::standard()).await;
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

/// The zone is deleted and created again under a new identifier while the client has the old
/// one cached. A read with the stale identifier is answered 404, the zone is looked up again
/// and the read repeated: a removal never reports `NotPresent` for a value that is there. A
/// write that meets the stale identifier fails cleanly with a retryable error and drops it; the
/// next operation succeeds.
///
/// A records call under the identifier of a deleted zone was observed to be answered `403`
/// with code 10000 (live API, 2026-12-06), which is what the mock answers; the `404` the
/// client also understands is the mock's switch.
#[tokio::test]
async fn cloudflare_stale_zone_id() {
    for not_found in [false, true] {
        stale_zone_id(not_found).await;
    }
}

async fn stale_zone_id(not_found: bool) {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_unknown_zone_not_found(not_found);
    for value in ["v1", "v2"] {
        add(&client, value).await.unwrap();
    }
    let lookups = || mock.log().count(Some("GET"), ZONES);
    assert_eq!(lookups(), 1);

    control.recreate_zone("example.org");
    assert_eq!(remove(&client, "v1").await.unwrap(), RemoveOutcome::Removed);
    assert_eq!(lookups(), 2);
    control.recreate_zone("example.org");
    assert_eq!(add(&client, "v3").await.unwrap(), AddOutcome::Appended);
    assert_eq!(control.txt_values(NAME), ["v2", "v3"]);

    // The zone is recreated between the read and the create.
    let hook = control.clone();
    mock.faults().push(Fault::on("POST", RECORDS).run(move || {
        hook.recreate_zone("example.org");
    }));
    let e = add(&client, "v4").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(add(&client, "v4").await.unwrap(), AddOutcome::Appended);
    assert_eq!(control.txt_values(NAME), ["v2", "v3", "v4"]);
}

/// Every operation is offered; what is refused is refused before any request: types outside
/// the record-level list (DNAME and an unknown code, whose write form no source establishes)
/// are `UnsupportedRecordType` for every record-level operation, SOA too.
#[tokio::test]
async fn cloudflare_unsupported_operations_send_nothing() {
    let (mock, client) = setup().await;
    let caps = client.capabilities();
    for operation in [
        zonewright::Operation::ListRrsets,
        zonewright::Operation::GetRrset,
        zonewright::Operation::SetRrset,
        zonewright::Operation::DeleteRrset,
    ] {
        assert!(caps.supports(operation), "{operation}");
    }
    let unknown = RecordData::parse(RecordType::from_code(65_280), "\\# 1 00").unwrap();
    for (rtype, data) in [
        (
            RecordType::DNAME,
            rd(RecordType::DNAME, "target.example.net."),
        ),
        (
            RecordType::SOA,
            rd(
                RecordType::SOA,
                "ns1.example.org. admin.example.org. 1 7200 3600 1209600 300",
            ),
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

/// Retry behavior: a create is sent once whatever happens (a 502, a 429 and a 401 are the
/// operation's error, and the repeat starts with a read). A delete of one record by its
/// identifier is repeated by the transport after a 5xx or a rate limit (design section 5.3),
/// and a 401 is not repeated.
#[tokio::test]
async fn cloudflare_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let posts = || mock.log().count(Some("POST"), RECORDS);
    for (i, (fault, kind)) in [
        (Fault::on("POST", RECORDS).status(502), ErrorKind::Transient),
        (
            Fault::on("POST", RECORDS).rate_limited("1"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("POST", RECORDS).status(401), ErrorKind::Auth),
    ]
    .into_iter()
    .enumerate()
    {
        mock.faults().push(fault);
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(posts(), i + 1, "{e:?}");
        assert!(mock.control().records().is_empty());
    }
    // A create that was not applied is applied by the operation's repeat.
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(posts(), 4);

    // A delete by identifier is idempotent: one 502 and one rate limit are repeated.
    mock.faults().push(Fault::on("DELETE", RECORD).status(502));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 2);
    add(&client, "AAA").await.unwrap();
    mock.faults()
        .push(Fault::on("DELETE", RECORD).rate_limited("1"));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 4);
    // A rejected token is not repeated: static tokens do not renew.
    add(&client, "AAA").await.unwrap();
    mock.faults().push(Fault::on("DELETE", RECORD).status(401));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 5);
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
}

/// A delete answered 404 is a success only when a new read, under a freshly looked-up zone,
/// finds no record with the value: removed meanwhile by someone else, it is gone; with the zone
/// recreated (and the record in it) the value is still published, and the answer is a
/// retryable `Conflict`.
#[tokio::test]
async fn cloudflare_delete_not_found_reads_again() {
    let (mock, client) = setup().await;
    let control = mock.control();
    add(&client, "AAA").await.unwrap();
    let hook = control.clone();
    mock.faults().push(Fault::on("DELETE", RECORD).run(move || {
        hook.delete_records(NAME, "TXT");
    }));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.records().is_empty());

    add(&client, "AAA").await.unwrap();
    let hook = control.clone();
    mock.faults().push(Fault::on("DELETE", RECORD).run(move || {
        hook.recreate_zone("example.org");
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

/// TXT value deletes also settle the observed `400`. If the value reappears under another
/// record identifier before the delete, the re-read reports a conflict and leaves it alone.
#[tokio::test]
async fn cloudflare_txt_delete_missing_code_in_400_reads_again() {
    for recreated in [false, true] {
        let (mock, client) = setup().await;
        let control = mock.control();
        control.set_missing_delete_bad_request(true);
        add(&client, "AAA").await.unwrap();
        let hook = control.clone();
        mock.faults().push(Fault::on("DELETE", RECORD).run(move || {
            hook.delete_records(NAME, "TXT");
            if recreated {
                hook.insert_record("example.org", NAME, "TXT", "\"AAA\"", 60);
            }
        }));

        let result = remove(&client, "AAA").await;
        if recreated {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Conflict);
            assert!(error.is_retryable());
            assert_eq!(control.txt_values(NAME), ["AAA"]);
        } else {
            assert_eq!(result.unwrap(), RemoveOutcome::RrsetDeleted);
            assert!(control.records().is_empty());
        }
        assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1);
    }
}

/// The writes of a TXT value operation go to the zone identifier its read was made under, not
/// to what the client's cache holds by the time of the write. While the read of an add and of
/// a remove is being answered (with a listing of the zone as it was), the zone is deleted and
/// created again and a `check` on the same client puts the new identifier into the cache. The
/// write then goes to the identifier that was read, is answered "not found" and reported as a
/// retryable conflict, and no write request names the new zone, which the operation never
/// read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cloudflare_txt_writes_go_to_the_zone_the_read_used() {
    for write in [Write::Add, Write::Remove] {
        let (mock, client) = setup().await;
        let client = Arc::new(client);
        let control = mock.control().clone();
        let record = control.insert_record("example.org", NAME, "TXT", "\"ours\"", 60);
        // The identifier is cached.
        client.check(&[zone()]).await.unwrap();
        let old = control.zone_id("example.org");

        let listing = serde_json::json!({
            "success": true, "errors": [], "messages": [],
            "result": [{"id": record, "type": "TXT", "name": NAME, "content": "\"ours\"", "ttl": 60}],
            "result_info": {"page": 1, "per_page": 100, "count": 1, "total_count": 1, "total_pages": 1},
        });
        let (hook_client, hook_control) = (client.clone(), control.clone());
        mock.faults().push(
            Fault::on("GET", RECORDS)
                .respond(200, listing.to_string())
                .run(move || {
                    // Runs in the mock before the read is answered. The worker thread is given
                    // up for the duration, so the requests of `check` are served meanwhile.
                    tokio::task::block_in_place(|| {
                        hook_control.recreate_zone("example.org");
                        let zones = [zone()];
                        tokio::runtime::Handle::current()
                            .block_on(hook_client.check(&zones))
                            .unwrap();
                    });
                }),
        );
        let result = match write {
            Write::Add => add(&*client, "new").await.map(|_| ()),
            Write::Remove => remove(&*client, "ours").await.map(|_| ()),
        };
        let new = control.zone_id("example.org");
        assert_ne!(old, new);

        let e = result.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Conflict, "{write:?}: {e:?}");
        assert!(e.is_retryable(), "{write:?}");
        let sent: Vec<String> = mock
            .log()
            .entries()
            .into_iter()
            .filter(|entry| entry.method == Method::POST || entry.method == Method::DELETE)
            .map(|entry| entry.path)
            .collect();
        assert_eq!(sent.len(), 1, "{write:?}: {sent:?}");
        assert!(sent[0].contains(&old), "{write:?}: {sent:?}");
        assert!(!sent[0].contains(&new), "{write:?}: {sent:?}");
        // The zone created meanwhile is as it was.
        assert_eq!(control.txt_values(NAME), ["ours"], "{write:?}");
        // The repeat reads the new zone and works on it.
        match write {
            Write::Add => assert_eq!(add(&*client, "new").await.unwrap(), AddOutcome::Appended),
            Write::Remove => assert_eq!(
                remove(&*client, "ours").await.unwrap(),
                RemoveOutcome::RrsetDeleted
            ),
        }
    }
}

// ---- TXT records -------------------------------------------------------------------------------

/// A create sends the documented body: type, the name in Punycode without the dot, the value
/// as a quoted character string, and the configured TTL.
#[tokio::test]
async fn cloudflare_add_creates_record() {
    let (mock, client) = setup().await;
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    let posts = mock.log().matching(Some("POST"), RECORDS);
    assert_eq!(posts.len(), 1);
    assert_eq!(
        posts[0].body_json().unwrap(),
        serde_json::json!({"type": "TXT", "name": NAME, "content": "\"AAA\"", "ttl": 120})
    );
    assert_eq!(
        posts[0].header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    let record = &mock.control().records()[0];
    assert_eq!((record.content.as_str(), record.ttl), ("\"AAA\"", 120));
    // The zone identifier was looked up once and cached.
    add(&client, "BBB").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), ZONES), 1);
}

/// TTL policy (design section 3.6): the caller's TTL or the configured one for a new rrset; a
/// record added to an existing rrset takes the TTL of the set, and a set with an automatic
/// TTL gets an automatic one; the TTLs of other records are never changed.
#[tokio::test]
async fn cloudflare_ttl_policy() {
    let (mock, client) = setup().await;
    let control = mock.control();
    // A new rrset: the caller's TTL.
    client
        .add_txt_value(
            &zone(),
            &name(),
            &txt("AAA"),
            Some(RrsetTtl::from_secs(300).unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(control.records()[0].ttl, 300);
    // An existing rrset: the TTL asked for the new value is ignored.
    client
        .add_txt_value(
            &zone(),
            &name(),
            &txt("BBB"),
            Some(RrsetTtl::from_secs(900).unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(control.records()[1].ttl, 300);
    // The smallest TTL of the set is used.
    control.insert_record("example.org", NAME, "TXT", "\"low\"", 60);
    add(&client, "CCC").await.unwrap();
    assert_eq!(control.records()[3].ttl, 60);
    // A TTL outside the documented range is refused before any request.
    let before = mock.log().len();
    let e = client
        .add_txt_value(
            &zone(),
            &name(),
            &txt("DDD"),
            Some(RrsetTtl::from_secs(30).unwrap()),
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(mock.log().len(), before);

    // An automatic set (TTL 1) stays automatic, and so does a client configured for it.
    let other = dn("_acme-challenge.auto.example.org");
    control.insert_record(
        "example.org",
        "_acme-challenge.auto.example.org",
        "TXT",
        "\"x\"",
        1,
    );
    client
        .add_txt_value(&zone(), &other, &txt("AAA"), None)
        .await
        .unwrap();
    assert_eq!(
        control.records_of("_acme-challenge.auto.example.org", "TXT")[1].ttl,
        1
    );
    let mut config = settings(&mock);
    config.ttl = RrsetTtl::from_secs(1).unwrap();
    let auto = Cloudflare::new(config, credentials(TOKEN), &context()).unwrap();
    let fresh = dn("_acme-challenge.fresh.example.org");
    auto.add_txt_value(&zone(), &fresh, &txt("AAA"), None)
        .await
        .unwrap();
    assert_eq!(
        control.records_of("_acme-challenge.fresh.example.org", "TXT")[0].ttl,
        1
    );
    // The records created before kept theirs.
    assert_eq!(control.records()[2].ttl, 60);
}

/// The API's name filter is not trusted: records with other names and other types that an
/// answer carries are skipped.
#[tokio::test]
async fn cloudflare_exact_name_match_ignores_noisy_listing() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "TXT", "\"foreign\"", 120);
    let body = serde_json::json!({
        "success": true, "errors": [], "messages": [],
        "result": [
            {"id": "a1", "type": "TXT", "name": format!("x.{NAME}"), "content": "\"AAA\"", "ttl": 120},
            {"id": "a2", "type": "TXT", "name": "_acme-challenge.example.org.evil.net", "content": "\"AAA\"", "ttl": 120},
            {"id": "a3", "type": "CNAME", "name": NAME, "content": "AAA", "ttl": 120},
            {"id": "a4", "type": "TXT", "name": NAME.to_uppercase(), "content": "\"foreign\"", "ttl": 120},
        ],
        "result_info": {"page": 1, "per_page": 100, "count": 4, "total_count": 4, "total_pages": 1},
    });
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(200, body.to_string()));
    // Neighbors carrying our value do not make it "present", and the upper-case spelling of the
    // owner name is the same name.
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);
    assert_eq!(control.txt_values(NAME), ["foreign", "AAA"]);
}

/// TXT dialect: values come back quoted or unquoted and are compared as data; ours is written
/// as a quoted character string. A quoted value that is split into strings equals the whole.
#[tokio::test]
async fn cloudflare_txt_dialect() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "TXT", "\"AAA\"", 120);
    control.insert_record("example.org", NAME, "TXT", "BBB", 120);
    control.insert_record("example.org", NAME, "TXT", "\"CC\" \"CC\"", 120);
    for value in ["AAA", "BBB", "CCCC"] {
        assert_eq!(
            add(&client, value).await.unwrap(),
            AddOutcome::AlreadyPresent,
            "{value}"
        );
    }
    assert_eq!(writes(&mock), 0);
}

/// TXT content in each form that was tried against the live API on 2026-12-06 (the client's
/// `records.rs`, "TXT content"), as the API stored it: every form reads as the value the name
/// server served, at both levels, and a value the zone holds in any form is not written
/// again. The forms of 2026-12-08: unquoted content with backslash escapes reads as the name
/// servers served it, and content that is not a sequence of quoted strings as its text.
#[tokio::test]
async fn cloudflare_txt_content_reads_as_observed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let forms = [
        ("plain", "plain"),
        ("two words", "two words"),
        ("semi;colon", "semi;colon"),
        (r#""quoted plain""#, "quoted plain"),
        (r#""two words 2""#, "two words 2"),
        (r#""semi;colon2""#, "semi;colon2"),
        (r#""a\"b""#, "a\"b"),
        (r#""a\\b""#, "a\\b"),
        (r#"c"d"#, "c\"d"),
        (r#""caf\195\169""#, "caf\u{e9}"),
        ("th\u{e9}", "th\u{e9}"),
        (r#""part one" "part two""#, "part onepart two"),
        (r#""ABC""#, "ABC"),
    ];
    for (stored, _) in &forms {
        control.insert_record("example.org", NAME, "TXT", stored, 120);
    }
    let read = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records().len(), forms.len());
    for (stored, value) in &forms {
        let data = txt(value).to_data().unwrap();
        assert!(read.contains(&data), "{stored} is not read as {value:?}");
        assert_eq!(
            add(&client, value).await.unwrap(),
            AddOutcome::AlreadyPresent,
            "{stored}"
        );
    }
    // Written back as read: nothing to do.
    assert_eq!(
        client.set_rrset(&zone(), &read, Expect::Any).await.unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), 0);

    // Unquoted content with backslash escapes, and content that is not a sequence of quoted
    // strings, as the name servers served them on 2026-12-08.
    let odd_forms = [
        (r"a\b", "ab"),
        (r"a\\b", r"a\b"),
        (r#"a\"b"#, r#"a"b"#),
        (r"a\065", "aA"),
        (r"zw-end\", "zw-end"),
        (r"\bzw", "bzw"),
        (r#""open"#, r#""open"#),
        (r#""a" b"#, r#""a" b"#),
    ];
    for (stored, _) in &odd_forms {
        control.insert_record("example.org", REC, "TXT", stored, 120);
    }
    let odd = client
        .get_rrset(&zone(), &dn(REC), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    for (stored, value) in &odd_forms {
        let data = txt(value).to_data().unwrap();
        assert!(odd.contains(&data), "{stored} is not read as {value:?}");
    }
    assert!(odd.records().iter().all(RecordData::is_canonical));
    assert_eq!(
        client
            .remove_txt_value(&zone(), &dn(REC), &txt("aA"))
            .await
            .unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(writes(&mock), 1);
}

/// TXT values are written in one form at both levels, quoted character-strings with RFC 1035
/// escapes, which the API stores as sent: a repeat finds the value and writes nothing. Control
/// octets, octets that are not UTF-8 and text outside ASCII beyond 255 octets are written too
/// (observed on 2026-12-08), a zero octet too; an empty value, which the API refuses, is
/// refused before any write.
#[tokio::test]
async fn cloudflare_txt_values_are_written_quoted_with_escapes() {
    let (mock, client) = setup().await;
    let long = "z".repeat(300);
    let written = [
        ("plain", r#""plain""#.to_owned()),
        ("two words", r#""two words""#.to_owned()),
        (" spaces  kept ", r#"" spaces  kept ""#.to_owned()),
        ("semi;colon=1", r#""semi;colon=1""#.to_owned()),
        ("quo\"te", r#""quo\"te""#.to_owned()),
        ("back\\slash", r#""back\\slash""#.to_owned()),
        ("caf\u{e9}", r#""caf\195\169""#.to_owned()),
        (
            long.as_str(),
            format!("\"{}\" \"{}\"", "z".repeat(255), "z".repeat(45)),
        ),
    ];
    // The value level.
    for (value, content) in &written {
        assert!(add(&client, value).await.is_ok(), "{value}");
        assert!(
            contents(&mock, NAME, "TXT").contains(content),
            "{value} is not stored as {content}"
        );
        assert_eq!(
            add(&client, value).await.unwrap(),
            AddOutcome::AlreadyPresent,
            "{value}"
        );
    }
    assert_eq!(writes(&mock), written.len());
    // The record level: the same contents, and a set read back equal is unchanged.
    let set = RrSet::new(
        dn(REC),
        RecordType::TXT,
        None,
        written
            .iter()
            .map(|(value, _)| txt(value).to_data().unwrap()),
    )
    .unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let mut expected: Vec<String> = written.iter().map(|(_, c)| c.clone()).collect();
    expected.sort();
    assert_eq!(contents(&mock, REC, "TXT"), expected);
    let read = client
        .get_rrset(&zone(), &dn(REC), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert!(read.same_records(&set));
    assert_eq!(
        client.set_rrset(&zone(), &read, Expect::Any).await.unwrap(),
        SetOutcome::Unchanged
    );
    for (value, _) in &written {
        assert_ne!(
            remove(&client, value).await.unwrap(),
            RemoveOutcome::NotPresent,
            "{value}"
        );
    }

    // Observed on 2026-12-08, so sent: each is written and read back equal, at both levels.
    let mut high = "\u{e9}".repeat(100).into_bytes();
    high.extend(vec![b'z'; 100]);
    let observed: [(&str, Vec<u8>); 6] = [
        ("a zero octet", vec![b'a', 0, b'b']),
        ("a control octet", b"a\x01b".to_vec()),
        ("a tab", b"a\tb".to_vec()),
        ("DEL", vec![b'a', 0x7f]),
        ("octets that are not UTF-8", vec![b'a', 0x80, 0xff]),
        ("text outside ASCII in more than 255 octets", high),
    ];
    for (what, bytes) in &observed {
        let value = Txt::new(bytes.clone()).unwrap();
        let owner = dn("odd.example.org");
        assert!(
            client
                .add_txt_value(&zone(), &owner, &value, None)
                .await
                .is_ok(),
            "{what}"
        );
        let read = client
            .get_rrset(&zone(), &owner, RecordType::TXT)
            .await
            .unwrap()
            .unwrap();
        assert!(read.contains(&value.to_data().unwrap()), "{what}: {read:?}");
        assert_eq!(
            client
                .remove_txt_value(&zone(), &owner, &value)
                .await
                .unwrap(),
            RemoveOutcome::RrsetDeleted,
            "{what}"
        );
    }

    // Refused by the API: not sent.
    let before = (writes(&mock), record_writes(&mock));
    let refused: [(&str, Vec<u8>); 1] = [("empty", Vec::new())];
    for (what, bytes) in &refused {
        let value = Txt::new(bytes.clone()).unwrap();
        let e = client
            .add_txt_value(&zone(), &name(), &value, None)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{what}: {e:?}");
        let set = RrSet::new(dn(REC), RecordType::TXT, None, [value.to_data().unwrap()]).unwrap();
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{what}: {e:?}");
    }
    assert_eq!((writes(&mock), record_writes(&mock)), before);
}

/// What the API answers to a create of a record that exists is not documented. The client does
/// not guess from an error code: a refused create is followed by a new read, and our value
/// found there (created by another writer after the operation's read) is a retryable
/// `Conflict`. The create was sent once, nothing was written by us, and the operation's repeat
/// reads the record and converges. A refusal with the value absent stays the refusal.
#[tokio::test]
async fn cloudflare_duplicate_create_is_conflict() {
    let (mock, client) = setup().await;
    let control = mock.control();
    // Another writer creates the same value between our read and our create.
    let hook = control.clone();
    mock.faults().push(Fault::on("POST", RECORDS).run(move || {
        hook.insert_record("example.org", NAME, "TXT", "\"AAA\"", 120);
    }));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(mock.log().count(Some("POST"), RECORDS), 1);
    assert_eq!(
        mock.log().count(Some("GET"), RECORDS),
        2,
        "the refusal is read after"
    );
    assert_eq!(control.txt_values(NAME), ["AAA"]);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(mock.log().count(Some("POST"), RECORDS), 1);

    // The same refusal while the value is not there is the provider's refusal, as it said it.
    mock.faults().push(Fault::on("POST", RECORDS).respond(
        400,
        r#"{"success":false,"errors":[{"code":81058,"message":"An identical record already exists."}],"messages":[],"result":null}"#,
    ));
    let e = add(&client, "BBB").await.unwrap_err();
    match &e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(*status, Some(400));
            assert_eq!(
                detail.as_str(),
                "81058: An identical record already exists."
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(control.txt_values(NAME), ["AAA"]);
}

/// A 2xx answer whose envelope says `success: false` is a refusal, for a read and for a write.
#[tokio::test]
async fn cloudflare_success_false_is_rejected() {
    let (mock, client) = setup().await;
    let body = r#"{"success":false,"errors":[{"code":1001,"message":"nope"}],"messages":[],"result":null}"#;
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(200, body));
    let e = add(&client, "AAA").await.unwrap_err();
    match &e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(*status, Some(200));
            assert_eq!(detail.as_str(), "1001: nope");
        }
        other => panic!("{other:?}"),
    }
    mock.faults()
        .push(Fault::on("POST", RECORDS).respond(200, body));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(mock.control().records().is_empty());
}

/// A 2xx answer to a write that is not the envelope with `success: true` (an empty object, the
/// envelope without `success`, a page that is not JSON) is not taken as done: the create, the
/// update and the delete each end with `Error::Protocol` that may have been applied, after
/// their one request, and the create is not followed by the new read of a refusal. Such an
/// answer was never observed; the schema makes `success` required.
#[tokio::test]
async fn cloudflare_write_answered_without_the_success_flag_is_an_unknown_outcome() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let new = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    let retuned = rrset(REC, RecordType::A, Some(600), &["192.0.2.1"]);
    let unknown = |e: &Error, what: &str| {
        assert_eq!(e.kind(), ErrorKind::Protocol, "{what}: {e:?}");
        assert!(e.maybe_applied(), "{what}: {e:?}");
    };
    for body in [
        "{}",
        r#"{"errors":[],"messages":[],"result":{"id":"x"}}"#,
        "<html><body>OK</body></html>",
    ] {
        let gets = mock.log().count(Some("GET"), RECORDS);
        mock.faults()
            .push(Fault::on("POST", RECORDS).respond(200, body));
        let e = client
            .set_rrset(&zone(), &new, Expect::Any)
            .await
            .unwrap_err();
        unknown(&e, body);
        assert_eq!(mock.log().count(Some("POST"), RECORDS), 1, "{body}");
        assert_eq!(
            mock.log().count(Some("GET"), RECORDS),
            gets + 1,
            "{body}: no new read after the create"
        );
        assert!(control.records().is_empty(), "{body}");
        client.set_rrset(&zone(), &new, Expect::Any).await.unwrap();

        mock.faults()
            .push(Fault::on("PATCH", RECORD).respond(200, body));
        let e = client
            .set_rrset(&zone(), &retuned, Expect::Any)
            .await
            .unwrap_err();
        unknown(&e, body);
        assert_eq!(mock.log().count(Some("PATCH"), RECORD), 1, "{body}");
        assert_eq!(control.records()[0].ttl, 120, "{body}");

        mock.faults()
            .push(Fault::on("DELETE", RECORD).respond(200, body));
        let e = client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        unknown(&e, body);
        assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1, "{body}");
        assert_eq!(control.records().len(), 1, "{body}");

        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap();
        assert!(control.records().is_empty(), "{body}");
        mock.log().clear();
    }
}

/// A refusal carries the `code` of the first entry of `errors`, in decimal, whether the status
/// is 4xx or 2xx with `success: false`; the kind does not change.
#[tokio::test]
async fn cloudflare_refusal_carries_the_provider_code() {
    let (mock, client) = setup().await;
    let body = r#"{"success":false,"errors":[{"code":81058,"message":"An identical record already exists."}],"messages":[],"result":null}"#;
    for status in [400, 200] {
        mock.faults()
            .push(Fault::on("POST", RECORDS).respond(status, body));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{status}: {e:?}");
        assert_eq!(e.provider_code().map(|c| c.as_str()), Some("81058"));
    }
    mock.faults().push(Fault::on("GET", ZONES).respond(
        400,
        r#"{"success":false,"errors":[],"messages":[],"result":null}"#,
    ));
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code(), None);
}

/// A code that echoes the token is not carried, and the token appears nowhere in the error. The
/// codes are numbers, so the token is numeric here.
#[tokio::test]
async fn cloudflare_provider_code_never_carries_a_credential() {
    let token = "4455667788";
    let mock = CloudflareMock::start(Seed {
        token: token.into(),
        ..Seed::standard()
    })
    .await;
    let client = client_with(&mock, token, &context());
    let body = format!(
        r#"{{"success":false,"errors":[{{"code":{token},"message":"refused"}}],"result":null}}"#
    );
    mock.faults()
        .push(Fault::on("POST", RECORDS).respond(400, body));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code(), None);
    let text = format!("{e} | {e:?}");
    assert!(!text.contains(token), "{text}");
}

/// Records are listed page by page, and the value is found on any page.
#[tokio::test]
async fn cloudflare_record_listing_reads_every_page() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_page_cap(1);
    control.insert_record("example.org", NAME, "TXT", "\"foreign-1\"", 120);
    control.insert_record("example.org", NAME, "TXT", "\"foreign-2\"", 120);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent,
        "the value is on page 3"
    );
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.txt_values(NAME), ["foreign-1", "foreign-2"]);
    let gets = mock.log().matching(Some("GET"), RECORDS);
    assert!(
        gets.iter()
            .any(|r| r.query.as_deref().is_some_and(|q| q.contains("page=3")))
    );
}

/// A listing that is not complete is `Protocol`, never a shorter list, and nothing is written
/// after it: an empty page before the last, a page without the result list, a listing without
/// its page count, an answer that is not the envelope.
#[tokio::test]
async fn cloudflare_truncated_listing_is_protocol() {
    let (mock, client) = setup().await;
    mock.control()
        .insert_record("example.org", NAME, "TXT", "\"foreign\"", 120);
    let info = |pages: u32| serde_json::json!({"page": 1, "per_page": 100, "count": 0, "total_count": 3, "total_pages": pages});
    let bodies = [
        serde_json::json!({"success": true, "errors": [], "messages": [], "result": [], "result_info": info(2)}),
        serde_json::json!({"success": true, "errors": [], "messages": [], "result_info": info(1)}),
        serde_json::json!({"success": true, "errors": [], "messages": [], "result": null, "result_info": info(1)}),
        serde_json::json!({"success": true, "errors": [], "messages": [], "result": []}),
        serde_json::json!({"success": true, "errors": [], "messages": [], "result": [
            {"id": "a1", "type": "TXT", "name": NAME, "content": "\"x\"", "ttl": 120}
        ], "result_info": info(0)}),
        serde_json::json!({"unexpected": true}),
    ];
    for body in bodies {
        for write in [Write::Add, Write::Remove] {
            mock.faults()
                .push(Fault::on("GET", RECORDS).respond(200, body.to_string()));
            let e = match write {
                Write::Add => add(&client, "AAA").await.unwrap_err(),
                Write::Remove => remove(&client, "foreign").await.unwrap_err(),
            };
            assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
            assert_eq!(writes(&mock), 0, "{body}");
        }
    }
    // The same for the zone listing.
    mock.faults().push(Fault::on("GET", ZONES).respond(
        200,
        r#"{"success":true,"errors":[],"messages":[],"result":[],"result_info":{"total_pages":2}}"#,
    ));
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    // Page 2 of 2 is empty after a non-empty page 1: the listing ended early.
    mock.control().set_page_cap(5);
    for i in 0..5 {
        mock.control().insert_zone(&format!("z{i}.example.net"));
    }
    mock.faults().push(Fault::on("GET", ZONES).skip(1).respond(
        200,
        r#"{"success":true,"errors":[],"messages":[],"result":[],"result_info":{"total_pages":3}}"#,
    ));
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

/// An identifier the API returns that cannot go into a URL path is `Protocol`, and nothing is
/// requested with it.
#[tokio::test]
async fn cloudflare_unsafe_identifiers_are_protocol() {
    let (mock, client) = setup().await;
    let record = |id: &str| {
        serde_json::json!({
            "success": true, "errors": [], "messages": [],
            "result": [{"id": id, "type": "TXT", "name": NAME, "content": "\"AAA\"", "ttl": 120}],
            "result_info": {"page": 1, "per_page": 100, "count": 1, "total_count": 1, "total_pages": 1},
        })
    };
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(200, record("../../zones").to_string()));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(mock.log().count(Some("DELETE"), "/*"), 0);
    assert_eq!(writes(&mock), 0);
    mock.faults().push(Fault::on("GET", ZONES).respond(
        200,
        serde_json::json!({
            "success": true, "errors": [], "messages": [],
            "result": [{"id": "a/b", "name": "example.org", "status": "active"}],
            "result_info": {"page": 1, "per_page": 50, "count": 1, "total_count": 1, "total_pages": 1},
        })
        .to_string(),
    ));
    let fresh = client_with(&mock, TOKEN, &context());
    let e = fresh
        .add_txt_value(&zone(), &name(), &txt("A"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

// ---- Zones -------------------------------------------------------------------------------------

#[tokio::test]
async fn cloudflare_zone_not_found() {
    let (mock, client) = setup().await;
    let other = dn("example.net");
    let e = client
        .add_txt_value(&other, &dn("x.example.net"), &txt("A"), None)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    let e = client
        .remove_txt_value(&other, &dn("x.example.net"), &txt("A"))
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    assert_eq!(writes(&mock), 0);
    // A zone whose name merely contains the asked one is not the zone.
    mock.control().insert_zone("badexample.org");
    mock.control().insert_zone("example.org.evil.net");
    let e = client
        .add_txt_value(&dn("xample.org"), &dn("x.xample.org"), &txt("A"), None)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
}

/// The zone lookup takes only a zone whose name equals the asked one, whatever the API's name
/// filter lets through, and of two zones with that name the active one.
#[tokio::test]
async fn cloudflare_zone_lookup_matches_exactly_and_prefers_active() {
    let (mock, client) = setup().await;
    let real = mock.control().zone_id("example.org");
    let body = serde_json::json!({
        "success": true, "errors": [], "messages": [],
        "result": [
            {"id": "0000000000000000000000000000bad1", "name": "badexample.org", "status": "active"},
            {"id": "0000000000000000000000000000bad2", "name": "example.org.evil.net", "status": "active"},
            {"id": "0000000000000000000000000000bad3", "name": "example.org", "status": "pending"},
            {"id": real, "name": "EXAMPLE.org", "status": "active"},
        ],
        "result_info": {"page": 1, "per_page": 50, "count": 4, "total_count": 4, "total_pages": 1},
    });
    mock.faults()
        .push(Fault::on("GET", ZONES).respond(200, body.to_string()));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    for entry in mock.log().entries() {
        assert!(!entry.path.contains("bad"), "{}", entry.path);
    }
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
}

/// Two active zones of one name with different identifiers in the token's listing: the client
/// never takes the first. Every operation on the name is `Config` with a text that says so and
/// nothing is written to either zone; `check` reports the zone as not found with the same
/// reason; `list_zones` lists the name once and caches no identifier for it.
#[tokio::test]
async fn cloudflare_several_active_zones_with_one_name_are_a_config_error() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let first = control.zone_id("example.org");
    let second = control.insert_zone("example.org");
    assert_ne!(first, second);
    let ambiguous = |e: Error| {
        assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
        assert!(
            e.to_string()
                .contains("more than one active zone of this name"),
            "{e}"
        );
    };
    ambiguous(add(&client, "AAA").await.unwrap_err());
    ambiguous(remove(&client, "AAA").await.unwrap_err());
    ambiguous(client.list_rrsets(&zone()).await.unwrap_err());
    ambiguous(
        client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap_err(),
    );
    let set = rrset(NAME, RecordType::TXT, None, &["\"v\""]);
    ambiguous(
        client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err(),
    );
    ambiguous(
        client
            .delete_rrset(&zone(), &name(), RecordType::TXT, Expect::Any)
            .await
            .unwrap_err(),
    );
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.credentials_verified);
    assert!(!report.zones[0].found);
    let detail = report.zones[0].detail.as_ref().unwrap();
    assert!(
        detail.as_str().contains("more than one active zone"),
        "{detail}"
    );
    let listed = client.list_zones().await.unwrap();
    assert_eq!(listed.iter().filter(|z| z.name == zone()).count(), 1);
    // The listing cached nothing for the name: the next operation looks it up and refuses.
    ambiguous(add(&client, "AAA").await.unwrap_err());
    assert_eq!(writes(&mock), 0);
    assert_eq!(record_writes(&mock), 0);
    // No request went to a path of either zone.
    for entry in mock.log().entries() {
        assert!(!entry.path.contains(&first), "{}", entry.path);
        assert!(!entry.path.contains(&second), "{}", entry.path);
    }
}

/// Two listed entries of one name with the same identifier are one zone, not two.
#[tokio::test]
async fn cloudflare_a_zone_listed_twice_is_one_zone() {
    let (mock, client) = setup().await;
    let real = mock.control().zone_id("example.org");
    let body = serde_json::json!({
        "success": true, "errors": [], "messages": [],
        "result": [
            {"id": real, "name": "example.org", "status": "active"},
            {"id": real, "name": "example.org", "status": "active"},
        ],
        "result_info": {"page": 1, "per_page": 50, "count": 2, "total_count": 2, "total_pages": 1},
    });
    mock.faults()
        .push(Fault::on("GET", ZONES).respond(200, body.to_string()));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

/// The status of a stale zone identifier is not documented. A read refused under a cached
/// identifier (here `400` and `403`) makes the client look the zone up again and repeat the
/// read once; under a freshly looked-up identifier the refusal is the error, and nothing is
/// written in either case.
#[tokio::test]
async fn cloudflare_refused_read_under_cached_zone_id_looks_up_again() {
    let (mock, client) = setup().await;
    let refusal = r#"{"success":false,"errors":[{"code":7003,"message":"No route for the URI"}],"messages":[],"result":null}"#;
    let lookups = || mock.log().count(Some("GET"), ZONES);
    let reads = || mock.log().count(Some("GET"), RECORDS);
    add(&client, "v1").await.unwrap();
    assert_eq!(lookups(), 1);
    for status in [400, 403] {
        mock.faults()
            .push(Fault::on("GET", RECORDS).respond(status, refusal));
        assert_eq!(
            add(&client, "v1").await.unwrap(),
            AddOutcome::AlreadyPresent,
            "{status}"
        );
    }
    assert_eq!(lookups(), 3);
    assert_eq!(reads(), 5);

    let fresh = client_with(&mock, TOKEN, &context());
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(400, refusal));
    let e = add(&fresh, "v2").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!((lookups(), reads()), (4, 6));
    assert_eq!(writes(&mock), 1);
}

/// What follows a `403` with code 10000, the answer observed against the live API on
/// 2026-12-06 for a records call under the identifier of a deleted zone, which a token
/// without the permission gets too. Under a cached identifier the zone is looked up by name
/// once: no zone is `ZoneNotFound`; the same identifier again and the refusal stands as
/// `Forbidden`. A refused write is not repeated. In no case is the client left with an
/// identifier it cannot use: the next operation works when the zone does.
#[tokio::test]
async fn cloudflare_forbidden_under_a_cached_zone_id() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let refusal = r#"{"success":false,"errors":[{"code":10000,"message":"Authentication error"}],"messages":[],"result":null}"#;
    let lookups = || mock.log().count(Some("GET"), ZONES);
    let reads = || mock.log().count(Some("GET"), RECORDS);
    add(&client, "v1").await.unwrap();
    assert_eq!((lookups(), reads(), writes(&mock)), (1, 1, 1));

    // The zone was deleted: its identifier is refused, and the name is not found.
    control.remove_zone("example.org");
    let e = add(&client, "v2").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");
    assert_eq!((lookups(), reads(), writes(&mock)), (2, 2, 1));
    let e = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");
    assert_eq!((lookups(), reads()), (3, 2));
    // Created again, it is found under its new identifier.
    control.insert_zone("example.org");
    assert_eq!(add(&client, "v2").await.unwrap(), AddOutcome::Created);
    assert_eq!((lookups(), reads(), writes(&mock)), (4, 3, 2));

    // The token lost its grant: the read is refused under the cached identifier and under
    // the one looked up again, which is the same.
    mock.faults()
        .push(Fault::on("GET", RECORDS).times(2).respond(403, refusal));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    assert_eq!((lookups(), reads(), writes(&mock)), (5, 5, 2));
    assert_eq!(add(&client, "v3").await.unwrap(), AddOutcome::Appended);
    assert_eq!((lookups(), reads(), writes(&mock)), (5, 6, 3));

    // A token that may read and not write: the write is refused once, the zone still has
    // its identifier, and the refusal stands at both levels.
    mock.faults()
        .push(Fault::on("POST", RECORDS).respond(403, refusal));
    let e = add(&client, "v4").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    assert!(!e.maybe_applied());
    assert_eq!((lookups(), reads()), (6, 7));
    assert_eq!(mock.log().count(Some("POST"), RECORDS), 4);
    mock.faults()
        .push(Fault::on("DELETE", RECORD).respond(403, refusal));
    let e = client
        .delete_rrset(&zone(), &name(), RecordType::TXT, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    assert_eq!(lookups(), 7);
    assert_eq!(control.txt_values(NAME), ["v2", "v3"]);
    assert_eq!(remove(&client, "v2").await.unwrap(), RemoveOutcome::Removed);
}

/// The rate limit as observed against the live API on 2026-12-06: `429` with
/// `retry-after: 300`, the two `ratelimit` headers and an empty body. The wait is longer than
/// the transport sleeps inside a call, so the call ends at once, after one request, with
/// `RateLimited` and the wait for the application.
#[tokio::test]
async fn cloudflare_rate_limit_as_observed() {
    let (mock, client) = setup().await;
    let limited = || {
        Fault::on("GET", RECORDS)
            .header("retry-after", "300")
            .header("ratelimit", r#""default";r=0;t=300"#)
            .header("ratelimit-policy", r#""default";q=1200;w=300"#)
            .respond(429, "")
    };
    let started = std::time::Instant::now();
    mock.faults().push(limited());
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), Some(Duration::from_secs(300)));
    assert!(!e.maybe_applied());
    mock.faults().push(limited());
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), Some(Duration::from_secs(300)));
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 2);
    assert_eq!(writes(&mock), 0);
    assert!(started.elapsed() < Duration::from_secs(10));
}

/// A zone that is not active is reported as unusable and writes to it are refused.
#[tokio::test]
async fn cloudflare_zone_not_active() {
    let (mock, client) = setup().await;
    mock.control().set_zone_status("example.org", "pending");
    let report = client.check(&[zone()]).await.unwrap();
    assert!(!report.zones[0].found);
    assert!(report.zones[0].detail.is_some());
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(writes(&mock), 0);
    assert!(client.list_zones().await.unwrap().is_empty());
}

/// A zone whose identifier is cached and that is no longer active is left out of `list_zones`,
/// which also drops the identifier: the operation after it is refused before any write, where
/// it would have gone on with the cached identifier.
#[tokio::test]
async fn cloudflare_list_zones_forgets_a_zone_no_longer_active() {
    let (mock, client) = setup().await;
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    let written = record_writes(&mock);
    mock.control().set_zone_status("example.org", "pending");
    assert!(client.list_zones().await.unwrap().is_empty());
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(record_writes(&mock), written);
}

/// `check` exercises the credentials on every call, with or without zones, and reports each
/// zone in the order given.
#[tokio::test]
async fn cloudflare_check_reports_zones() {
    let (mock, client) = setup().await;
    let report = client.check(&[]).await.unwrap();
    assert!(report.credentials_verified);
    assert!(report.zones.is_empty());
    assert_eq!(mock.log().count(Some("GET"), ZONES), 1);
    let report = client.check(&[zone()]).await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), ZONES), 3);
    assert!(report.credentials_verified);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.credentials_verified);
    assert_eq!(
        mock.log().count(Some("GET"), ZONES),
        5,
        "every call is a request"
    );

    let report = client.check(&[dn("example.net"), zone()]).await.unwrap();
    assert_eq!(report.zones.len(), 2);
    assert_eq!(report.zones[0].zone, dn("example.net"));
    assert!(!report.zones[0].found && report.zones[0].detail.is_none());
    assert!(report.zones[1].found);

    // A zone recreated since the last check is found under its new identifier.
    mock.control().recreate_zone("example.org");
    assert!(client.check(&[zone()]).await.unwrap().zones[0].found);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);

    // Wrong credentials are refused by the very first request, also with no zone asked for.
    let wrong = client_with(&mock, "wrong-token", &context());
    for zones in [vec![], vec![zone()]] {
        let e = wrong.check(&zones).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    }
    // A token that stops working is noticed: a static token has no cache that could hide it.
    mock.faults().push(Fault::on("GET", ZONES).status(401));
    let e = client.check(&[]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
}

/// Every active zone the token sees, all pages, sorted and unique; inactive ones are left out.
#[tokio::test]
async fn cloudflare_list_zones_all_pages() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_page_cap(5);
    for i in 0..12 {
        control.insert_zone(&format!("zone{i:02}.example.net"));
    }
    control.set_zone_status("zone03.example.net", "pending");
    let zones = client.list_zones().await.unwrap();
    assert_eq!(zones.len(), 12, "{zones:?}");
    assert!(zones.iter().any(|z| z.name == zone()));
    assert!(!zones.iter().any(|z| z.name == dn("zone03.example.net")));
    assert!(zones.windows(2).all(|w| w[0].name < w[1].name));
    assert_eq!(mock.log().count(Some("GET"), ZONES), 3);
    // The identifiers of the listing are cached: a write needs no lookup.
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), ZONES), 3);
    let wrong = client_with(&mock, "wrong", &context());
    assert_eq!(
        wrong.list_zones().await.unwrap_err().kind(),
        ErrorKind::Auth
    );
}

/// Names with non-ASCII labels are sent in Punycode, as the API documents.
#[tokio::test]
async fn cloudflare_internationalized_names_are_sent_in_punycode() {
    let mock = CloudflareMock::start(Seed {
        token: TOKEN.into(),
        zones: vec!["xn--e1afmkfd.example".into()],
    })
    .await;
    let client = client_with(&mock, TOKEN, &context());
    let zone = dn("пример.example");
    let name = dn("_acme-challenge.пример.example");
    assert_eq!(
        client
            .add_txt_value(&zone, &name, &txt("AAA"), None)
            .await
            .unwrap(),
        AddOutcome::Created
    );
    let posts = mock.log().matching(Some("POST"), RECORDS);
    assert_eq!(
        posts[0].body_json().unwrap()["name"],
        "_acme-challenge.xn--e1afmkfd.example"
    );
    assert_eq!(
        client
            .remove_txt_value(&zone, &name, &txt("AAA"))
            .await
            .unwrap(),
        RemoveOutcome::RrsetDeleted
    );
}

// ---- Transport ---------------------------------------------------------------------------------

/// A short `Retry-After` on a read is waited out; a long one is `RateLimited` with the wait.
#[tokio::test]
async fn cloudflare_rate_limit() {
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
async fn cloudflare_server_errors_are_retried_then_transient() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("GET", RECORDS).status(500));
    add(&client, "AAA").await.unwrap();
    mock.faults()
        .push(Fault::on("GET", RECORDS).times(3).status(503));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 5);
}

/// 401 and 403 are `Auth` and `Forbidden`; a refusal of the 4xx class is `Rejected` with the
/// status and the provider's `code: message`; any other status is `Protocol`.
#[tokio::test]
async fn cloudflare_status_mapping() {
    let (mock, client) = setup().await;
    let envelope = |code: i64, message: &str| {
        serde_json::json!({"success": false, "errors": [{"code": code, "message": message}],
            "messages": [], "result": null})
        .to_string()
    };
    mock.faults()
        .push(Fault::on("GET", ZONES).respond(401, envelope(10000, "Authentication error")));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert!(e.to_string().contains("10000: Authentication error"), "{e}");
    mock.faults()
        .push(Fault::on("GET", ZONES).respond(403, envelope(9109, "Unauthorized")));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    mock.faults().push(
        Fault::on("POST", RECORDS).respond(400, envelope(9005, "Content for A record is invalid")),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    match e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(status, Some(400));
            assert_eq!(detail.as_str(), "9005: Content for A record is invalid");
        }
        other => panic!("{other:?}"),
    }
    mock.faults()
        .push(Fault::on("POST", RECORDS).respond(409, envelope(1, "conflict")));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(302, ""));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(mock.control().records().is_empty());
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn cloudflare_from_json_builds_the_client() {
    let mock = CloudflareMock::start(Seed::standard()).await;
    let ctx = context();
    let client = AnyProvider::from_json(
        ProviderId::Cloudflare,
        &settings_json(&mock),
        &SecretString::from(format!("{{\"api_token\": \"{TOKEN}\", \"other\": 1}}")),
        &ctx,
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::Cloudflare);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found);
    assert_eq!(
        client
            .add_txt_value(&zone(), &name(), &txt("AAA"), None)
            .await
            .unwrap(),
        AddOutcome::Created
    );
    // An empty settings object is the defaults: the public API, refused by the test context.
    let e = AnyProvider::from_json(
        ProviderId::Cloudflare,
        "{}",
        &SecretString::from(format!("{{\"api_token\": \"{TOKEN}\"}}")),
        &ctx,
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config);
    assert!(e.to_string().contains("base_url"), "{e}");
    // A token with surrounding whitespace is used trimmed.
    let spaced = AnyProvider::from_json(
        ProviderId::Cloudflare,
        &settings_json(&mock),
        &SecretString::from(format!("{{\"api_token\": \"  {TOKEN}\\n\"}}")),
        &ctx,
    )
    .unwrap();
    assert!(spaced.check(&[]).await.unwrap().credentials_verified);
}

/// Configuration errors are `Config`, name the key and never repeat a value.
#[test]
fn cloudflare_config_errors_name_no_value() {
    let ctx = context();
    let canary = "cfg-canary-91d2";
    let base = || serde_json::json!({"base_url": "http://127.0.0.1:1/client/v4"});
    let with = |key: &str, value: serde_json::Value| {
        let mut settings = base();
        settings[key] = value;
        settings
    };
    let token = serde_json::json!({"api_token": "tok"}).to_string();
    let cases = [
        (with("ttl", serde_json::json!(30)), token.clone(), "ttl"),
        (with("ttl", serde_json::json!(0)), token.clone(), "ttl"),
        (with("ttl", serde_json::json!(86401)), token.clone(), "ttl"),
        (
            with(
                "base_url",
                serde_json::json!(format!("https://u:{canary}@api.example.org")),
            ),
            token.clone(),
            "base_url",
        ),
        (
            with(
                "base_url",
                serde_json::json!(format!("http://api.example.org/?{canary}")),
            ),
            token.clone(),
            "base_url",
        ),
        (
            with(canary, serde_json::json!(canary)),
            token.clone(),
            "unknown keys",
        ),
        (
            base(),
            serde_json::json!({"api_token": 5, canary: canary}).to_string(),
            "api_token",
        ),
        (
            base(),
            serde_json::json!({"password": canary}).to_string(),
            "api_token",
        ),
        (
            base(),
            serde_json::json!({"api_token": ""}).to_string(),
            "api_token",
        ),
        (
            base(),
            serde_json::json!({"api_token": " \t"}).to_string(),
            "api_token",
        ),
        (
            base(),
            serde_json::json!({"api_token": format!("{canary}\nx")}).to_string(),
            "api_token",
        ),
    ];
    for (settings, credentials, key) in cases {
        let e = AnyProvider::from_json(
            ProviderId::Cloudflare,
            &settings.to_string(),
            &SecretString::from(credentials),
            &ctx,
        )
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config, "{key}: {e:?}");
        let text = format!("{e} | {e:?}");
        if key != "unknown keys" {
            assert!(text.contains(key), "{key}: {text}");
        }
        assert!(!text.contains(canary), "{key}: {text}");
    }
    // The automatic TTL and the documented bounds are accepted.
    for ttl in [1, 60, 120, 86_400] {
        AnyProvider::from_json(
            ProviderId::Cloudflare,
            &with("ttl", serde_json::json!(ttl)).to_string(),
            &SecretString::from(token.clone()),
            &ctx,
        )
        .unwrap_or_else(|e| panic!("ttl {ttl}: {e:?}"));
    }
}

/// Every key of the metadata is a key of the settings or of the credentials, and the other way
/// round; the defaults of the metadata are those of the settings type.
#[test]
fn cloudflare_config_keys_match_metadata() {
    let meta = ProviderId::Cloudflare.meta();
    let defaults = serde_json::to_value(CloudflareConfig::default()).unwrap();
    let mut settings_keys: Vec<&str> = defaults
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
        let value = &defaults[field.key];
        let text = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        assert_eq!(Some(text.as_str()), field.default, "{}", field.key);
    }
}

/// The capabilities say what the client does: every operation, the record-level type list,
/// one record per value, a replacement in several requests after a read.
#[test]
fn cloudflare_capabilities_match_the_client() {
    use zonewright::{Operation, Preconditions, TtlSupport, TypeSet, ValueGuarantee};
    let caps = &ProviderId::Cloudflare.meta().capabilities;
    for op in [
        Operation::Check,
        Operation::ListZones,
        Operation::AddTxtValue,
        Operation::RemoveTxtValue,
        Operation::ListRrsets,
        Operation::GetRrset,
        Operation::SetRrset,
        Operation::DeleteRrset,
    ] {
        assert!(caps.supports(op), "{op}");
    }
    assert_eq!(
        caps.record_types,
        TypeSet::Listed(&[
            RecordType::A,
            RecordType::AAAA,
            RecordType::CAA,
            RecordType::CNAME,
            RecordType::DS,
            RecordType::HTTPS,
            RecordType::MX,
            RecordType::NS,
            RecordType::PTR,
            RecordType::SRV,
            RecordType::SSHFP,
            RecordType::SVCB,
            RecordType::TLSA,
            RecordType::TXT,
        ])
    );
    assert!(caps.read_only_types.is_empty());
    assert_eq!(caps.preconditions, Preconditions::ReadThenWrite);
    assert!(!caps.atomic_rrset_write);
    assert_eq!(
        caps.ttl,
        TtlSupport::PerRecord {
            min: 60,
            max: 86_400
        }
    );
    assert_eq!(caps.provider_default_ttl, ProviderDefaultTtl::Requestable);
    assert_eq!(caps.txt_values, ValueGuarantee::PerValue);
    assert!(!caps.txt_plain_only);
}

// ---- Record level ------------------------------------------------------------------------------

/// Every type in the record-level list goes through set, get and list with canonical equality
/// (an IDN name, a wildcard, the apex, a long TXT value and multi-value sets included), is
/// written in the documented fields, is `Unchanged` on a repeat without a write, and is deleted
/// under an exact expectation.
#[tokio::test]
async fn cloudflare_record_round_trips() {
    let (mock, client) = setup().await;
    let long = format!("{} end", "k".repeat(300));
    let long_txt = Txt::new(long.as_bytes()).unwrap().to_data().unwrap();
    let tlsa = format!("3 1 1 {}", "0a1b".repeat(16));
    let cases: Vec<(&str, RecordType, Vec<String>)> = vec![
        (
            REC,
            RecordType::A,
            vec!["192.0.2.1".into(), "192.0.2.2".into()],
        ),
        ("*.example.org", RecordType::A, vec!["192.0.2.3".into()]),
        (
            "пример.example.org",
            RecordType::A,
            vec!["192.0.2.4".into()],
        ),
        (
            REC,
            RecordType::AAAA,
            vec!["2001:db8::1".into(), "2001:db8::2:1".into()],
        ),
        (
            "example.org",
            RecordType::CAA,
            vec![
                "0 issue \"ca.example.net\"".into(),
                "128 iodef \"mailto:ops@example.org\"".into(),
            ],
        ),
        (
            "cname.example.org",
            RecordType::CNAME,
            vec!["target.xn--e1afmkfd.example.".into()],
        ),
        (
            "example.org",
            RecordType::MX,
            vec!["10 mail.example.org.".into(), "20 mx2.example.net.".into()],
        ),
        (
            "sub.example.org",
            RecordType::NS,
            vec!["ns1.example.net.".into(), "ns2.example.net.".into()],
        ),
        (
            "ptr.example.org",
            RecordType::PTR,
            vec!["host.example.net.".into()],
        ),
        (
            "_sip._tcp.example.org",
            RecordType::SRV,
            vec![
                "10 20 5060 sip.example.org.".into(),
                "0 0 5061 sip2.example.org.".into(),
            ],
        ),
        (
            "_443._tcp.example.org",
            RecordType::TLSA,
            vec![tlsa.clone()],
        ),
        (
            REC,
            RecordType::TXT,
            vec!["\"v=spf1 mx -all\"".into(), long_txt.as_str().to_owned()],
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
            "{rtype}"
        );
        let read = client
            .get_rrset(&zone(), &dn(name), *rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, wanted, "{rtype}");
        assert!(read.records().iter().all(RecordData::is_canonical));
        let before = record_writes(&mock);
        assert_eq!(
            client
                .set_rrset(&zone(), &wanted, Expect::Matches(&read))
                .await
                .unwrap(),
            SetOutcome::Unchanged,
            "{rtype}"
        );
        assert_eq!(
            record_writes(&mock),
            before,
            "{rtype}: an unchanged set wrote"
        );
    }

    // The documented fields: names without the trailing dot, in Punycode; MX `priority`; the
    // structured types in `data`; TXT as quoted strings of at most 255 bytes.
    let posts: Vec<serde_json::Value> = mock
        .log()
        .matching(Some("POST"), RECORDS)
        .iter()
        .map(|r| r.body_json().unwrap())
        .collect();
    let body = |rtype: &str, name: &str| -> serde_json::Value {
        posts
            .iter()
            .find(|b| b["type"] == rtype && b["name"] == name)
            .unwrap_or_else(|| panic!("no create of {rtype} {name}"))
            .clone()
    };
    assert_eq!(
        body("A", "xn--e1afmkfd.example.org"),
        serde_json::json!({"type": "A", "name": "xn--e1afmkfd.example.org",
            "content": "192.0.2.4", "ttl": 300})
    );
    assert_eq!(body("A", "*.example.org")["content"], "192.0.2.3");
    assert_eq!(
        body("CNAME", "cname.example.org")["content"],
        "target.xn--e1afmkfd.example"
    );
    assert_eq!(
        body("PTR", "ptr.example.org")["content"],
        "host.example.net"
    );
    let mx: Vec<_> = posts
        .iter()
        .filter(|b| b["type"] == "MX")
        .map(|b| (b["content"].clone(), b["priority"].clone()))
        .collect();
    assert!(mx.contains(&(serde_json::json!("mail.example.org"), serde_json::json!(10))));
    let srv = posts
        .iter()
        .find(|b| b["type"] == "SRV" && b["data"]["port"] == 5060)
        .unwrap();
    assert_eq!(
        srv["data"],
        serde_json::json!({"priority": 10, "weight": 20, "port": 5060,
            "target": "sip.example.org"})
    );
    assert!(srv.get("content").is_none());
    let caa = posts
        .iter()
        .find(|b| b["type"] == "CAA" && b["data"]["tag"] == "iodef")
        .unwrap();
    assert_eq!(
        caa["data"],
        serde_json::json!({"flags": 128, "tag": "iodef", "value": "mailto:ops@example.org"})
    );
    assert_eq!(
        body("TLSA", "_443._tcp.example.org")["data"],
        serde_json::json!({"usage": 3, "selector": 1, "matching_type": 1,
            "certificate": "0a1b".repeat(16)})
    );
    let long_body = posts
        .iter()
        .find(|b| b["type"] == "TXT" && b["content"].as_str().unwrap().contains("end"))
        .unwrap();
    assert_eq!(long_body["content"], long_txt.as_str());
    assert!(long_body["content"].as_str().unwrap().starts_with('"'));

    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
    assert_eq!(listing.rrsets.len(), cases.len());
    for (name, rtype, texts) in &cases {
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        let wanted = rrset(name, *rtype, Some(300), &texts);
        assert!(
            listing.rrsets.contains(&wanted),
            "{rtype} {name} not listed"
        );
        assert_eq!(
            client
                .delete_rrset(&zone(), &dn(name), *rtype, Expect::Matches(&wanted))
                .await
                .unwrap(),
            DeleteOutcome::Deleted,
            "{rtype}"
        );
        assert!(
            client
                .get_rrset(&zone(), &dn(name), *rtype)
                .await
                .unwrap()
                .is_none()
        );
    }
    assert!(mock.control().records().is_empty());
}

/// Values the API returns in another valid spelling read as canonical data and compare equal
/// to the canonical form; writing the same set back is `Unchanged` and leaves the records alone.
#[tokio::test]
async fn cloudflare_reads_provider_spellings() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for (label, record, rtype, canonical) in [
        (
            "aaaa",
            serde_json::json!({"type": "AAAA", "content": "2001:0DB8:0000::0001"}),
            RecordType::AAAA,
            "2001:db8::1",
        ),
        (
            "dot",
            serde_json::json!({"type": "CNAME", "content": "Target.Example.NET."}),
            RecordType::CNAME,
            "target.example.net.",
        ),
        (
            "mx",
            serde_json::json!({"type": "MX", "content": "MAIL.example.org", "priority": 5}),
            RecordType::MX,
            "5 mail.example.org.",
        ),
        (
            "txt",
            serde_json::json!({"type": "TXT", "content": "\"a\" \"b\""}),
            RecordType::TXT,
            "\"ab\"",
        ),
        (
            "raw",
            serde_json::json!({"type": "TXT", "content": "plain"}),
            RecordType::TXT,
            "\"plain\"",
        ),
        (
            "caa",
            serde_json::json!({"type": "CAA",
                "data": {"flags": 0, "tag": "ISSUE", "value": "ca.example.net"}}),
            RecordType::CAA,
            "0 issue \"ca.example.net\"",
        ),
        (
            "tlsa",
            serde_json::json!({"type": "TLSA",
                "data": {"usage": 3, "selector": 1, "matching_type": 1, "certificate": "ABCD"}}),
            RecordType::TLSA,
            "3 1 1 abcd",
        ),
        (
            "srv",
            serde_json::json!({"type": "SRV",
                "data": {"priority": 1, "weight": 2, "port": 3, "target": "Host.example.org."}}),
            RecordType::SRV,
            "1 2 3 host.example.org.",
        ),
    ] {
        let name = format!("{label}.example.org");
        let mut record = record;
        record["name"] = serde_json::json!(name);
        record["ttl"] = serde_json::json!(600);
        control.insert_json("example.org", &record);
        let read = client
            .get_rrset(&zone(), &dn(&name), rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            read,
            rrset(&name, rtype, Some(600), &[canonical]),
            "{label}"
        );
        let before = control.records();
        assert_eq!(
            client
                .set_rrset(
                    &zone(),
                    &rrset(&name, rtype, None, &[canonical]),
                    Expect::Any
                )
                .await
                .unwrap(),
            SetOutcome::Unchanged,
            "{label}"
        );
        assert_eq!(control.records(), before, "{label}");
    }
    assert_eq!(record_writes(&mock), 0);
}

#[tokio::test]
async fn cloudflare_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", REC, "A", "192.0.2.1", 600);
    let wanted = rrset(REC, RecordType::A, None, &["192.0.2.9"]);
    let wrong = rrset(REC, RecordType::A, None, &["192.0.2.2"]);
    let more = rrset(REC, RecordType::A, None, &["192.0.2.1", "192.0.2.2"]);
    let wrong_ttl = rrset(REC, RecordType::A, Some(300), &["192.0.2.1"]);
    for expect in [
        Expect::Absent,
        Expect::Matches(&wrong),
        Expect::Matches(&more),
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
    // An expectation about an rrset that does not exist.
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
    assert_eq!(record_writes(&mock), 0);
    assert_eq!(contents(&mock, REC, "A"), ["192.0.2.1"]);

    // The expectation holds: with the TTL, and without one.
    let current = rrset(REC, RecordType::A, Some(600), &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&current))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(contents(&mock, REC, "A"), ["192.0.2.9"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &missing, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
}

/// `Expect::Any` replaces: the missing values are created first, the surplus ones deleted last,
/// the value that stays is not touched (its identifier, comment and tags remain), and the new
/// records take the TTL of the set as read.
#[tokio::test]
async fn cloudflare_set_creates_before_it_deletes() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", REC, "A", "192.0.2.1", 600);
    let kept = control.insert_json(
        "example.org",
        &serde_json::json!({"type": "A", "name": REC, "content": "192.0.2.2", "ttl": 600,
            "comment": "keep me", "tags": ["owner:ops"]}),
    );
    let wanted = rrset(
        REC,
        RecordType::A,
        None,
        &["192.0.2.2", "192.0.2.3", "192.0.2.4"],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        write_sequence(&mock),
        ["POST 192.0.2.3", "POST 192.0.2.4", "DELETE "]
    );
    let records = control.records_of(REC, "A");
    let stayed = records.iter().find(|r| r.id == kept).unwrap();
    assert_eq!(stayed.comment.as_deref(), Some("keep me"));
    assert_eq!(stayed.tags, ["owner:ops"]);
    assert!(records.iter().all(|r| r.ttl == 600), "{records:?}");
    assert_eq!(
        contents(&mock, REC, "A"),
        ["192.0.2.2", "192.0.2.3", "192.0.2.4"]
    );
}

/// A replacement that fails after its creates and before its deletes leaves a superset of the
/// old values, never a subset; the repeat reads the mixture, sends only the rest and converges.
#[tokio::test]
async fn cloudflare_failed_replacement_leaves_a_superset_and_converges() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", REC, "A", "192.0.2.1", 600);
    let wanted = rrset(REC, RecordType::A, None, &["192.0.2.3", "192.0.2.4"]);

    // The second create fails.
    mock.faults()
        .push(Fault::on("POST", RECORDS).skip(1).status(502));
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    // The first create was applied and the second got a 5xx answer.
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(contents(&mock, REC, "A"), ["192.0.2.1", "192.0.2.3"]);
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 0);

    // The delete fails (a refusal, which the transport does not repeat).
    mock.log().clear();
    mock.faults()
        .push(Fault::on("DELETE", RECORD).respond(400, "{}"));
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(write_sequence(&mock), ["POST 192.0.2.4", "DELETE "]);
    assert_eq!(
        contents(&mock, REC, "A"),
        ["192.0.2.1", "192.0.2.3", "192.0.2.4"]
    );
    // The refusal answers the delete; the create before it in the same call was applied, and
    // the error says that the call may have changed the zone.
    assert!(e.maybe_applied(), "{e:?}");

    // A refusal of the first request that changes anything says that nothing was changed.
    let (other, other_client) = setup().await;
    other
        .control()
        .insert_record("example.org", REC, "A", "192.0.2.1", 600);
    other
        .faults()
        .push(Fault::on("POST", RECORDS).respond(400, "{}"));
    let e = other_client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!(contents(&other, REC, "A"), ["192.0.2.1"]);

    // The repeat completes the change, and the next one has nothing to do.
    mock.log().clear();
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(write_sequence(&mock), ["DELETE "]);
    assert_eq!(contents(&mock, REC, "A"), ["192.0.2.3", "192.0.2.4"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
}

/// TTL policy (design section 3.6) at record level: the smallest explicit TTL is reported; a
/// value added without a TTL takes it; a requested TTL is set by `PATCH` on exactly the records
/// that differ; an automatic record (`1`) reads as no TTL and a value added to an automatic set
/// is automatic too; a new set takes the configured TTL, `1` included; the documented bounds.
#[tokio::test]
async fn cloudflare_record_ttl_policy() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", REC, "A", "192.0.2.1", 600);
    control.insert_record("example.org", REC, "A", "192.0.2.2", 300);
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(REC), RecordType::A)
            .await
            .unwrap(),
        Some(rrset(
            REC,
            RecordType::A,
            Some(300),
            &["192.0.2.1", "192.0.2.2"]
        ))
    );
    client
        .set_rrset(
            &zone(),
            &rrset(
                REC,
                RecordType::A,
                None,
                &["192.0.2.1", "192.0.2.2", "192.0.2.3"],
            ),
            Expect::Any,
        )
        .await
        .unwrap();
    let ttl_of = |content: &str| {
        control
            .records_of(REC, "A")
            .into_iter()
            .find(|r| r.content == content)
            .unwrap()
            .ttl
    };
    assert_eq!(ttl_of("192.0.2.3"), 300);
    assert_eq!(ttl_of("192.0.2.1"), 600);

    mock.log().clear();
    client
        .set_rrset(
            &zone(),
            &rrset(
                REC,
                RecordType::A,
                Some(300),
                &["192.0.2.1", "192.0.2.2", "192.0.2.3"],
            ),
            Expect::Any,
        )
        .await
        .unwrap();
    let patches = mock.log().matching(Some("PATCH"), RECORD);
    assert_eq!(patches.len(), 1);
    assert_eq!(
        patches[0].body_json().unwrap(),
        serde_json::json!({"type": "A", "ttl": 300})
    );
    assert_eq!(ttl_of("192.0.2.1"), 300);
    assert_eq!(record_writes(&mock), 1);

    // Automatic.
    control.insert_record("example.org", "auto.example.org", "TXT", "\"a\"", 1);
    let read = client
        .get_rrset(&zone(), &dn("auto.example.org"), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.ttl(), Some(RrsetTtl::ProviderDefault));
    client
        .set_rrset(
            &zone(),
            &rrset(
                "auto.example.org",
                RecordType::TXT,
                None,
                &["\"a\"", "\"b\""],
            ),
            Expect::Any,
        )
        .await
        .unwrap();
    assert!(
        control
            .records_of("auto.example.org", "TXT")
            .iter()
            .all(|r| r.ttl == 1)
    );
    // A requested TTL makes the automatic records explicit.
    client
        .set_rrset(
            &zone(),
            &rrset(
                "auto.example.org",
                RecordType::TXT,
                Some(120),
                &["\"a\"", "\"b\""],
            ),
            Expect::Any,
        )
        .await
        .unwrap();
    assert!(
        control
            .records_of("auto.example.org", "TXT")
            .iter()
            .all(|r| r.ttl == 120)
    );

    // A new set: the configured TTL (120 by default, here 1).
    client
        .set_rrset(
            &zone(),
            &rrset("new.example.org", RecordType::A, None, &["192.0.2.9"]),
            Expect::Absent,
        )
        .await
        .unwrap();
    assert_eq!(control.records_of("new.example.org", "A")[0].ttl, 120);
    let mut config = settings(&mock);
    config.ttl = RrsetTtl::from_secs(1).unwrap();
    let automatic = Cloudflare::new(config, credentials(TOKEN), &context()).unwrap();
    automatic
        .set_rrset(
            &zone(),
            &rrset("new2.example.org", RecordType::A, None, &["192.0.2.9"]),
            Expect::Absent,
        )
        .await
        .unwrap();
    assert_eq!(control.records_of("new2.example.org", "A")[0].ttl, 1);
    assert_eq!(
        automatic
            .get_rrset(&zone(), &dn("new2.example.org"), RecordType::A)
            .await
            .unwrap()
            .unwrap()
            .ttl(),
        Some(RrsetTtl::ProviderDefault)
    );

    // The bounds, before any request; the bounds themselves are accepted.
    mock.log().clear();
    for ttl in [1, 59, 86_401] {
        let e = client
            .set_rrset(
                &zone(),
                &rrset("b.example.org", RecordType::A, Some(ttl), &["192.0.2.1"]),
                Expect::Any,
            )
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{ttl}: {e:?}");
    }
    assert!(mock.log().is_empty());
    for ttl in [60, 86_400] {
        client
            .set_rrset(
                &zone(),
                &rrset("b.example.org", RecordType::A, Some(ttl), &["192.0.2.1"]),
                Expect::Any,
            )
            .await
            .unwrap();
        assert_eq!(control.records_of("b.example.org", "A")[0].ttl, ttl);
    }
}

/// Records that disagree on their attributes, and a requested TTL: the plan holds a TTL change
/// of the record that stays (allowed on its own) and a create (refused). The refusal comes before
/// the first request, so not even the TTL change is sent.
#[tokio::test]
async fn cloudflare_refusals_come_before_any_write_of_the_plan() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_json(
        "example.org",
        &serde_json::json!({"type": "A", "name": REC, "content": "192.0.2.1", "ttl": 1,
            "proxied": true}),
    );
    control.insert_record("example.org", REC, "A", "192.0.2.5", 600);
    let before = control.records_of(REC, "A");
    mock.log().clear();
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, Some(300), &["192.0.2.5", "192.0.2.7"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(record_writes(&mock), 0);
    assert_eq!(control.records_of(REC, "A"), before);
}

/// Attributes the model does not carry: a record that keeps its value is never written; a new
/// record of a proxied set is proxied (with the automatic TTL), and takes over private routing
/// and settings; a requested TTL on a proxied set, and a create into a set whose records
/// disagree, are refused before anything is written; a CNAME changes in place by one `PATCH`
/// that keeps the record's settings, comment and proxy status.
#[tokio::test]
async fn cloudflare_set_keeps_or_refuses_what_the_model_does_not_carry() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let proxied = |name: &str, content: &str| {
        serde_json::json!({"type": "A", "name": name, "content": content, "ttl": 1,
            "proxied": true, "private_routing": true, "settings": {"ipv4_only": true},
            "comment": "web", "tags": ["team:web"]})
    };
    let first = control.insert_json("example.org", &proxied(REC, "192.0.2.1"));
    control.insert_json("example.org", &proxied(REC, "192.0.2.2"));
    let before = control.records_of(REC, "A");
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(REC), RecordType::A)
            .await
            .unwrap(),
        Some(
            rrset(REC, RecordType::A, None, &["192.0.2.1", "192.0.2.2"])
                .with_ttl(Some(RrsetTtl::ProviderDefault))
        )
    );

    // A requested TTL is refused: nothing is written.
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, Some(300), &["192.0.2.1", "192.0.2.3"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(record_writes(&mock), 0);
    assert_eq!(control.records_of(REC, "A"), before);

    // Without a TTL: the new record takes over the attributes, the kept one is untouched.
    client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.1", "192.0.2.3"]),
            Expect::Any,
        )
        .await
        .unwrap();
    let posts = mock.log().matching(Some("POST"), RECORDS);
    assert_eq!(
        posts[0].body_json().unwrap(),
        serde_json::json!({"type": "A", "name": REC, "content": "192.0.2.3", "ttl": 1,
            "proxied": true, "private_routing": true, "settings": {"ipv4_only": true}})
    );
    let records = control.records_of(REC, "A");
    assert_eq!(
        records.iter().find(|r| r.id == first).unwrap(),
        before.iter().find(|r| r.id == first).unwrap()
    );
    assert_eq!(records.len(), 2);

    // Records that disagree: a create is refused, a delete-only change is not.
    mock.log().clear();
    control.insert_record("example.org", REC, "A", "192.0.2.5", 600);
    let e = client
        .set_rrset(
            &zone(),
            &rrset(
                REC,
                RecordType::A,
                None,
                &["192.0.2.1", "192.0.2.3", "192.0.2.5", "192.0.2.6"],
            ),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(record_writes(&mock), 0);
    client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.1", "192.0.2.3"]),
            Expect::Any,
        )
        .await
        .unwrap();
    assert_eq!(write_sequence(&mock), ["DELETE "]);
    assert_eq!(contents(&mock, REC, "A"), ["192.0.2.1", "192.0.2.3"]);

    // A requested TTL on a set with a proxied record is refused before any write, also when an
    // unproxied record that would need the TTL too comes first in the API's order.
    mock.log().clear();
    control.insert_record("example.org", "mix.example.org", "A", "192.0.2.1", 600);
    control.insert_json("example.org", &proxied("mix.example.org", "192.0.2.2"));
    let e = client
        .set_rrset(
            &zone(),
            &rrset(
                "mix.example.org",
                RecordType::A,
                Some(300),
                &["192.0.2.1", "192.0.2.2"],
            ),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(record_writes(&mock), 0);
    assert!(
        control
            .records_of("mix.example.org", "A")
            .iter()
            .any(|r| r.ttl == 600)
    );

    // A CNAME: one `PATCH` naming the content only.
    let cname = control.insert_json(
        "example.org",
        &serde_json::json!({"type": "CNAME", "name": "www.example.org",
            "content": "old.example.net", "ttl": 1, "proxied": true,
            "settings": {"flatten_cname": false}, "comment": "edge"}),
    );
    mock.log().clear();
    assert_eq!(
        client
            .set_rrset(
                &zone(),
                &rrset(
                    "www.example.org",
                    RecordType::CNAME,
                    None,
                    &["new.example.net."]
                ),
                Expect::Any,
            )
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let patches = mock.log().matching(Some("PATCH"), RECORD);
    assert_eq!(record_writes(&mock), 1);
    assert_eq!(
        patches[0].body_json().unwrap(),
        serde_json::json!({"type": "CNAME", "content": "new.example.net"})
    );
    assert!(patches[0].path.ends_with(&cname));
    let after = &control.records_of("www.example.org", "CNAME")[0];
    assert_eq!(after.id, cname);
    assert!(after.proxied);
    assert_eq!(after.comment.as_deref(), Some("edge"));
    // A requested TTL for the proxied CNAME is refused.
    let e = client
        .set_rrset(
            &zone(),
            &rrset(
                "www.example.org",
                RecordType::CNAME,
                Some(300),
                &["other.example.net."],
            ),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(record_writes(&mock), 1);
}

/// `delete_rrset`: every record of the set by identifier, under each expectation; a missing
/// set is `NotPresent` without a write; `Absent` is refused before any request.
#[tokio::test]
async fn cloudflare_delete_rrset_expectations() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let insert = || {
        control.insert_record("example.org", REC, "A", "192.0.2.1", 600);
        control.insert_record("example.org", REC, "A", "192.0.2.2", 300);
    };
    insert();
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 2);
    assert!(control.records().is_empty());
    let before = record_writes(&mock);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
    assert_eq!(record_writes(&mock), before);

    insert();
    let exact = rrset(REC, RecordType::A, Some(300), &["192.0.2.1", "192.0.2.2"]);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Matches(&exact))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(control.records().is_empty());

    mock.log().clear();
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Absent)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty());
}

/// The apex NS set is refused before any request, for set and delete.
#[tokio::test]
async fn cloudflare_protected_sets_send_nothing() {
    let (mock, client) = setup().await;
    let apex_ns = rrset("example.org", RecordType::NS, None, &["ns1.example.net."]);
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
    assert!(mock.log().is_empty());
}

/// The forms and types observed against the live API on 2026-12-08 and written since: SSHFP,
/// HTTPS with the target `.` and with a name, SVCB (the parameters `alpn` and `port`, each
/// value quoted, the target sent without its final dot), HTTPS with `ipv4hint`, `ipv6hint`,
/// `mandatory` and `no-default-alpn` (observed on 2026-12-08), a null MX, an SRV "no service",
/// and a CAA value outside ASCII. Each is written with the fields that were observed, read back
/// equal, and unchanged on a repeat. HTTPS with a form that was not observed (two addresses in
/// one hint) is refused before any write.
#[tokio::test]
async fn cloudflare_forms_observed_on_2026_12_07_are_written() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let fingerprint = "ab".repeat(32);
    let sets = [
        rrset(
            "sshfp.example.org",
            RecordType::SSHFP,
            Some(60),
            &[&format!("4 2 {fingerprint}")],
        ),
        rrset(
            "https.example.org",
            RecordType::HTTPS,
            Some(60),
            &["1 . alpn=\"h2\""],
        ),
        rrset(
            "https2.example.org",
            RecordType::HTTPS,
            Some(60),
            &["1 svc.example.net. alpn=\"h2,h3\" port=8443"],
        ),
        rrset(
            "_svc.svcb.example.org",
            RecordType::SVCB,
            Some(60),
            &["1 svc.example.net. port=8443"],
        ),
        rrset(
            "https3.example.org",
            RecordType::HTTPS,
            Some(60),
            &["1 . alpn=\"h2\" ipv4hint=192.0.2.1 ipv6hint=2001:db8::1"],
        ),
        rrset(
            "https4.example.org",
            RecordType::HTTPS,
            Some(60),
            &["1 . mandatory=alpn alpn=\"h2\" no-default-alpn"],
        ),
        rrset("mx-null.example.org", RecordType::MX, Some(60), &["0 ."]),
        rrset(
            "_none._tcp.example.org",
            RecordType::SRV,
            Some(60),
            &["0 0 0 ."],
        ),
        rrset(
            "caa-utf8.example.org",
            RecordType::CAA,
            Some(60),
            &["0 issue \"\\195\\169.example.net\""],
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
        let read = client
            .get_rrset(&zone(), set.name(), set.rtype())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&read, set);
        let before = record_writes(&mock);
        assert_eq!(
            client.set_rrset(&zone(), set, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged
        );
        assert_eq!(record_writes(&mock), before);
    }
    // The fields as the probe sent them.
    let posts = mock.log().matching(Some("POST"), RECORDS);
    let body = |rtype: &str, name: &str| {
        posts
            .iter()
            .map(|p| p.body_json().unwrap())
            .find(|b| b["type"] == rtype && b["name"] == name)
            .unwrap()
    };
    assert_eq!(
        body("SSHFP", "sshfp.example.org")["data"],
        serde_json::json!({"algorithm": 4, "type": 2, "fingerprint": fingerprint})
    );
    assert_eq!(
        body("HTTPS", "https2.example.org")["data"],
        serde_json::json!({"priority": 1, "target": "svc.example.net",
            "value": "alpn=\"h2,h3\" port=\"8443\""})
    );
    assert_eq!(
        body("MX", "mx-null.example.org"),
        serde_json::json!({"type": "MX", "name": "mx-null.example.org", "content": ".",
            "priority": 0, "ttl": 60})
    );
    // What the mock keeps, as the API was seen to: the HTTPS target with a final dot, the CAA
    // value with `\DDD` escapes.
    assert_eq!(
        control.records_of("https2.example.org", "HTTPS")[0].content,
        "1 svc.example.net. alpn=\"h2,h3\" port=\"8443\""
    );
    // The bare `no-default-alpn` the client sends is kept as `no-default-alpn=""`, as the API
    // was seen to store it on 2026-12-08; the read back above took that form as the value sent.
    assert_eq!(
        body("HTTPS", "https4.example.org")["data"]["value"],
        "mandatory=\"alpn\" alpn=\"h2\" no-default-alpn"
    );
    assert_eq!(
        control.records_of("https4.example.org", "HTTPS")[0].content,
        "1 . mandatory=\"alpn\" alpn=\"h2\" no-default-alpn=\"\""
    );
    assert_eq!(
        control.records_of("caa-utf8.example.org", "CAA")[0].content,
        "0 issue \"\\195\\169.example.net\""
    );

    // A parameter whose spelling in `value` was not observed.
    let before = record_writes(&mock);
    let e = client
        .set_rrset(
            &zone(),
            &rrset(
                "https3.example.org",
                RecordType::HTTPS,
                None,
                &["1 . alpn=\"h2\" ipv4hint=192.0.2.1,192.0.2.2"],
            ),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(record_writes(&mock), before);
}

/// Values the API alters or refuses, or whose form was not observed (a CAA value with a
/// backslash, which the API drops, or a control character, which it refuses, the root
/// as an MX exchange other than the null MX or as an SRV target with numbers, a CNAME target
/// with an escape, which the API refuses, HTTPS and SVCB in alias mode or without parameters,
/// which no probe tried) and non-canonical data the provider does not hold are
/// refused after the read and before any write; a non-canonical record the provider holds is
/// written back by leaving it alone.
#[tokio::test]
async fn cloudflare_escapes_and_non_canonical_data() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let refused = [
        rrset(REC, RecordType::MX, None, &["10 ."]),
        rrset(
            "_x._tcp.example.org",
            RecordType::SRV,
            None,
            &["1 0 5060 ."],
        ),
        rrset(
            REC,
            RecordType::CAA,
            None,
            &["0 issue \"a\\\\b.example.net\""],
        ),
        rrset(REC, RecordType::CAA, None, &["0 issue \"a\\010b\""]),
        rrset(REC, RecordType::CNAME, None, &["a\\.b.example.net."]),
        // HTTPS and SVCB in alias mode and in service mode without parameters: no probe tried
        // them, so their storage is not established.
        rrset(REC, RecordType::HTTPS, None, &["0 svc.example.net."]),
        rrset(REC, RecordType::HTTPS, None, &["1 svc.example.net."]),
        rrset(REC, RecordType::HTTPS, None, &["1 ."]),
        rrset(
            "_svc.svcb.example.org",
            RecordType::SVCB,
            None,
            &["0 svc.example.net."],
        ),
        rrset(
            "_svc.svcb.example.org",
            RecordType::SVCB,
            None,
            &["1 svc.example.net."],
        ),
    ];
    for set in &refused {
        let e = client
            .set_rrset(&zone(), set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
    }
    assert_eq!(record_writes(&mock), 0);

    control.insert_record("example.org", REC, "A", "not-an-address", 600);
    let listed = client
        .get_rrset(&zone(), &dn(REC), RecordType::A)
        .await
        .unwrap()
        .unwrap();
    assert!(!listed.records()[0].is_canonical());
    assert_eq!(listed.records()[0].as_str(), "not-an-address");
    let mut members = listed.records().to_vec();
    members.push(rd(RecordType::A, "192.0.2.1"));
    let wanted = RrSet::new(dn(REC), RecordType::A, None, members).unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&listed))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(write_sequence(&mock), ["POST 192.0.2.1"]);
    assert_eq!(contents(&mock, REC, "A"), ["192.0.2.1", "not-an-address"]);

    // Non-canonical data the provider does not hold cannot be introduced.
    let foreign: RrSet = serde_json::from_value(serde_json::json!({
        "name": REC, "type": "A", "ttl": null,
        "records": ["192.0.2.1", {"raw": "also-not-an-address"}]
    }))
    .unwrap();
    let e = client
        .set_rrset(&zone(), &foreign, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(record_writes(&mock), 1);
}

#[tokio::test]
async fn cloudflare_listing_reports_skipped_sets() {
    let (capture, _guard) = LogCapture::install();
    let (mock, client) = setup().await;
    let control = mock.control();
    let insert = |record: serde_json::Value| control.insert_json("example.org", &record);
    insert(serde_json::json!({"type": "A", "name": REC, "content": "192.0.2.1", "ttl": 600}));
    insert(serde_json::json!({"type": "A", "name": REC, "content": "192.0.2.2", "ttl": 300}));
    insert(
        serde_json::json!({"type": "TXT", "name": REC, "content": "\"v=spf1 -all\"",
        "ttl": 1}),
    );
    // SSHFP and HTTPS are read from their `data`, a type outside the record-level list from its
    // content: canonical where it parses.
    insert(
        serde_json::json!({"type": "SSHFP", "name": REC, "content": "4 2 0a1b",
        "data": {"algorithm": 4, "type": 2, "fingerprint": "0a1b"}, "ttl": 600}),
    );
    insert(serde_json::json!({"type": "HTTPS", "name": "example.org",
        "content": "1 . alpn=\"h3\"", "data": {"priority": 1, "target": ".",
        "value": "alpn=\"h3\""}, "ttl": 600}));
    insert(serde_json::json!({"type": "LOC", "name": "loc.example.org",
        "content": "51 30 12.748 N 0 7 39.611 W 0.00m 0.00m 0.00m 0.00m", "ttl": 600}));
    // Values the model cannot read: non-canonical, never dropped.
    insert(serde_json::json!({"type": "A", "name": "odd.example.org",
        "content": "not-an-address", "ttl": 600}));
    insert(serde_json::json!({"type": "MX", "name": "mx.example.org",
        "content": "mail.example.org", "ttl": 600}));
    // What cannot be an rrset at all.
    insert(serde_json::json!({"type": "WIZARD", "name": "w.example.org", "content": "magic"}));
    insert(
        serde_json::json!({"type": "A", "name": format!("{}.example.org", "x".repeat(64)),
        "content": "192.0.2.1"}),
    );
    insert(serde_json::json!({"type": "CNAME", "name": "c.example.org",
        "content": "a.example.net"}));
    insert(serde_json::json!({"type": "CNAME", "name": "c.example.org",
        "content": "b.example.net"}));

    let listing = client.list_rrsets(&zone()).await.unwrap();
    let sets: Vec<(String, RecordType)> = listing
        .rrsets
        .iter()
        .map(|s| (s.name().to_string(), s.rtype()))
        .collect();
    assert_eq!(
        sets,
        [
            ("example.org.".to_owned(), RecordType::HTTPS),
            ("loc.example.org.".to_owned(), "LOC".parse().unwrap()),
            ("mx.example.org.".to_owned(), RecordType::MX),
            ("odd.example.org.".to_owned(), RecordType::A),
            ("rec.example.org.".to_owned(), RecordType::A),
            ("rec.example.org.".to_owned(), RecordType::TXT),
            ("rec.example.org.".to_owned(), RecordType::SSHFP),
        ]
    );
    let by = |name: &str, rtype: RecordType| {
        listing
            .rrsets
            .iter()
            .find(|s| s.name() == &dn(name) && s.rtype() == rtype)
            .unwrap()
    };
    assert_eq!(
        by(REC, RecordType::A),
        &rrset(REC, RecordType::A, Some(300), &["192.0.2.1", "192.0.2.2"])
    );
    assert_eq!(
        by(REC, RecordType::TXT).ttl(),
        Some(RrsetTtl::ProviderDefault)
    );
    assert!(by(REC, RecordType::SSHFP).records()[0].is_canonical());
    assert!(by("example.org", RecordType::HTTPS).records()[0].is_canonical());
    assert!(!by("loc.example.org", "LOC".parse().unwrap()).records()[0].is_canonical());
    let odd = by("odd.example.org", RecordType::A);
    assert!(!odd.records()[0].is_canonical());
    assert_eq!(odd.records()[0].as_str(), "not-an-address");
    let mx = by("mx.example.org", RecordType::MX);
    assert!(!mx.records()[0].is_canonical());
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
        ]
    );
    let warnings: Vec<_> = capture
        .entries()
        .into_iter()
        .filter(|e| e.target == "zonewright::rrsets" && e.level == tracing::Level::WARN)
        .collect();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(warnings[0].field("skipped"), Some("3"));
    assert_eq!(warnings[0].field("provider"), Some("cloudflare"));
    // One unfiltered listing.
    let lists = mock.log().matching(Some("GET"), RECORDS);
    assert_eq!(lists.len(), 1);
    let query = lists[0].query.clone().unwrap_or_default();
    assert!(
        !query.contains("type=") && !query.contains("name="),
        "{query}"
    );
}

/// The `name` of a zone or record query is sent as the name without a trailing dot, in a TXT
/// value operation and in the record layer. The mock compares the zone name exactly and the
/// record name after lowercasing only, so a name sent with a dot would find nothing.
#[tokio::test]
async fn cloudflare_name_filters_are_sent_without_a_trailing_dot() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    client
        .get_rrset(&zone(), &dn(REC), RecordType::A)
        .await
        .unwrap();
    let set = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
    let mut seen = 0;
    for entry in mock.log().entries() {
        let query = entry.query.clone().unwrap_or_default();
        for pair in query.split('&') {
            if let Some(name) = pair
                .strip_prefix("name=")
                .or_else(|| pair.strip_prefix("name.exact="))
            {
                seen += 1;
                assert!(!name.is_empty() && !name.ends_with('.'), "{entry:?}");
            }
        }
    }
    assert!(seen >= 3, "{seen}");
    assert_eq!(mock.control().records_of(REC, "A").len(), 1);
}

/// The listing reads every page.
#[tokio::test]
async fn cloudflare_listing_reads_every_page() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_page_cap(5);
    for i in 0..12 {
        control.insert_record(
            "example.org",
            &format!("h{i}.example.org"),
            "A",
            "192.0.2.1",
            60,
        );
    }
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets.len(), 12);
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 3);
}

/// The listing as observed against the live API on 2026-12-06: 110 records come in two pages
/// of the client's page size, and an empty zone states zero pages and is read with one
/// request.
#[tokio::test]
async fn cloudflare_listing_pages_as_observed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.rrsets.is_empty() && listing.skipped.is_empty());
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 1);
    assert_eq!(
        client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap(),
        None
    );
    for i in 0..110 {
        control.insert_record(
            "example.org",
            &format!("t{i}.example.org"),
            "TXT",
            &format!("\"v{i}\""),
            60,
        );
    }
    mock.log().clear();
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets.len(), 110);
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 2);
}

/// A record listing that ends before its stated page count is an error for the listing, a
/// read and a write; nothing is written.
#[tokio::test]
async fn cloudflare_truncated_rrset_listing_is_protocol() {
    let (mock, client) = setup().await;
    let page = r#"{"success":true,"errors":[],"messages":[],"result":[],"result_info":{"page":1,"per_page":100,"count":0,"total_count":3,"total_pages":2}}"#;
    let push = || {
        mock.faults()
            .push(Fault::on("GET", RECORDS).respond(200, page));
    };
    push();
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    push();
    let e = client
        .get_rrset(&zone(), &dn(REC), RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    push();
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.9"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    push();
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(record_writes(&mock), 0);
}

/// Records at other names (a longer name, a name below) and other types at the same name are
/// never touched by a set or a delete, even when the API's name filter is noisy.
#[tokio::test]
async fn cloudflare_record_operations_leave_other_sets_alone() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", "xrec.example.org", "A", "198.51.100.1", 900);
    control.insert_record("example.org", "a.rec.example.org", "A", "198.51.100.1", 900);
    control.insert_record("example.org", REC, "TXT", "\"foreign\"", 900);
    control.insert_json(
        "example.org",
        &serde_json::json!({"type": "MX", "name": REC, "content": "mail.example.org",
            "priority": 10, "ttl": 900}),
    );
    let before = control.records();
    // A noisy filter: every listing returns every record of the zone.
    control.set_ignore_filters(true);
    let a = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap();
    let b = rrset(REC, RecordType::A, Some(120), &["192.0.2.2"]);
    client.set_rrset(&zone(), &b, Expect::Any).await.unwrap();
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(REC), RecordType::A)
            .await
            .unwrap(),
        Some(b.clone())
    );
    client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap();
    assert_eq!(control.records(), before);
}

/// Two clients sharing a `Context` create the same rrset at once, the first write delayed: the
/// second reads after the first wrote and its `Absent` fails.
#[tokio::test]
async fn cloudflare_concurrent_sets_are_serialized() {
    let mock = CloudflareMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, TOKEN, &ctx);
    let b = client_with(&mock, TOKEN, &ctx);
    mock.faults()
        .push(Fault::on("POST", RECORDS).delay(Duration::from_millis(300)));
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
    assert_eq!(mock.log().count(Some("POST"), RECORDS), 1);
    // A delete and a set at once: whichever runs second sees the first one's result.
    let (rd_, rs) = tokio::join!(
        a.delete_rrset(&zone, &rec, RecordType::A, Expect::Any),
        b.set_rrset(&zone, &second, Expect::Any),
    );
    rd_.unwrap();
    rs.unwrap();
    let left = contents(&mock, REC, "A");
    assert!(left.is_empty() || left == ["192.0.2.2"], "{left:?}");
}

/// Record-level writes: a create and an update are sent once whatever happens (502, 429, 401);
/// a delete by identifier is not repeated after a 401.
#[tokio::test]
async fn cloudflare_record_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let faults = |method: &'static str, path: &'static str| {
        [
            (Fault::on(method, path).status(502), ErrorKind::Transient),
            (
                Fault::on(method, path).rate_limited("1"),
                ErrorKind::RateLimited,
            ),
            (Fault::on(method, path).status(401), ErrorKind::Auth),
        ]
    };
    let new = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    for (i, (fault, kind)) in faults("POST", RECORDS).into_iter().enumerate() {
        mock.faults().push(fault);
        let e = client
            .set_rrset(&zone(), &new, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(mock.log().count(Some("POST"), RECORDS), i + 1, "{e:?}");
        assert!(control.records().is_empty());
    }
    client.set_rrset(&zone(), &new, Expect::Any).await.unwrap();

    let retuned = rrset(REC, RecordType::A, Some(600), &["192.0.2.1"]);
    for (i, (fault, kind)) in faults("PATCH", RECORD).into_iter().enumerate() {
        mock.faults().push(fault);
        let e = client
            .set_rrset(&zone(), &retuned, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(mock.log().count(Some("PATCH"), RECORD), i + 1, "{e:?}");
        assert_eq!(control.records()[0].ttl, 120);
    }
    client
        .set_rrset(&zone(), &retuned, Expect::Any)
        .await
        .unwrap();
    assert_eq!(control.records()[0].ttl, 600);

    mock.faults().push(Fault::on("DELETE", RECORD).status(401));
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1);
    assert_eq!(control.records().len(), 1);
}

/// A create refused with a 2xx answer whose envelope says `success: false` is followed by the
/// same new read as a 4xx refusal: the value another writer created meanwhile makes it a
/// retryable `Conflict`, in the TXT value operations and at the record level.
#[tokio::test]
async fn cloudflare_create_refused_in_a_2xx_envelope_is_read_again() {
    const REFUSED: &str = r#"{"success":false,"errors":[{"code":81058,"message":"An identical record already exists."}],"messages":[],"result":null}"#;
    let (mock, client) = setup().await;
    let control = mock.control();
    let hook = control.clone();
    mock.faults().push(
        Fault::on("POST", RECORDS)
            .run(move || {
                hook.insert_record("example.org", NAME, "TXT", "\"AAA\"", 120);
            })
            .respond(200, REFUSED),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 2);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );

    let hook = control.clone();
    mock.faults().push(
        Fault::on("POST", RECORDS)
            .run(move || {
                hook.insert_record("example.org", REC, "A", "192.0.2.1", 900);
            })
            .respond(200, REFUSED),
    );
    let wanted = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
}

/// A create refused because another writer created the same value after the read is a
/// retryable `Conflict` (the mock's refusal is invented; the client decides by a new read), and
/// the repeat converges.
#[tokio::test]
async fn cloudflare_record_create_race_is_conflict() {
    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("POST", RECORDS).pass().run(move || {
            hook.insert_record("example.org", REC, "A", "192.0.2.1", 900);
        }));
    let wanted = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(contents(&mock, REC, "A"), ["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
}

/// A delete answered 404 is done only when a new read under a freshly looked-up zone no longer
/// finds the record: with the zone recreated (the record in it) it is a retryable `Conflict`,
/// and the repeat deletes it.
#[tokio::test]
async fn cloudflare_record_delete_not_found_reads_again() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", REC, "A", "192.0.2.1", 600);
    let hook = control.clone();
    mock.faults().push(Fault::on("DELETE", RECORD).run(move || {
        hook.recreate_zone("example.org");
    }));
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(contents(&mock, REC, "A"), ["192.0.2.1"]);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(control.records().is_empty());
}

/// Two clients read the same TXT record and send deletes of that identifier. The mock holds
/// the first request until the second succeeds, then refuses the first with the `400` seen in
/// `live_cloudflare_assumptions` on 2026-12-10. A re-read settles the losing delete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cloudflare_concurrent_txt_rrset_deletes_accept_missing_code_in_400() {
    let (mock, first) = setup().await;
    let second = client_with(&mock, TOKEN, &context());
    mock.control().set_missing_delete_bad_request(true);
    mock.control()
        .insert_record("example.org", NAME, "TXT", "\"ours\"", 60);
    let reached = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let (hold, resume) = (reached.clone(), release.clone());
    mock.faults().push(Fault::on("DELETE", RECORD).run(move || {
        hold.notify_one();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                tokio::time::timeout(Duration::from_secs(5), resume.notified())
                    .await
                    .unwrap();
            });
        });
    }));

    let (zone, name) = (zone(), name());
    let losing = first.delete_rrset(&zone, &name, RecordType::TXT, Expect::Any);
    let winning = async {
        reached.notified().await;
        let result = second
            .delete_rrset(&zone, &name, RecordType::TXT, Expect::Any)
            .await;
        release.notify_one();
        result
    };
    let (loser, winner) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(losing, winning)
    })
    .await
    .unwrap();
    assert_eq!(winner.unwrap(), DeleteOutcome::Deleted);
    assert_eq!(loser.unwrap(), DeleteOutcome::Deleted);
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 2);
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 3);
    assert!(mock.control().records().is_empty());

    let expected = rrset(NAME, RecordType::TXT, Some(60), &["\"ours\""]);
    let error = first
        .delete_rrset(&zone, &name, RecordType::TXT, Expect::Matches(&expected))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PreconditionFailed);
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 2);
}

/// A precondition that matched the read does not permit deleting a replacement record. The
/// `400` prompts a re-read, which finds the same value again at a different identifier.
#[tokio::test]
async fn cloudflare_record_delete_missing_code_in_400_preserves_a_replacement() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_missing_delete_bad_request(true);
    let id = control.insert_record("example.org", REC, "A", "192.0.2.1", 600);
    let expected = rrset(REC, RecordType::A, Some(600), &["192.0.2.1"]);
    let hook = control.clone();
    mock.faults().push(Fault::on("DELETE", RECORD).run(move || {
        hook.delete_records(REC, "A");
        hook.insert_record("example.org", REC, "A", "192.0.2.1", 600);
    }));

    let error = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Matches(&expected))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Conflict);
    assert!(error.is_retryable());
    assert_eq!(contents(&mock, REC, "A"), ["192.0.2.1"]);
    assert_ne!(control.records_of(REC, "A")[0].id, id);
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1);
}

/// The `400` exception is specific to the delete and the observed failure envelope. Unknown,
/// missing or mixed error codes are still refusals, as is the same `400` on a `PATCH`.
#[tokio::test]
async fn cloudflare_missing_delete_400_does_not_change_other_refusals() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", REC, "A", "192.0.2.1", 600);
    let missing = serde_json::json!({"code": 81044, "message": "Record does not exist."});
    let unknown = serde_json::json!({"code": 12345, "message": "synthetic refusal"});
    for errors in [
        vec![],
        vec![unknown.clone()],
        vec![missing.clone(), unknown],
    ] {
        let body = serde_json::json!({"success": false, "errors": errors});
        let reads = mock.log().count(Some("GET"), RECORDS);
        mock.faults()
            .push(Fault::on("DELETE", RECORD).respond(400, body.to_string()));
        let error = client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            Error::Rejected {
                status: Some(400),
                ..
            }
        ));
        assert_eq!(mock.log().count(Some("GET"), RECORDS), reads + 1);
    }

    let body = serde_json::json!({"success": false, "errors": [missing]});
    mock.faults()
        .push(Fault::on("PATCH", RECORD).respond(400, body.to_string()));
    let retuned = rrset(REC, RecordType::A, Some(900), &["192.0.2.1"]);
    let error = client
        .set_rrset(&zone(), &retuned, Expect::Any)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        Error::Rejected {
            status: Some(400),
            ..
        }
    ));
    assert_eq!(error.provider_code().unwrap().as_str(), "81044");
    assert_eq!(mock.log().count(Some("PATCH"), RECORD), 1);
    assert_eq!(contents(&mock, REC, "A"), ["192.0.2.1"]);
}

/// The record-level requests (create, update, delete) against the echo, for every dialect: no
/// canary in any error, and each write reached its request.
#[tokio::test]
async fn cloudflare_record_level_secret_echo() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    let mut all = dialects();
    all.push(common::echo::Dialect {
        name: "cloudflare_envelope",
        spelling: zonewright_mock::echo::Spelling::Verbatim,
        render: envelope_errors(),
    });
    let existing = vec![serde_json::json!({
        "id": "00000000000000000000000000000020",
        "type": "A",
        "name": REC,
        "content": "192.0.2.1",
        "ttl": 600
    })];
    for dialect in all {
        for status in [400, 403] {
            for (kind, method, path) in [
                ("create", "POST", RECORDS),
                ("update", "PATCH", RECORD),
                ("delete", "DELETE", RECORD),
            ] {
                let label = format!("{} {:?} {status} {kind}", dialect.name, dialect.spelling);
                let records = if kind == "create" {
                    Vec::new()
                } else {
                    existing.clone()
                };
                echo.reset(
                    dialect
                        .echo(status)
                        .render_under(ZONES, listings_then(dialect.render.clone(), records)),
                );
                let client = echo_client(&echo, &ctx);
                let result = match kind {
                    "create" => client
                        .set_rrset(
                            &zone(),
                            &rrset(REC, RecordType::A, None, &["192.0.2.1"]),
                            Expect::Any,
                        )
                        .await
                        .map(|o| format!("{o:?}")),
                    "update" => client
                        .set_rrset(
                            &zone(),
                            &rrset(REC, RecordType::A, Some(300), &["192.0.2.1"]),
                            Expect::Any,
                        )
                        .await
                        .map(|o| format!("{o:?}")),
                    _ => client
                        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
                        .await
                        .map(|o| format!("{o:?}")),
                };
                let error = match result {
                    Ok(outcome) => panic!("{label}: the echo accepted a write: {outcome}"),
                    Err(e) => format!("{e} | {e:?} | {client:?}"),
                };
                assert!(
                    error.contains(REDACTED),
                    "{label}: the echo did not reach the error: {error}"
                );
                assert_clean(&label, &error, &[CANARY_TOKEN]);
                assert!(
                    echo.log().count(Some(method), path) >= 1,
                    "{label}: the write did not reach the echo"
                );
            }
        }
    }
}

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------

/// The connection check and the listings; writes nothing (`common::live::read_only`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_cloudflare_read_only() {
    common::live::read_only(ProviderId::Cloudflare).await;
}

/// A zone the account does not hold, an AAAA and an NS set, the bounds of the TTL
/// (`common::live::probes`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_cloudflare_probes() {
    common::live::probes(ProviderId::Cloudflare).await;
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
/// removes exactly the values it added afterwards, also when the body failed. With both values
/// in place and after the last removal, the zone's name servers are asked for the set
/// (`common::live::dns`).
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_cloudflare_add_and_remove() {
    common::live::log();
    let settings = live_env("ZONEWRIGHT_LIVE_CLOUDFLARE_SETTINGS");
    let credentials = live_env("ZONEWRIGHT_LIVE_CLOUDFLARE_CREDENTIALS");
    let zone = dn(&live_env("ZONEWRIGHT_LIVE_CLOUDFLARE_ZONE"));
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = Arc::new(
        AnyProvider::from_json(
            ProviderId::Cloudflare,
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
            // What the API accepted is what the zone's name servers serve.
            common::live::dns(
                ProviderId::Cloudflare,
                &zone,
                &name,
                RecordType::TXT,
                common::live::Dns::Exact(values.iter().map(|v| v.to_data().unwrap()).collect()),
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
                ProviderId::Cloudflare,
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

/// Creates, reads, replaces and deletes an A rrset and a TXT rrset at a generated name in the
/// zone the maintainer names, and deletes exactly those two rrsets afterwards, also when the body
/// failed. The name is new, so nothing else lives there. After each create, after the replacement
/// and after each delete, the zone's name servers are asked for the set (`common::live::dns`).
/// Both sets are written with the smallest TTL the client accepts, so that a name server which
/// keeps an answer for the TTL it had does not outlast the wait.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_cloudflare_record_round_trip() {
    common::live::log();
    let settings = live_env("ZONEWRIGHT_LIVE_CLOUDFLARE_SETTINGS");
    let credentials = live_env("ZONEWRIGHT_LIVE_CLOUDFLARE_CREDENTIALS");
    let zone = dn(&live_env("ZONEWRIGHT_LIVE_CLOUDFLARE_ZONE"));
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = Arc::new(
        AnyProvider::from_json(
            ProviderId::Cloudflare,
            &settings,
            &SecretString::from(credentials),
            &ctx,
        )
        .unwrap(),
    );
    let tag = random_u64();
    let name = zone.prepend(&format!("_zw-live-{tag:016x}")).unwrap();
    let set = |rtype: RecordType, ttl: Option<u32>, texts: &[&str]| {
        RrSet::new(
            name.clone(),
            rtype,
            ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
            texts.iter().map(|t| rd(rtype, t)),
        )
        .unwrap()
    };
    let a1 = set(RecordType::A, Some(60), &["192.0.2.1", "192.0.2.2"]);
    let a2 = set(RecordType::A, None, &["192.0.2.2", "192.0.2.3"]);
    let txt = set(RecordType::TXT, Some(60), &["\"zw live record\""]);
    common::live::announce("record_round_trip", &[&name]);

    let body = {
        let (client, zone, name) = (client.clone(), zone.clone(), name.clone());
        let (a1, a2, txt) = (a1.clone(), a2.clone(), txt.clone());
        tokio::spawn(async move {
            let served = |rtype: RecordType, records: &[RecordData]| {
                common::live::dns(
                    ProviderId::Cloudflare,
                    &zone,
                    &name,
                    rtype,
                    common::live::Dns::Exact(records.to_vec()),
                )
            };
            assert_eq!(
                common::live::settle_set(
                    "record_round_trip",
                    "create",
                    &client,
                    &zone,
                    &a1,
                    SetOutcome::Created,
                    || { client.set_rrset(&zone, &a1, Expect::Absent) }
                )
                .await
                .unwrap(),
                SetOutcome::Created
            );
            let read = client
                .get_rrset(&zone, &name, RecordType::A)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(read, a1);
            served(RecordType::A, a1.records()).await;
            common::live::stop_if_rate_refused("record_round_trip");
            assert_eq!(
                client.set_rrset(&zone, &a1, Expect::Any).await.unwrap(),
                SetOutcome::Unchanged
            );
            assert_eq!(
                common::live::settle_set(
                    "record_round_trip",
                    "replacement",
                    &client,
                    &zone,
                    &a2,
                    SetOutcome::Replaced,
                    || { client.set_rrset(&zone, &a2, Expect::Matches(&read)) }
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
            assert!(read.same_records(&a2));
            assert_eq!(read.ttl(), a1.ttl());
            served(RecordType::A, a2.records()).await;
            assert_eq!(
                common::live::settle_set(
                    "record_round_trip",
                    "create",
                    &client,
                    &zone,
                    &txt,
                    SetOutcome::Created,
                    || { client.set_rrset(&zone, &txt, Expect::Absent) }
                )
                .await
                .unwrap(),
                SetOutcome::Created
            );
            let listing = client.list_rrsets(&zone).await.unwrap();
            assert!(listing.rrsets.contains(&txt), "{:?}", listing.rrsets);
            served(RecordType::TXT, txt.records()).await;
            assert_eq!(
                common::live::settle_delete(
                    "record_round_trip",
                    "delete",
                    &client,
                    &zone,
                    &name,
                    RecordType::A,
                    DeleteOutcome::Deleted,
                    || { client.delete_rrset(&zone, &name, RecordType::A, Expect::Matches(&read)) }
                )
                .await
                .unwrap(),
                DeleteOutcome::Deleted
            );
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                None
            );
            served(RecordType::A, &[]).await;
            assert_eq!(
                common::live::settle_delete(
                    "record_round_trip",
                    "delete",
                    &client,
                    &zone,
                    &name,
                    RecordType::TXT,
                    DeleteOutcome::Deleted,
                    || {
                        client.delete_rrset(&zone, &name, RecordType::TXT, Expect::Matches(&txt))
                    }
                )
                .await
                .unwrap(),
                DeleteOutcome::Deleted
            );
            served(RecordType::TXT, &[]).await;
        })
    };
    let outcome = common::live::body_ended("record_round_trip", &[&name], body.await);

    // Cleanup: the two rrsets of the generated name, which only this test wrote to.
    let mut cleanup = Vec::new();
    for rtype in [RecordType::A, RecordType::TXT] {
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

/// `common::live::dns` as a result instead of a panic, so that a test which collects its
/// findings goes on after a name the servers do not serve as expected. The helper prints each
/// server's last answer itself.
async fn live_served(
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    expected: common::live::Dns,
) -> bool {
    let (zone, name) = (zone.clone(), name.clone());
    tokio::spawn(async move {
        common::live::dns(ProviderId::Cloudflare, &zone, &name, rtype, expected).await;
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

/// What the name servers are asked about a set the API holds (`present`) or no longer holds.
///
/// Every type but CAA: exactly the set, or no such rrset. CAA: the records are in the answer, or
/// none of them is, because the provider's name servers may add CAA records of their own to a
/// name that has one: "Cloudflare adds CAA records automatically when you have Universal SSL and
/// add any CAA records to your zone", and "these records will not appear in the Cloudflare
/// dashboard" (<https://developers.cloudflare.com/ssl/edge-certificates/caa-records/>, read on
/// 2026-12-07). The printed answers show whether they did.
fn live_question(set: &RrSet, present: bool) -> common::live::Dns {
    let records = set.records().to_vec();
    match (set.rtype(), present) {
        (RecordType::CAA, true) => common::live::Dns::Present(records),
        (RecordType::CAA, false) => common::live::Dns::Absent(records),
        (_, true) => common::live::Dns::Exact(records),
        (_, false) => common::live::Dns::Exact(Vec::new()),
    }
}

/// The TTL a new rrset gets when the caller states none: the `ttl` of the settings the live
/// tests run with (120 when they have none; `1` and `"provider_default"` are the provider's
/// default).
fn live_setting_ttl() -> RrsetTtl {
    let settings: serde_json::Value =
        serde_json::from_str(&live_env("ZONEWRIGHT_LIVE_CLOUDFLARE_SETTINGS")).unwrap();
    match settings.get("ttl") {
        None => RrsetTtl::from_secs(120).unwrap(),
        Some(ttl) if ttl == 1 || ttl == "provider_default" => RrsetTtl::ProviderDefault,
        Some(ttl) => RrsetTtl::from_secs(u32::try_from(ttl.as_u64().unwrap()).unwrap()).unwrap(),
    }
}

/// What `live_cloudflare_assumptions` and its twin write: the sets of every type, under one
/// generated label `<prefix>-<16 hex digits>` of `zone`, and the two sets of the experiment under a
/// second one.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    base: DomainName,
    tag: String,
    sets: Vec<RrSet>,
    txt_kept: Vec<Txt>,
    experiment: [RrSet; 2],
    /// Every name and type a step may write at, the refused writes included.
    created: Vec<(DomainName, RecordType)>,
    /// The TTL a set written without one gets: the `ttl` of the client's settings.
    setting_ttl: RrsetTtl,
}

/// `labels` (one or more, dot-separated; empty for the label itself) below `base`.
fn owner_of(base: &DomainName, labels: &str) -> DomainName {
    labels
        .rsplit('.')
        .filter(|label| !label.is_empty())
        .fold(base.clone(), |name, label| name.prepend(label).unwrap())
}

impl Plan {
    fn new(zone: &DomainName, prefix: &str, setting_ttl: RrsetTtl) -> Plan {
        /// The smallest TTL the client accepts.
        const TTL: u32 = 60;
        let id = ProviderId::Cloudflare;
        let zone = zone.clone();
        let capabilities = id.meta().capabilities;
        let tag = format!("{:016x}", random_u64());
        let base = zone.prepend(&format!("{prefix}-{tag}")).unwrap();
        assert_ne!(base, zone);
        // `prepend` takes one label, and some of the names below have two or three.
        let owner = {
            let base = base.clone();
            move |labels: &str| {
                labels
                    .rsplit('.')
                    .filter(|label| !label.is_empty())
                    .fold(base.clone(), |name, label| name.prepend(label).unwrap())
            }
        };
        let short = Some(RrsetTtl::from_secs(TTL).unwrap());
        let automatic = Some(RrsetTtl::ProviderDefault);
        let set = |labels: &str, rtype: RecordType, ttl: Option<RrsetTtl>, texts: &[String]| {
            RrSet::new(
                owner(labels),
                rtype,
                ttl,
                texts.iter().map(|t| rd(rtype, t)),
            )
            .unwrap()
        };
        let texts = |texts: &[&str]| texts.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>();
        let host = owner("host");
        // The first value is the one a replacement changes; the others stay.
        let txt_kept = [
            txt(&format!("v=DKIM1; k=rsa; p={tag}")),
            txt(&"z".repeat(300)),
            txt(&format!("zw-live-{tag}-say-\"hi\"")),
            txt(&format!("zw-live-{tag}-back\\slash")),
            txt(&format!("zw-live-{tag}-caf\u{e9}")),
            txt(&format!(" zw-live-{tag}  spaces ")),
        ];
        let txt_values: Vec<Txt> = [txt(&format!("zw-live-{tag}-a"))]
            .into_iter()
            .chain(txt_kept.iter().cloned())
            .collect();
        let sets: Vec<RrSet> = vec![
            // The address of the name the targets inside the zone point at; written first.
            set(
                "host",
                RecordType::A,
                short,
                &texts(&["192.0.2.1", "192.0.2.2"]),
            ),
            set("*.wild", RecordType::A, short, &texts(&["192.0.2.20"])),
            set(
                "v6",
                RecordType::AAAA,
                short,
                &texts(&["2001:db8::10", "2001:db8::11"]),
            ),
            set(
                "",
                RecordType::CAA,
                short,
                &texts(&[
                    "0 issue \"letsencrypt.org\"",
                    "0 issuewild \"ca.example.net\"",
                    "0 iodef \"mailto:security@example.net\"",
                ]),
            ),
            set(
                "caa-critical",
                RecordType::CAA,
                short,
                &texts(&["128 issue \"ca.example.net\""]),
            ),
            set(
                "caa-params",
                RecordType::CAA,
                short,
                &texts(&["0 issue \"ca.example.net; account=12345\""]),
            ),
            set(
                "alias",
                RecordType::CNAME,
                short,
                &texts(&["target.example.net."]),
            ),
            set("alias-in", RecordType::CNAME, short, &[host.to_string()]),
            set("alias-apex", RecordType::CNAME, short, &[zone.to_string()]),
            set(
                "mx",
                RecordType::MX,
                short,
                &[format!("10 {host}"), "20 mx.example.net.".to_owned()],
            ),
            set("mx-apex", RecordType::MX, short, &[format!("10 {zone}")]),
            // A name server outside the zone and one inside it that has an address record.
            set(
                "sub",
                RecordType::NS,
                short,
                &[host.to_string(), "ns.zw-live.example.net.".to_owned()],
            ),
            set("sub-apex", RecordType::NS, short, &[zone.to_string()]),
            // DS at the delegation `sub` (its NS set is written above): taken there, refused at a
            // name without NS (code 9210; step 7), observed on 2026-12-09.
            set(
                "sub",
                RecordType::DS,
                short,
                &[
                    format!("12345 13 2 {}", "0123456789abcdef".repeat(4)),
                    format!("54321 8 2 {}", "fedcba9876543210".repeat(4)),
                ],
            ),
            set(
                "ptr",
                RecordType::PTR,
                short,
                &[host.to_string(), "ptr.example.net.".to_owned()],
            ),
            set(
                "_svc._tcp",
                RecordType::SRV,
                short,
                &[
                    format!("10 20 5060 {host}"),
                    "20 0 5061 sip.example.net.".to_owned(),
                ],
            ),
            set(
                "_apex._tcp",
                RecordType::SRV,
                short,
                &[format!("10 20 5060 {zone}")],
            ),
            set(
                "_443._tcp.tls",
                RecordType::TLSA,
                short,
                &[
                    format!("3 1 1 {}", "ab".repeat(32)),
                    format!("2 0 1 {}", "cd".repeat(32)),
                ],
            ),
            RrSet::new(
                owner("txt"),
                RecordType::TXT,
                short,
                txt_values.iter().map(|v| v.to_data().unwrap()),
            )
            .unwrap(),
            // The forms and types observed against the live API on 2026-12-08 and written since.
            set(
                "sshfp",
                RecordType::SSHFP,
                short,
                &[
                    format!("4 2 {}", "ab".repeat(32)),
                    format!("1 1 {}", "cd".repeat(20)),
                ],
            ),
            set(
                "https",
                RecordType::HTTPS,
                short,
                &texts(&["1 . alpn=\"h2\""]),
            ),
            set(
                "https2",
                RecordType::HTTPS,
                short,
                &texts(&["1 svc.example.net. alpn=\"h2,h3\" port=8443"]),
            ),
            set(
                "_svc.svcb",
                RecordType::SVCB,
                short,
                &texts(&["1 svc.example.net. port=8443"]),
            ),
            set(
                "https3",
                RecordType::HTTPS,
                short,
                &texts(&["1 . alpn=\"h2\" ipv4hint=192.0.2.1 ipv6hint=2001:db8::1"]),
            ),
            set(
                "https4",
                RecordType::HTTPS,
                short,
                &texts(&["1 . mandatory=alpn alpn=\"h2\" no-default-alpn"]),
            ),
            set("mx-null", RecordType::MX, short, &texts(&["0 ."])),
            set("_none._tcp", RecordType::SRV, short, &texts(&["0 0 0 ."])),
            set(
                "caa-utf8",
                RecordType::CAA,
                short,
                &texts(&["0 issue \"\\195\\169.example.net\""]),
            ),
            RrSet::new(
                owner("txt-octets"),
                RecordType::TXT,
                short,
                [
                    b"zw-\0nul".to_vec(),
                    b"zw-\x01ctl".to_vec(),
                    b"zw-\ttab".to_vec(),
                    vec![b'z', b'w', 0x80, 0xff],
                    "\u{e9}".repeat(150).into_bytes(),
                ]
                .into_iter()
                .map(|octets| Txt::new(octets).unwrap().to_data().unwrap()),
            )
            .unwrap(),
            set("ttl-setting", RecordType::A, None, &texts(&["192.0.2.30"])),
            set(
                "ttl-auto",
                RecordType::A,
                automatic,
                &texts(&["192.0.2.31"]),
            ),
        ];
        // Every type the capabilities say the client writes has a set.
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
            assert!(s.name() != &zone, "a set at the zone itself");
        }
        // The experiment of step 10, under a label of its own.
        let experiment_base = zone
            .prepend(&format!("{prefix}-{:016x}", random_u64()))
            .unwrap();
        assert_ne!(experiment_base, base);
        let experiment = [
            RrSet::new(
                experiment_base.prepend("asked-first").unwrap(),
                RecordType::A,
                short,
                [rd(RecordType::A, "192.0.2.40")],
            )
            .unwrap(),
            RrSet::new(
                experiment_base.prepend("*").unwrap(),
                RecordType::A,
                short,
                [rd(RecordType::A, "192.0.2.41")],
            )
            .unwrap(),
        ];
        // Names of the steps that expect a refusal or add values; cleaned up like the sets. The
        // refused writes are cleaned up too, in case the client sends one after all.
        let unsupported = owner("unsupported");
        let extra = [
            (owner("txt-refused"), RecordType::TXT),
            (owner("mx-refused"), RecordType::MX),
            (owner("_refused._tcp"), RecordType::SRV),
            (owner("caa-refused"), RecordType::CAA),
            (owner("https-refused"), RecordType::HTTPS),
            (owner("race"), RecordType::TXT),
            (unsupported, RecordType::DS),
        ];
        let mut created: Vec<(DomainName, RecordType)> =
            sets.iter().map(|s| (s.name().clone(), s.rtype())).collect();
        created.extend(extra.iter().cloned());
        created.push((common::live::kept_txt_name(&base), RecordType::TXT));
        created.extend(experiment.iter().map(|s| (s.name().clone(), s.rtype())));
        // DS sets are deleted before the NS sets of their names, as the probe of 2026-12-09
        // deleted them (whether Cloudflare deletes an NS set under a DS was not tried).
        created.sort_by_key(|(_, rtype)| *rtype != RecordType::DS);
        Plan {
            zone,
            base,
            tag,
            sets,
            txt_kept: txt_kept.to_vec(),
            experiment,
            created,
            setting_ttl,
        }
    }
}

/// The items of the assumptions (`TESTING_PROVIDERS.md`, section 6), run by
/// `live_cloudflare_assumptions` against the live API and by
/// `cloudflare_assumptions_steps_hold_against_the_mock` against the mock. Returns what did not
/// hold. `dns` asks the zone's name servers; without it every question is printed as not asked.
/// The documentation of the live test says what each item does.
// The output of a run is its record.
#[allow(clippy::print_stderr, clippy::too_many_lines)]
async fn assumptions_steps(
    plan: Plan,
    client: Arc<AnyProvider>,
    other: Arc<AnyProvider>,
    requests: Requests,
    dns: bool,
) -> Vec<String> {
    const TEST: &str = "assumptions";
    /// Name-server questions that may fail before the rest are skipped.
    const DNS_FAILURES: usize = 2;
    /// The smallest TTL the client accepts.
    const TTL: u32 = 60;
    let Plan {
        zone,
        base,
        tag,
        sets,
        txt_kept,
        experiment,
        setting_ttl,
        ..
    } = plan;
    let owner = |labels: &str| owner_of(&base, labels);
    let short = Some(RrsetTtl::from_secs(TTL).unwrap());
    let automatic = Some(RrsetTtl::ProviderDefault);
    let log = &requests;
    let start = log.mark();
    let live_sent = |mark: usize| requests.sent(mark);
    let live_writes = |mark: usize| requests.writes(mark);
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
    // Asks the name servers, unless too many questions failed already.
    macro_rules! served {
        ($set:expr, $present:expr, $when:expr) => {{
            let set: &RrSet = $set;
            let what = format!("{} {} {}", set.name(), set.rtype(), $when);
            if !dns {
                eprintln!("live: dns: NOT ASKED for {what} (no name servers in this run)");
            } else if dns_failures >= DNS_FAILURES {
                note(
                    false,
                    format!("not asked at the name servers ({what}): earlier waits failed"),
                );
            } else if !live_served(&zone, set.name(), set.rtype(), live_question(set, $present))
                .await
            {
                dns_failures += 1;
                note(
                    false,
                    format!("the name servers do not answer as expected: {what}"),
                );
            }
        }};
    }
    let host = owner("host");
    let data = |rtype: RecordType, text: &str| rd(rtype, text);

    // 1. The zone itself, read only.
    let report = client.check([&zone]).await.unwrap();
    assert!(
        report.credentials_verified && report.zones[0].found,
        "{report:?}"
    );
    let apex_ns = client.get_rrset(&zone, &zone, RecordType::NS).await;
    eprintln!("live: {TEST}: the zone's NS rrset reads as {apex_ns:?}");
    note(
        apex_ns.is_ok(),
        "the read of the zone's NS rrset failed".to_owned(),
    );
    match &apex_ns {
        // A set the API lists is what the name servers must serve.
        Ok(Some(apex_ns)) => {
            note(
                apex_ns.records().iter().all(RecordData::is_canonical),
                "the zone's NS rrset holds non-canonical data".to_owned(),
            );
            served!(apex_ns, true, "at the zone, as the API lists it");
        }
        Ok(None) => eprintln!(
            "live: {TEST}: the API lists no NS record at the zone (the name servers the \
                     provider assigned to it are not records), so there is no set to ask the \
                     name servers for; not covered"
        ),
        Err(_) => {}
    }

    // 2. Every set: created, read back equal and canonical, unchanged on a repeat.
    // `written` holds each set as the API is expected to hold it from here on.
    let mut written: Vec<RrSet> = Vec::new();
    for set in &sets {
        let (name, rtype) = (set.name(), set.rtype());
        let expected = set.clone().with_ttl(set.ttl().or(Some(setting_ttl)));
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
            "live: {TEST}: create {name} {rtype} TTL {:?} {:?}: {outcome:?}, sent {}",
            set.ttl(),
            set.records(),
            live_sent(mark)
        );
        if !note(
            matches!(outcome, Ok(SetOutcome::Created)),
            format!("create {name} {rtype}: {outcome:?}"),
        ) {
            continue;
        }
        let writes = live_writes(mark);
        note(
            writes.len() == set.records().len() && writes.iter().all(|m| m == "POST"),
            format!("create {name} {rtype} is not one POST per record: {writes:?}"),
        );
        written.push(expected.clone());
        let mark = log.mark();
        let read = client.get_rrset(&zone, name, rtype).await;
        eprintln!(
            "live: {TEST}: read {name} {rtype}: {read:?}, sent {}",
            live_sent(mark)
        );
        let equal = matches!(&read, Ok(Some(read)) if read.same_records(set)
                    && read.records().iter().all(RecordData::is_canonical));
        note(
            equal,
            format!("{name} {rtype} does not read back as written: {read:?}"),
        );
        if let Ok(Some(read)) = &read {
            note(
                read.ttl() == expected.ttl(),
                format!(
                    "{name} {rtype} written with TTL {:?} reads {:?}, expected {:?}",
                    set.ttl(),
                    read.ttl(),
                    expected.ttl()
                ),
            );
        }
        if !equal {
            continue;
        }
        let mark = log.mark();
        common::live::stop_if_rate_refused(TEST);
        let repeat = client.set_rrset(&zone, set, Expect::Any).await;
        eprintln!(
            "live: {TEST}: repeat {name} {rtype}: {repeat:?}, sent {}",
            live_sent(mark)
        );
        note(
            matches!(repeat, Ok(SetOutcome::Unchanged)) && live_writes(mark).is_empty(),
            format!("a repeat of {name} {rtype} is not unchanged: {repeat:?}"),
        );
    }

    // 3. The listing of the zone.
    let mark = log.mark();
    let listing = client.list_rrsets(&zone).await;
    eprintln!(
        "live: {TEST}: the listing: {:?}, sent {}",
        listing
            .as_ref()
            .map(|l| (l.rrsets.len(), l.skipped.len()))
            .map_err(ToString::to_string),
        live_sent(mark)
    );
    match &listing {
        Ok(listing) => {
            let suffix = format!(".{}", base.as_str());
            for skipped in &listing.skipped {
                eprintln!(
                    "live: {TEST}: the listing skipped {} {}: {:?}",
                    skipped.name, skipped.type_name, skipped.reason
                );
            }
            let below: Vec<&RrSet> = listing
                .rrsets
                .iter()
                .filter(|l| l.name() == &base || l.name().as_str().ends_with(&suffix))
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
                    below.contains(&set),
                    format!(
                        "{} {} is not in the listing as written, with its TTL",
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
        if set.rtype() == RecordType::NS {
            eprintln!(
                "live: dns: SKIPPED for {} NS (a delegation is answered with a referral)",
                set.name()
            );
            continue;
        }
        served!(set, true, "as created");
    }

    // 5. A change of the TTL alone: one `PATCH` per record, the value untouched.
    let longer = Some(RrsetTtl::from_secs(120).unwrap());
    let mut ttl_steps: Vec<(&str, RecordType, Option<RrsetTtl>)> = Vec::new();
    for (labels, rtype) in [
        ("host", RecordType::A),
        ("v6", RecordType::AAAA),
        ("mx", RecordType::MX),
        ("sub", RecordType::NS),
        ("ptr", RecordType::PTR),
        ("_svc._tcp", RecordType::SRV),
        ("", RecordType::CAA),
        ("_443._tcp.tls", RecordType::TLSA),
        ("txt", RecordType::TXT),
        ("alias", RecordType::CNAME),
        ("sshfp", RecordType::SSHFP),
        ("https2", RecordType::HTTPS),
    ] {
        ttl_steps.push((labels, rtype, longer));
        ttl_steps.push((labels, rtype, short));
    }
    // The provider's default into an explicit TTL, and an explicit one into the
    // provider's default, on the set that exists for it: no later step changes its
    // records, and it is asked for last after the deletes.
    ttl_steps.push(("ttl-auto", RecordType::A, short));
    ttl_steps.push(("ttl-auto", RecordType::A, automatic));
    for (labels, rtype, ttl) in ttl_steps {
        let name = owner(labels);
        let Some(slot) = written
            .iter_mut()
            .find(|w| w.name() == &name && w.rtype() == rtype)
        else {
            continue;
        };
        let retuned = slot.clone().with_ttl(ttl);
        let mark = log.mark();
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
            "live: {TEST}: TTL alone on {name} {rtype}, {:?} to {ttl:?}: {outcome:?}, \
                     sent {}",
            slot.ttl(),
            live_sent(mark)
        );
        let writes = live_writes(mark);
        let read = client.get_rrset(&zone, &name, rtype).await;
        eprintln!("live: {TEST}: after the TTL change {name} {rtype} reads {read:?}");
        let ok = matches!(outcome, Ok(SetOutcome::Replaced))
            && matches!(&read, Ok(Some(read)) if read == &retuned);
        note(
            ok,
            format!(
                "a change of the TTL of {name} {rtype} to {ttl:?} did not leave the set \
                         with its records and the new TTL: {outcome:?}, then {read:?}"
            ),
        );
        note(
            writes.len() == retuned.records().len() && writes.iter().all(|m| m == "PATCH"),
            format!(
                "a change of the TTL of {name} {rtype} is not one PATCH per record: \
                         {writes:?}"
            ),
        );
        // Whatever the read shows is what the next step starts from.
        if let Ok(Some(read)) = &read {
            *slot = slot.clone().with_ttl(read.ttl());
        }
        if ok && ttl == automatic {
            let mark = log.mark();
            common::live::stop_if_rate_refused(TEST);
            let repeat = client.set_rrset(&zone, &retuned, Expect::Any).await;
            eprintln!(
                "live: {TEST}: repeat of the provider's default TTL on {name} {rtype}: \
                         {repeat:?}, sent {}",
                live_sent(mark)
            );
            note(
                matches!(repeat, Ok(SetOutcome::Unchanged)) && live_writes(mark).is_empty(),
                format!(
                    "a repeat of the provider's default TTL on {name} {rtype} is not \
                             unchanged: {repeat:?}"
                ),
            );
        }
    }
    // Every type whose change of the TTL alone is a `PATCH` that must leave the record's
    // other fields as they were.
    for (labels, rtype) in [
        ("v6", RecordType::AAAA),
        ("mx", RecordType::MX),
        ("sub", RecordType::NS),
        ("ptr", RecordType::PTR),
        ("_svc._tcp", RecordType::SRV),
        ("", RecordType::CAA),
        ("_443._tcp.tls", RecordType::TLSA),
    ] {
        let name = owner(labels);
        if rtype == RecordType::NS {
            eprintln!(
                "live: dns: SKIPPED for {name} NS after the TTL changes (a delegation is \
                         answered with a referral)"
            );
            continue;
        }
        if let Some(set) = written
            .iter()
            .find(|w| w.name() == &name && w.rtype() == rtype)
        {
            served!(set, true, "after the TTL changes");
        }
    }

    // 6. Replacements without a TTL: the set keeps the one it has.
    let replacements: Vec<(&str, RecordType, Vec<RecordData>)> = vec![
        (
            "host",
            RecordType::A,
            vec![
                data(RecordType::A, "192.0.2.2"),
                data(RecordType::A, "192.0.2.3"),
            ],
        ),
        (
            "alias",
            RecordType::CNAME,
            vec![data(RecordType::CNAME, host.as_str())],
        ),
        (
            "mx",
            RecordType::MX,
            vec![
                data(RecordType::MX, &format!("30 {host}")),
                data(RecordType::MX, "20 mx.example.net."),
            ],
        ),
        (
            "_svc._tcp",
            RecordType::SRV,
            vec![
                data(RecordType::SRV, &format!("10 20 5062 {host}")),
                data(RecordType::SRV, "20 0 5061 sip.example.net."),
            ],
        ),
        (
            "txt",
            RecordType::TXT,
            [txt(&format!("zw-live-{tag}-b"))]
                .iter()
                .chain(&txt_kept)
                .map(|v| v.to_data().unwrap())
                .collect(),
        ),
        (
            "",
            RecordType::CAA,
            vec![
                data(RecordType::CAA, "0 issue \"letsencrypt.org\""),
                data(RecordType::CAA, "0 issuewild \";\""),
            ],
        ),
        // The other writable types (audit P3-04): one member kept, one changed.
        (
            "v6",
            RecordType::AAAA,
            vec![
                data(RecordType::AAAA, "2001:db8::11"),
                data(RecordType::AAAA, "2001:db8::12"),
            ],
        ),
        (
            "sub",
            RecordType::NS,
            vec![
                data(RecordType::NS, host.as_str()),
                data(RecordType::NS, "ns2.zw-live.example.net."),
            ],
        ),
        (
            "ptr",
            RecordType::PTR,
            vec![
                data(RecordType::PTR, host.as_str()),
                data(RecordType::PTR, "ptr2.example.net."),
            ],
        ),
        (
            "sub",
            RecordType::DS,
            vec![
                data(
                    RecordType::DS,
                    &format!("12345 13 2 {}", "0123456789abcdef".repeat(4)),
                ),
                data(
                    RecordType::DS,
                    &format!("54321 13 2 {}", "fedcba9876543210".repeat(4)),
                ),
            ],
        ),
        (
            "_443._tcp.tls",
            RecordType::TLSA,
            vec![
                data(RecordType::TLSA, &format!("3 1 1 {}", "ab".repeat(32))),
                data(RecordType::TLSA, &format!("2 0 1 {}", "ef".repeat(32))),
            ],
        ),
        (
            "sshfp",
            RecordType::SSHFP,
            vec![
                data(RecordType::SSHFP, &format!("4 2 {}", "ab".repeat(32))),
                data(RecordType::SSHFP, &format!("1 1 {}", "ef".repeat(20))),
            ],
        ),
        (
            "https2",
            RecordType::HTTPS,
            vec![data(RecordType::HTTPS, "2 svc.example.net. alpn=\"h3\"")],
        ),
        (
            "_svc.svcb",
            RecordType::SVCB,
            vec![data(RecordType::SVCB, "1 svc.example.net. port=8444")],
        ),
    ];
    for (labels, rtype, records) in replacements {
        let name = owner(labels);
        let Some(slot) = written
            .iter_mut()
            .find(|w| w.name() == &name && w.rtype() == rtype)
        else {
            continue;
        };
        let after = RrSet::new(name.clone(), rtype, None, records).unwrap();
        let mark = log.mark();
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
            live_sent(mark)
        );
        let writes = live_writes(mark);
        let read = client.get_rrset(&zone, &name, rtype).await;
        eprintln!("live: {TEST}: after the replacement {name} {rtype} reads {read:?}");
        let ok = matches!(outcome, Ok(SetOutcome::Replaced))
            && matches!(&read, Ok(Some(read)) if read.same_records(&after));
        note(
            ok,
            format!("the replacement of {name} {rtype} did not hold: {outcome:?}"),
        );
        if let Ok(Some(read)) = &read {
            note(
                read.ttl() == slot.ttl(),
                format!(
                    "{name} {rtype} replaced without a TTL reads {:?}, the set had {:?}",
                    read.ttl(),
                    slot.ttl()
                ),
            );
        }
        let first_delete = writes.iter().position(|m| m == "DELETE");
        let last_create = writes.iter().rposition(|m| m == "POST");
        note(
            if rtype == RecordType::CNAME {
                writes == ["PATCH"]
            } else {
                !matches!((last_create, first_delete), (Some(c), Some(d)) if d < c)
            },
            format!(
                "the replacement of {name} {rtype} is not one PATCH (CNAME) or creates \
                         before deletes: {writes:?}"
            ),
        );
        if !ok {
            continue;
        }
        // What the set holds from here on, for the steps below.
        *slot = after.with_ttl(slot.ttl());
        let set = slot.clone();
        if rtype == RecordType::NS {
            eprintln!(
                "live: dns: NOT APPLICABLE for {name} NS as replaced (a delegation is answered \
                 with a referral)"
            );
        } else {
            served!(&set, true, "as replaced");
        }
    }

    // 7. What the client refuses before it writes.
    let (refused_txt, refused_mx, refused_srv, refused_caa, refused_https) = (
        owner("txt-refused"),
        owner("mx-refused"),
        owner("_refused._tcp"),
        owner("caa-refused"),
        owner("https-refused"),
    );
    let odd_values = [("no octet", Txt::new(Vec::new()).unwrap())];
    for (what, value) in &odd_values {
        let set = RrSet::new(
            refused_txt.clone(),
            RecordType::TXT,
            short,
            [value.to_data().unwrap()],
        )
        .unwrap();
        let mark = log.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(&zone, &set, Expect::Any).await;
        eprintln!(
            "live: {TEST}: a TXT value with {what} through set_rrset: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            live_sent(mark)
        );
        note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
                && live_writes(mark).is_empty(),
            format!("a TXT value with {what} was not refused before a write"),
        );
        let mark = log.mark();
        let outcome = client
            .add_txt_value(&zone, &refused_txt, value, short)
            .await;
        eprintln!(
            "live: {TEST}: a TXT value with {what} through add_txt_value: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            live_sent(mark)
        );
        note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
                && log.since(mark).is_empty(),
            format!("a TXT value with {what} was not refused by add_txt_value"),
        );
    }
    for (name, rtype, text) in [
        (&refused_mx, RecordType::MX, "10 ."),
        (&refused_srv, RecordType::SRV, "1 0 5060 ."),
        (
            &refused_caa,
            RecordType::CAA,
            "0 issue \"a\\\\b.example.net\"",
        ),
        (
            &refused_https,
            RecordType::HTTPS,
            "1 . alpn=\"h2\" ipv4hint=192.0.2.1,192.0.2.2",
        ),
    ] {
        let set = RrSet::new(name.clone(), rtype, short, [data(rtype, text)]).unwrap();
        let mark = log.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(&zone, &set, Expect::Any).await;
        eprintln!(
            "live: {TEST}: {rtype} {text:?} through set_rrset: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            live_sent(mark)
        );
        note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
                && live_writes(mark).is_empty(),
            format!("{rtype} {text:?} was not refused before a write"),
        );
    }
    {
        // DS at a name without an NS set: the provider refuses it (code 9210, observed on
        // 2026-12-09), which the client reports as `InvalidInput` with that code; nothing is
        // left at the name.
        let rtype = RecordType::DS;
        let text = format!("12345 13 2 {}", "ab".repeat(32));
        let set = RrSet::new(owner("unsupported"), rtype, short, [rd(rtype, &text)]).unwrap();
        let mark = log.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client
            .set_rrset(&zone, &set, Expect::Any)
            .await
            .inspect_err(common::live::note);
        eprintln!(
            "live: {TEST}: a {rtype} rrset at a name without NS: {:?}, sent {}",
            outcome
                .as_ref()
                .map_err(|e| (e.kind(), e.provider_code().cloned())),
            live_sent(mark)
        );
        note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput
                && e.provider_code().map(|c| c.as_str()) == Some("9210")),
            format!("a {rtype} rrset without NS at its name was not refused with code 9210"),
        );
        common::live::stop_if_rate_refused(TEST);
        let read = client.get_rrset(&zone, &owner("unsupported"), rtype).await;
        note(
            matches!(read, Ok(None)),
            format!("a {rtype} rrset refused for want of NS reads {read:?}"),
        );
    }

    // 8. TXT value operations.
    let txt_name = owner("txt");
    if let Some(txt_set) = written
        .iter()
        .find(|w| w.name() == &txt_name && w.rtype() == RecordType::TXT)
        .cloned()
    {
        // A value the value operations refused until the forms were observed.
        let joined = txt(&format!("zw-live {tag} \"joined\" back\\slash caf\u{e9}"));
        let mark = log.mark();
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
            live_sent(mark)
        );
        note(
            matches!(added, Ok(AddOutcome::Appended)) && live_writes(mark) == ["POST"],
            format!("a value added to the TXT set: {added:?}"),
        );
        let with_joined = RrSet::new(
            txt_name.clone(),
            RecordType::TXT,
            txt_set.ttl(),
            txt_set
                .records()
                .iter()
                .cloned()
                .chain([joined.to_data().unwrap()]),
        )
        .unwrap();
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: with the value {txt_name} TXT reads {read:?}");
        let holds = matches!(&read, Ok(Some(read)) if read == &with_joined);
        note(
            holds,
            "the TXT set does not hold its values and the added one with the TTL of the \
                     set"
            .to_owned(),
        );
        if holds {
            served!(&with_joined, true, "with the added value");
        }
        let mark = log.mark();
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
            live_sent(mark)
        );
        note(
            matches!(removed, Ok(RemoveOutcome::Removed)) && live_writes(mark) == ["DELETE"],
            format!("the value removed from the TXT set: {removed:?}"),
        );
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        note(
            matches!(&read, Ok(Some(read)) if read == &txt_set),
            format!("after the removal the TXT set reads {read:?}"),
        );
    }
    // One value added by two clients that share no lock: what does the API answer to a
    // create of a record that exists already?
    let race_name = owner("race");
    let race_value = txt(&format!("zw-live-{tag}-race"));
    let mark = log.mark();
    let (a, b) = tokio::join!(
        client.add_txt_value(&zone, &race_name, &race_value, short),
        other.add_txt_value(&zone, &race_name, &race_value, short),
    );
    eprintln!(
        "live: {TEST}: one value added at {race_name} TXT by two clients at once: {a:?} \
                 and {b:?}, sent {}",
        live_sent(mark)
    );
    let fine = |o: &Result<AddOutcome, Error>| match o {
        Ok(_) => true,
        Err(e) => e.kind() == ErrorKind::Conflict,
    };
    note(
        fine(&a) && fine(&b) && (a.is_ok() || b.is_ok()),
        format!("one value added by two clients at once: {a:?} and {b:?}"),
    );
    let mark = log.mark();
    common::live::stop_if_rate_refused(TEST);
    let removed = client
        .remove_txt_value(&zone, &race_name, &race_value)
        .await;
    let deletes = live_writes(mark);
    eprintln!(
        "live: {TEST}: the value removed from {race_name} TXT: {removed:?}, sent {}; the \
                 API held {} record(s) with it",
        live_sent(mark),
        deletes.len()
    );
    note(
        matches!(removed, Ok(RemoveOutcome::RrsetDeleted)),
        format!("the value added by two clients was not removed: {removed:?}"),
    );
    let read = client.get_rrset(&zone, &race_name, RecordType::TXT).await;
    note(
        matches!(read, Ok(None)),
        format!("after the removal {race_name} TXT reads {read:?}"),
    );

    // 8a. The TXT strings kept (`TESTING_PROVIDERS.md`, section 6, item 12), at a name of
    // their own, deleted by the step.
    for finding in common::live::kept_txt(
        TEST,
        &client,
        &zone,
        &common::live::kept_txt_name(&base),
        &common::live::kept_txt_forms(255),
        (TTL, 120),
        dns,
        || requests.mark(),
        |mark| !requests.writes(mark).is_empty(),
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
        let mark = log.mark();
        if rtype == RecordType::TXT {
            // Two clients that do not share a lock: both read the records, both delete
            // them, and the slower one is answered that a record is not there.
            let (a, b) = tokio::join!(
                client.delete_rrset(&zone, name, rtype, Expect::Any),
                other.delete_rrset(&zone, name, rtype, Expect::Any),
            );
            eprintln!(
                "live: {TEST}: two deletes of {name} {rtype} at once: {a:?} and {b:?}, \
                         sent {}",
                live_sent(mark)
            );
            let done = |o: &Result<DeleteOutcome, Error>| {
                matches!(o, Ok(DeleteOutcome::Deleted | DeleteOutcome::NotPresent))
            };
            note(
                done(&a) && done(&b),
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
                live_sent(mark)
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
    // The sets that had a longer TTL than the smallest are asked for last.
    let lasting = [owner("ttl-setting"), owner("ttl-auto")];
    let (slow, quick): (Vec<&RrSet>, Vec<&RrSet>) = written
        .iter()
        .filter(|set| set.rtype() != RecordType::NS)
        .partition(|set| lasting.contains(set.name()));
    for set in quick.into_iter().chain(slow) {
        served!(set, false, "after its delete");
    }

    // 10. The experiment: only what the API answers can fail the test here.
    {
        let [asked_first, wildcard] = &experiment;
        let name = asked_first.name();
        eprintln!("live: {TEST}: experiment: {name} A asked for before it exists");
        observe_if(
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
        observe_if(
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
        observe_if(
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
    eprintln!("live: {TEST}: {} requests in all", log.since(start).len());
    failed
}

/// Exercises what the client assumes and the provider's documentation does not show (design
/// section 13, item 17, and the assumptions marked in `src/providers/cloudflare/`), in the zone
/// `ZONEWRIGHT_LIVE_CLOUDFLARE_ZONE` under one generated label
/// `<ZONEWRIGHT_LIVE_CLOUDFLARE_PREFIX>-<16 hex digits>`; it writes nothing at the zone itself.
/// Every step prints what it met (`live: assumptions: ...`), a step that does not meet what the
/// client assumes is noted and the run goes on, and the test fails at its end with the list:
/// one run shows everything.
///
/// Sets that a later step changes or deletes are written with the smallest TTL the client
/// accepts (60), because a name server may serve a changed rrset from a cache for the TTL it had.
/// The two sets that exist for their TTL (the one of the settings, the provider's default) are
/// asked for last after the deletes.
///
/// 1. The zone itself, read only: the connection check, and the NS rrset at the zone as the
///    client reads it (the client's sources say the zone's own NS set is not a record of the
///    API). A set it reads is asked for at the name servers; when the read finds none, a line
///    says so and the zone's NS set is not covered.
/// 2. One rrset or more of every type the capabilities say the client writes (A, AAAA, CAA,
///    CNAME, DS, HTTPS, MX, NS, PTR, SRV, SSHFP, SVCB, TLSA, TXT; DS at the delegation `sub`,
///    after its NS set, deleted before it), each created with `Expect::Absent` by one `POST` per
///    record, read back equal and canonical with `get_rrset`, with the TTL asked for, and
///    `Unchanged` without a write when set again:
///    - names: the label itself, names below it, a wildcard (`*.wild`), `_svc._tcp` and
///      `_443._tcp.tls` below it; a read finds a set only when the `name` and `type` filters of
///      the listing take the name the client sends, and when every listing answer carries
///      `result_info.total_pages`;
///    - sets of two members (A, AAAA, MX, NS, PTR, SRV, TLSA), of three (CAA) and of seven
///      (TXT);
///    - CNAME, MX, NS, PTR and SRV targets outside the zone and inside it, and a CNAME, an MX,
///      an NS and an SRV whose target is the zone itself, all sent without the trailing dot;
///    - CAA with the tags `issue`, `issuewild` and `iodef`, the flags 0 and 128, and a value
///      with a `;` and a space (`data.flags`, `data.tag`, `data.value`);
///    - SRV from `data.priority`, `data.weight`, `data.port`, `data.target` with the whole
///      owner name in `name`; TLSA from `data.usage`, `data.selector`, `data.matching_type`
///      and `data.certificate` in lowercase hex; MX from `content` and `priority`;
///    - TXT values, each written as quoted strings with escapes: a plain one, one with a
///      space, `;` and `=`, one of 300 octets (two quoted strings in `content`), one with
///      double quotes, one with a backslash, one with a character outside ASCII, and one with
///      a space at each end and two in a row; at a name of their own, the forms a probe of
///      2026-12-08 saw stored and served: a zero octet, a control octet, a tab, the octets 0x80 and 0xFF, and
///      UTF-8 text of 300 octets;
///    - the forms and types the same probes saw stored and served: SSHFP (`data.algorithm`,
///      `data.type`, `data.fingerprint`), HTTPS with the target `.` and with a name, SVCB
///      (`data.priority`, `data.target`, `data.value` with `alpn` and `port`), HTTPS with
///      `ipv4hint`, `ipv6hint`, `mandatory` and `no-default-alpn`, a null MX, an SRV
///      "no service" and a CAA value outside ASCII;
///    - TTLs: 60 on most sets, none on one set (the `ttl` of the settings applies) and the
///      provider's default (`ttl: 1`, "automatic") on another, which must read back as the
///      provider's default.
/// 3. `list_rrsets` holds every one of those sets under the same name with the same TTL, and
///    nothing else under the label; what it skipped under the label is printed, as is the number
///    of listing requests (more than one only for a zone of more than 100 records).
/// 4. Every authoritative name server serves each set (`common::live::dns`), the wildcard asked
///    by its own name. This is also the check that the records are not proxied: a create into a
///    new rrset sends no `proxied` field, and a proxied A, AAAA or CNAME record would be
///    answered with the provider's own addresses. CAA sets are asked for as "these records are
///    in the answer" (`live_question`). The NS set is a delegation, which a name server answers
///    with a referral and not with the set, so it is read through the API only. Observed against
///    the live API of Cloudflare on 2026-12-08 (a probe of plain requests): an NS set of two names
///    below a label was answered by both name servers, within 5 s, as a referral (no `aa` flag,
///    no answer, the two NS records with TTL 60 in the authority section).
/// 5. A change of the TTL alone, 60 to 120 and back, on an A, AAAA, MX, NS, PTR, SRV, CAA, TLSA,
///    TXT, CNAME, SSHFP and HTTPS set: one `PATCH` per record with the type and the TTL, which must leave the
///    value and the type's other fields (`priority`, `data`) as they were; then the set created
///    with the provider's default is given an explicit TTL and turned back into the provider's
///    default by `PATCH` with `ttl: 1`, where a repeat is `Unchanged`. Afterwards the name
///    servers still serve the AAAA, MX, PTR, SRV, CAA and TLSA sets (the NS set is read through
///    the API only, as in step 4).
/// 6. Replacements without a TTL, which must keep the TTL of the set, for every type the client
///    writes: an A, an AAAA, an NS, a PTR and a TLSA set that each keep one member and change the
///    other (the `POST` before the `DELETE`), a CNAME target (one `PATCH` in place), an MX set
///    in which one exchange changes only its priority, an SRV set in which one target changes
///    only its port, a TXT set in which one value changes, a CAA set that becomes `issue`
///    with `issuewild ";"`, an SSHFP set that keeps one member, and an HTTPS and an SVCB record
///    whose priority, parameters or port change. Each is asked for at the name servers (the NS set is a delegation,
///    read through the API only).
/// 7. What the client refuses: a TXT value the API refuses (no octet at all) through `set_rrset`
///    (`InvalidInput`, no write) and `add_txt_value` (`InvalidInput`, no request); the root as an
///    MX exchange with a preference other than 0 and as an SRV target with numbers, a CAA value
///    with a backslash (which the API drops) and an HTTPS hint of two addresses, a form that was
///    not observed (`InvalidInput`, no write); a DS rrset at a name without an NS set, which the
///    API refuses (`InvalidInput` with the provider's code 9210, nothing left at the name).
/// 8. TXT value operations: a value with spaces, double quotes, a backslash and a character
///    outside ASCII joins the set the record level wrote with one `POST`, takes
///    the TTL of the set, is served with the others, and leaves with one `DELETE`; then two
///    clients of different contexts add one value at one name at once, which shows what the API
///    answers to a create of a record that exists already (the client's sources document no such
///    refusal): both creates accepted, or one refused and reported as `Conflict`. The number of
///    `DELETE` requests of the removal says how many records there were. Then the TXT strings
///    kept (section 6, item 12; `common::live::kept_txt`) at `txt-kept` below the label: a set
///    of the kept reading with a DNS-SD attribute list of two strings, three one-octet strings,
///    and a string of 255 octets followed by another, read back string for string, `Unchanged`
///    on a repeat, listed in the kept reading and served string for string; its TTL changed to
///    120 in the joined reading with every record's strings kept; a change of the cuts alone
///    written, read back and served; deleted.
/// 9. Deletes: the TXT set by two clients of different contexts at once (one of them may be
///    answered `404`, which the client confirms by a read), every other set by one with
///    `Expect::Matches`; a read at once afterwards finds nothing, and then no name server serves
///    any of them.
///
/// After two questions the name servers did not answer as expected within the wait, the
/// remaining questions are skipped and noted as not asked: each failed one waits for the whole
/// propagation timeout.
///
/// 10. Last, an experiment that only prints and cannot fail the test, under a second generated
///     label of its own (`<prefix>-<16 hex digits>` again): the name servers are asked for an A
///     set at `asked-first` before it exists; then it and a wildcard next to it are created,
///     and each is waited for at the name servers for up to 300 s, with the time every server
///     took printed (`live: assumptions: experiment: ...`). It shows how long the servers keep
///     a negative answer. Only a refused create or delete fails the test there.
///
/// At its end the test prints the number of requests it sent. Every write that ends with an
/// error that may have been applied is settled by a read (`common::live::settle_set`,
/// `settle_delete`, `settle_value`): a `NOTE:` line says so, and only a write that was not applied
/// is sent once more. The items are `assumptions_steps`, which
/// `cloudflare_assumptions_steps_hold_against_the_mock` runs against the mock in every test run.
///
/// Not covered, because a single ordinary account cannot show it or the client never sends it:
/// the values of step 7 (the client refuses to send them; the forms the API refuses were
/// observed with plain requests, see the client's `records.rs`), the raw text of an answer
/// (never printed; the test sees it as the client reads it, and the forms of TXT content were
/// observed with plain requests), a zone identifier gone stale and a zone path that is not hex
/// (observed with plain requests, see the client's `api.rs`), the zone's own NS set when the
/// API lists none (step 1; its name servers serve one, observed with plain requests), a zone
/// that is not active, two active zones of one name, records that are proxied or differ in
/// `proxied`, and comments (the client sends none; `live_cloudflare_foreign_attributes` covers
/// records another writer made so), tags (refused on a Free-plan zone, observed),
/// `private_routing` and `settings` (features beyond the Free plan), a rate-limit answer and a
/// listing of more than one page (both observed with plain requests, see the client's
/// `api.rs`), a wrong token (observed with plain requests: `401`, code 1000), an expired token,
/// and an Enterprise zone's TTL of 30.
///
/// About 380 requests and 65 questions to the name servers; the experiment can add up to 600 s.
/// Everything it created is deleted afterwards by name and type, also when a step failed; it
/// touches nothing else.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_cloudflare_assumptions() {
    const TEST: &str = "assumptions";
    let id = ProviderId::Cloudflare;
    let (client, zone) = common::live::client(id);
    // A second client with a context, and so with name locks, of its own.
    let (other, _) = common::live::client(id);
    let prefix = common::live::env("ZONEWRIGHT_LIVE_CLOUDFLARE_PREFIX");
    let plan = Plan::new(&zone, &prefix, live_setting_ttl());
    common::live::announce(
        TEST,
        &plan
            .created
            .iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>(),
    );
    let body = tokio::spawn(assumptions_steps(
        plan.clone(),
        client.clone(),
        other,
        Requests::Live,
        true,
    ));
    let outcome = common::live::body_ended(
        TEST,
        &plan
            .created
            .iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>(),
        body.await,
    );

    // Cleanup: every name and type the test wrote at, all below its own random label. A type
    // the client does not support cannot be deleted through it, and was not written through it
    // either: the same check refuses the write of step 7 before any request. Should a later
    // version write such a type, it supports it, and the delete here removes the set.
    let mut left = Vec::new();
    for (name, rtype) in &plan.created {
        if !common::live::cleanup_may_send(&mut left, &format!("{name} {rtype}")) {
            continue;
        }
        match client.delete_rrset(&zone, name, *rtype, Expect::Any).await {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::UnsupportedRecordType => {}
            Err(e) => {
                common::live::note(&e);
                left.push(format!("{name} {rtype}: {e}"));
            }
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

/// Records the client did not write and whose attributes it does not model (audit item F5):
/// proxied A records with a comment and tags, an rrset whose records differ in `proxied`, and a
/// proxied CNAME with a comment, which the operator's probe script (kept outside the repository,
/// `TESTING_PROVIDERS.md` section 7) creates by plain requests under a label of its own and names in `ZONEWRIGHT_LIVE_CLOUDFLARE_FOREIGN`. The
/// client reads them; refuses an explicit TTL for the proxied set, and a create into the set whose
/// records disagree, before any write; replaces a member of the proxied set (the new record is to
/// take over `proxied`); removes the unproxied member of the mixed set; and changes the CNAME's
/// target in place. `proxied check` then shows the raw records (`proxied`, comment and tags kept),
/// and `proxied drop` deletes everything under the label: this test deletes nothing itself. The
/// name servers are asked for the proxied set as an observation: they are expected to serve the
/// provider's own addresses.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
// The output of a live run is its record.
#[allow(clippy::print_stderr, clippy::too_many_lines)]
async fn live_cloudflare_foreign_attributes() {
    const TEST: &str = "foreign_attributes";
    let (client, zone) = common::live::client(ProviderId::Cloudflare);
    let label = common::live::env("ZONEWRIGHT_LIVE_CLOUDFLARE_FOREIGN");
    assert!(label.starts_with("zwprobe-"), "not a probe label");
    let base = zone.prepend(&label).unwrap();
    let (px, mix, pxc) = (
        base.prepend("px").unwrap(),
        base.prepend("mix").unwrap(),
        base.prepend("pxc").unwrap(),
    );
    common::live::announce(TEST, &[&px, &mix, &pxc]);
    let requests = Requests::Live;
    let mut failed: Vec<String> = Vec::new();
    let mut note = |ok: bool, what: String| {
        if !ok {
            eprintln!("live: {TEST}: FAILED: {what}");
            failed.push(what);
        }
        ok
    };
    let a = |text: &str| rd(RecordType::A, text);

    // The proxied set: read, an explicit TTL refused, a member replaced.
    let read = client.get_rrset(&zone, &px, RecordType::A).await;
    eprintln!("live: {TEST}: {px} A reads {read:?}");
    note(
        matches!(&read, Ok(Some(set)) if set.contains(&a("192.0.2.50"))
            && set.contains(&a("192.0.2.51"))
            && set.ttl() == Some(RrsetTtl::ProviderDefault)),
        format!("{px} A does not read as the two proxied records with the automatic TTL"),
    );
    let pair = |texts: &[&str], ttl: Option<RrsetTtl>| {
        RrSet::new(px.clone(), RecordType::A, ttl, texts.iter().map(|t| a(t))).unwrap()
    };
    let mark = requests.mark();
    common::live::stop_if_rate_refused(TEST);
    let outcome = client
        .set_rrset(
            &zone,
            &pair(
                &["192.0.2.50", "192.0.2.51"],
                Some(RrsetTtl::from_secs(120).unwrap()),
            ),
            Expect::Any,
        )
        .await;
    eprintln!(
        "live: {TEST}: an explicit TTL for {px} A: {:?}, sent {}",
        outcome.as_ref().map_err(Error::kind),
        requests.sent(mark)
    );
    note(
        matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
            && requests.writes(mark).is_empty(),
        format!("an explicit TTL for the proxied {px} A was not refused before a write"),
    );
    let replaced = pair(&["192.0.2.50", "192.0.2.52"], None);
    let mark = requests.mark();
    let outcome = common::live::settle_set(
        TEST,
        "replacement",
        &client,
        &zone,
        &replaced,
        SetOutcome::Replaced,
        || client.set_rrset(&zone, &replaced, Expect::Any),
    )
    .await;
    eprintln!(
        "live: {TEST}: {px} A replaced by .50 and .52: {outcome:?}, sent {}",
        requests.sent(mark)
    );
    let read = client.get_rrset(&zone, &px, RecordType::A).await;
    eprintln!("live: {TEST}: {px} A then reads {read:?}");
    note(
        matches!(outcome, Ok(SetOutcome::Replaced))
            && matches!(&read, Ok(Some(set)) if set.same_records(&replaced)
                && set.ttl() == Some(RrsetTtl::ProviderDefault)),
        format!("the replacement of a member of the proxied {px} A did not hold"),
    );

    // The set whose records disagree: a create refused, a delete of one member allowed.
    let read = client.get_rrset(&zone, &mix, RecordType::A).await;
    eprintln!("live: {TEST}: {mix} A reads {read:?}");
    note(
        matches!(&read, Ok(Some(set)) if set.records().len() == 2),
        format!("{mix} A does not read as its two records"),
    );
    let grown = RrSet::new(
        mix.clone(),
        RecordType::A,
        None,
        ["192.0.2.60", "192.0.2.61", "192.0.2.62"].map(a),
    )
    .unwrap();
    let mark = requests.mark();
    common::live::stop_if_rate_refused(TEST);
    let outcome = client.set_rrset(&zone, &grown, Expect::Any).await;
    eprintln!(
        "live: {TEST}: a member added to {mix} A: {:?}, sent {}",
        outcome.as_ref().map_err(Error::kind),
        requests.sent(mark)
    );
    note(
        matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
            && requests.writes(mark).is_empty(),
        format!("a create into {mix} A, whose records differ in proxied, was not refused"),
    );
    let shrunk = RrSet::new(mix.clone(), RecordType::A, None, [a("192.0.2.60")]).unwrap();
    let mark = requests.mark();
    let outcome = common::live::settle_set(
        TEST,
        "replacement",
        &client,
        &zone,
        &shrunk,
        SetOutcome::Replaced,
        || client.set_rrset(&zone, &shrunk, Expect::Any),
    )
    .await;
    eprintln!(
        "live: {TEST}: the unproxied member of {mix} A removed: {outcome:?}, sent {}",
        requests.sent(mark)
    );
    note(
        matches!(outcome, Ok(SetOutcome::Replaced)) && requests.writes(mark) == ["DELETE"],
        format!("removing a member of {mix} A is not one DELETE"),
    );

    // The proxied CNAME: its target changed in place.
    let read = client.get_rrset(&zone, &pxc, RecordType::CNAME).await;
    eprintln!("live: {TEST}: {pxc} CNAME reads {read:?}");
    let moved = RrSet::new(
        pxc.clone(),
        RecordType::CNAME,
        None,
        [rd(RecordType::CNAME, "target2.example.net.")],
    )
    .unwrap();
    let mark = requests.mark();
    let outcome = common::live::settle_set(
        TEST,
        "replacement",
        &client,
        &zone,
        &moved,
        SetOutcome::Replaced,
        || client.set_rrset(&zone, &moved, Expect::Any),
    )
    .await;
    eprintln!(
        "live: {TEST}: {pxc} CNAME moved: {outcome:?}, sent {}",
        requests.sent(mark)
    );
    note(
        matches!(outcome, Ok(SetOutcome::Replaced)) && requests.writes(mark) == ["PATCH"],
        format!("the target change of the proxied {pxc} CNAME is not one PATCH"),
    );

    // What the name servers serve for the proxied set: an observation (audit item F21).
    live_observe(
        &zone,
        &px,
        RecordType::A,
        replaced.records().to_vec(),
        Duration::from_secs(30),
    )
    .await;
    eprintln!(
        "live: {TEST}: done; check the foreign records with the probe script, then remove them with \
         it"
    );
    assert!(
        failed.is_empty(),
        "{} assumptions did not hold:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

/// The twin of `live_cloudflare_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2): the
/// same items against the mock, without the name servers. Every item holds, and after the
/// cleanup no record is left under the labels.
#[tokio::test]
async fn cloudflare_assumptions_steps_hold_against_the_mock() {
    let mock = CloudflareMock::start(Seed::standard()).await;
    let build = || {
        Arc::new(
            AnyProvider::from_json(
                ProviderId::Cloudflare,
                &settings_json(&mock),
                &SecretString::from(serde_json::json!({ "api_token": TOKEN }).to_string()),
                &context(),
            )
            .unwrap(),
        )
    };
    let client = build();
    // The settings name no `ttl`: the client's default, 120.
    let plan = Plan::new(&zone(), "zwlive", RrsetTtl::from_secs(120).unwrap());
    let failed = assumptions_steps(
        plan.clone(),
        client.clone(),
        build(),
        Requests::Mock(mock.log().clone()),
        false,
    )
    .await;
    assert!(failed.is_empty(), "{failed:#?}");
    for (name, rtype) in &plan.created {
        match client
            .delete_rrset(&zone(), name, *rtype, Expect::Any)
            .await
        {
            Ok(_) => {}
            Err(e) => assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{e:?}"),
        }
    }
    let labels = [
        plan.base.clone(),
        plan.experiment[0].name().parent().unwrap(),
    ];
    let left: Vec<_> = mock
        .control()
        .records()
        .into_iter()
        .filter(|r| labels.iter().any(|label| dn(&r.name).is_within(label)))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

/// The request record of a run: the live one (the transport's events) or the mock's log.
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

    /// The methods of the writes (anything but a `GET`) since `mark`, in order.
    fn writes(&self, mark: usize) -> Vec<String> {
        self.since(mark)
            .into_iter()
            .map(|(method, _)| method)
            .filter(|method| method != "GET")
            .collect()
    }
}

/// [`live_observe`] when the run asks the name servers; otherwise the question is printed as
/// not asked.
// The output of a live run is its record.
#[allow(clippy::print_stderr)]
async fn observe_if(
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
        eprintln!("live: observe: NOT ASKED for {name} {rtype} (no name servers in this run)");
    }
}

/// The provider's default TTL (design section 3.6): `1`, "automatic". A set created with it,
/// a switch from a number to it and back by `PATCH`, unchanged round trips in both states,
/// expectations of each kind, the `ttl` setting's spellings, and a TXT value added with it.
#[tokio::test]
async fn cloudflare_provider_default_ttl() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let default = Some(RrsetTtl::ProviderDefault);
    let two = |ttl: Option<RrsetTtl>| {
        rrset(REC, RecordType::A, None, &["192.0.2.1", "192.0.2.2"]).with_ttl(ttl)
    };
    let ttls = || -> Vec<u32> { control.records_of(REC, "A").iter().map(|r| r.ttl).collect() };

    // Created with the provider's default: every record is sent with `ttl: 1`.
    assert_eq!(
        client
            .set_rrset(&zone(), &two(default), Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let posts = mock.log().matching(Some("POST"), RECORDS);
    assert_eq!(posts.len(), 2);
    assert!(
        posts
            .iter()
            .all(|p| p.body_json().unwrap()["ttl"] == serde_json::json!(1))
    );
    assert_eq!(ttls(), [1, 1]);
    let read = client
        .get_rrset(&zone(), &dn(REC), RecordType::A)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, two(default));
    // Written back as read, or with no TTL stated: nothing is sent.
    let before = record_writes(&mock);
    for wanted in [read.clone(), two(None)] {
        assert_eq!(
            client
                .set_rrset(&zone(), &wanted, Expect::Matches(&read))
                .await
                .unwrap(),
            SetOutcome::Unchanged
        );
    }
    assert_eq!(record_writes(&mock), before);

    // Expectations: the default holds, a number does not, no TTL is any TTL.
    let e = client
        .set_rrset(
            &zone(),
            &two(None),
            Expect::Matches(&two(Some(RrsetTtl::from_secs(300).unwrap()))),
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed);
    assert_eq!(record_writes(&mock), before);

    // Default to explicit: one `PATCH` per record, with the number.
    let explicit = two(Some(RrsetTtl::from_secs(600).unwrap()));
    mock.log().clear();
    assert_eq!(
        client
            .set_rrset(&zone(), &explicit, Expect::Matches(&two(default)))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let patches = mock.log().matching(Some("PATCH"), RECORD);
    assert_eq!(patches.len(), 2);
    assert!(
        patches
            .iter()
            .all(|p| p.body_json().unwrap() == serde_json::json!({"type": "A", "ttl": 600}))
    );
    assert_eq!(ttls(), [600, 600]);
    let before = record_writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &explicit, Expect::Matches(&explicit))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    let e = client
        .set_rrset(&zone(), &explicit, Expect::Matches(&two(default)))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed);
    assert_eq!(record_writes(&mock), before);

    // Explicit back to the default: `PATCH` with `ttl: 1`.
    mock.log().clear();
    assert_eq!(
        client
            .set_rrset(&zone(), &two(default), Expect::Matches(&explicit))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let patches = mock.log().matching(Some("PATCH"), RECORD);
    assert_eq!(patches.len(), 2);
    assert!(
        patches
            .iter()
            .all(|p| p.body_json().unwrap() == serde_json::json!({"type": "A", "ttl": 1}))
    );
    assert_eq!(ttls(), [1, 1]);

    // A TXT value added with the provider's default creates the set with `ttl: 1`; a value
    // added to it later keeps it, whatever is asked for.
    client
        .add_txt_value(&zone(), &name(), &txt("AAA"), default)
        .await
        .unwrap();
    client
        .add_txt_value(
            &zone(),
            &name(),
            &txt("BBB"),
            Some(RrsetTtl::from_secs(300).unwrap()),
        )
        .await
        .unwrap();
    assert!(control.records_of(NAME, "TXT").iter().all(|r| r.ttl == 1));

    // The setting: "provider_default" and the API's own `1` mean the same; numbers keep
    // their meaning; a new set gets what the setting says.
    for (ttl, sent) in [
        (serde_json::json!("provider_default"), 1),
        (serde_json::json!(1), 1),
        (serde_json::json!(300), 300),
    ] {
        let mut settings: serde_json::Value = serde_json::from_str(&settings_json(&mock)).unwrap();
        settings["ttl"] = ttl.clone();
        let configured = AnyProvider::from_json(
            ProviderId::Cloudflare,
            &settings.to_string(),
            &format!(r#"{{"api_token":"{TOKEN}"}}"#).into(),
            &context(),
        )
        .unwrap();
        let owner = format!("s{sent}-{}.example.org", ttl.is_string());
        configured
            .set_rrset(
                &zone(),
                &rrset(&owner, RecordType::A, None, &["192.0.2.9"]),
                Expect::Absent,
            )
            .await
            .unwrap();
        assert_eq!(control.records_of(&owner, "A")[0].ttl, sent, "{ttl}");
    }
}

// ---- TXT strings kept, and what is not offered --------------------------------------------------

/// A TXT record of the kept reading from its strings.
fn kept(strings: &[&[u8]]) -> zonewright::CharacterStrings {
    zonewright::CharacterStrings::new(strings.iter().map(|s| s.to_vec())).unwrap()
}

/// A TXT rrset of the kept reading at `name`.
fn kept_set(name: &str, records: &[&[&[u8]]]) -> RrSet {
    RrSet::new_txt_kept(dn(name), None, records.iter().map(|r| kept(r))).unwrap()
}

/// The published values of `name` and `rtype` as a DNS server would serve them.
fn published_values(mock: &CloudflareMock, name: &str, rtype: &str) -> Vec<String> {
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

/// The kept reading: a set of records with their own strings is written string by string
/// (`"part one" "part two"`, a string of exactly 255 octets followed by another), read back in
/// the kept reading equal and canonical, published as written, and `Unchanged` on a repeat with
/// no write; the joined reading of the same records is their joined values. A change of the
/// cuts alone is a change (`Replaced`); `Expect::Matches` holds in the kept reading; the listing
/// in the kept reading holds the set; the delete under `Matches` removes it.
#[tokio::test]
async fn cloudflare_kept_txt_round_trip() {
    let (mock, client) = setup().await;
    let long = [b'x'; 255];
    let set = kept_set(REC, &[&[b"part one", b"part two"], &[&long, b"tail"]]);
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let mut contents: Vec<String> = mock
        .control()
        .records_of(REC, "TXT")
        .into_iter()
        .map(|r| r.content)
        .collect();
    contents.sort();
    let long_text = "x".repeat(255);
    assert_eq!(
        contents,
        [
            "\"part one\" \"part two\"".to_owned(),
            format!("\"{long_text}\" \"tail\""),
        ]
    );
    let read = client
        .get_rrset_with(
            &zone(),
            &dn(REC),
            RecordType::TXT,
            zonewright::TxtBoundaries::Kept,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.txt_boundaries(), zonewright::TxtBoundaries::Kept);
    assert!(read.same_records(&set), "{read:?}");
    assert!(read.records().iter().all(RecordData::is_canonical));
    // What the name servers would serve: the strings as written.
    let mut texts: Vec<String> = set
        .records()
        .iter()
        .map(|r| r.as_str().to_owned())
        .collect();
    texts.sort();
    assert_eq!(published_values(&mock, REC, "TXT"), texts);

    let before = record_writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(record_writes(&mock), before);

    // The joined reading of the same records.
    let joined = client
        .get_rrset(&zone(), &dn(REC), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(joined.txt_boundaries(), zonewright::TxtBoundaries::Joined);
    let mut values: Vec<Vec<u8>> = joined
        .records()
        .iter()
        .map(|r| Txt::from_data(r).unwrap().as_bytes().to_vec())
        .collect();
    values.sort();
    let mut long_tail = long.to_vec();
    long_tail.extend_from_slice(b"tail");
    assert_eq!(values, [b"part onepart two".to_vec(), long_tail]);

    // A change of the cuts alone.
    let recut = kept_set(REC, &[&[b"part ", b"onepart two"], &[&long, b"tail"]]);
    assert_eq!(
        client
            .set_rrset(&zone(), &recut, Expect::Matches(&set))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let read = client
        .get_rrset_with(
            &zone(),
            &dn(REC),
            RecordType::TXT,
            zonewright::TxtBoundaries::Kept,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(read.same_records(&recut), "{read:?}");

    let listing = client
        .list_rrsets_with(&zone(), zonewright::TxtBoundaries::Kept)
        .await
        .unwrap();
    let listed = listing
        .rrsets
        .iter()
        .find(|s| s.name() == &dn(REC) && s.rtype() == RecordType::TXT)
        .unwrap();
    assert_eq!(listed.txt_boundaries(), zonewright::TxtBoundaries::Kept);
    assert!(listed.same_records(&recut));

    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::TXT, Expect::Matches(&recut))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(mock.control().records_of(REC, "TXT").is_empty());
}

/// A kept record with an empty string in any form but `"a" "" "b"` (decision 149 (7)) is refused
/// after the read and before any write: the API refuses empty content (code 9007, observed on
/// 2026-12-07), and an empty string first or last beside others, two in a row, or with more
/// strings around it was not tried (`"a" "" "b"` is written,
/// [`cloudflare_kept_txt_empty_string_between_others`]). A kept
/// `Expect::Matches` against a joined write is `InvalidInput` before any request.
#[tokio::test]
async fn cloudflare_kept_txt_refuses_unseen_forms() {
    let (mock, client) = setup().await;
    for records in [
        &[&[b"" as &[u8]] as &[&[u8]]] as &[&[&[u8]]],
        &[&[b"a"], &[b"", b"x"]],
        &[&[b"x", b""]],
        &[&[b"", b"", b"x"]],
        &[&[b"a", b"", b"", b"b"]],
        &[&[b"a", b"", b"b", b"", b"c"]],
        &[&[b"a", b"b", b"", b"c"]],
    ] {
        let set = kept_set(REC, records);
        let before = record_writes(&mock);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
        assert_eq!(record_writes(&mock), before, "{set:?}");
    }
    assert!(mock.control().records_of(REC, "TXT").is_empty());

    let joined = rrset(REC, RecordType::TXT, None, &["\"ab\""]);
    let kept = kept_set(REC, &[&[b"a", b"b"]]);
    let requests = mock.log().len();
    let e = client
        .set_rrset(&zone(), &joined, Expect::Matches(&kept))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(mock.log().len(), requests);
}

/// Records another writer stored, read in the kept reading as the name servers serve them:
/// quoted strings one by one (with escapes in the API's normal form), a quoted string of 300
/// octets as the API stores it (255 and 45), unquoted content as one string with its escapes
/// read, content that is not a sequence of quoted strings (`"a" b`) as one string of its text,
/// and unquoted content over 255 octets in cuts of 255 (300 octets were served as 255 and 45,
/// observed on 2026-12-09). The joined reading of each is its joined value; a joined write next
/// to them keeps them.
#[tokio::test]
async fn cloudflare_kept_read_of_foreign_forms() {
    let (mock, client) = setup().await;
    let control = mock.control();
    // Each content as the API stores it (its normal form: a quoted string of 300 octets as 255
    // and 45, observed on 2026-12-07; `"\999"` as `"\231"`, observed on 2026-12-08).
    let long = "y".repeat(300);
    for content in [
        r#""one" "two""#.to_owned(),
        format!("\"{}\" \"{}\"", "z".repeat(255), "z".repeat(45)),
        r"un\065quoted".to_owned(),
        r#""a" b"#.to_owned(),
        r#""caf\195\169" "\231""#.to_owned(),
        long.clone(),
    ] {
        control.insert_record("example.org", REC, "TXT", &content, 300);
    }
    let read = client
        .get_rrset_with(
            &zone(),
            &dn(REC),
            RecordType::TXT,
            zonewright::TxtBoundaries::Kept,
        )
        .await
        .unwrap()
        .unwrap();
    let mut texts: Vec<String> = read
        .records()
        .iter()
        .map(|r| r.as_str().to_owned())
        .collect();
    texts.sort();
    let mut expected: Vec<String> = [
        kept(&[b"one", b"two"]),
        kept(&[&[b'z'; 255], &[b'z'; 45]]),
        kept(&[b"unAquoted"]),
        kept(&[br#""a" b"#]),
        kept(&[b"caf\xc3\xa9", &[231]]),
        kept(&[&[b'y'; 255], &[b'y'; 45]]),
    ]
    .iter()
    .map(|k| k.to_data().unwrap().as_str().to_owned())
    .collect();
    expected.sort();
    assert_eq!(texts, expected);
    assert!(read.records().iter().all(RecordData::is_canonical));

    // The joined reading: every canonical record joined.
    let joined = client
        .get_rrset(&zone(), &dn(REC), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert!(
        joined
            .records()
            .iter()
            .filter(|r| r.is_canonical())
            .any(|r| Txt::from_data(r).unwrap().as_bytes() == b"onetwo")
    );

    // A joined value added next to them: the foreign records stay as they are.
    let before: Vec<String> = control
        .records_of(REC, "TXT")
        .into_iter()
        .map(|r| r.content)
        .collect();
    client
        .add_txt_value(&zone(), &dn(REC), &txt("added"), None)
        .await
        .unwrap();
    let after: Vec<String> = control
        .records_of(REC, "TXT")
        .into_iter()
        .map(|r| r.content)
        .collect();
    assert!(before.iter().all(|c| after.contains(c)), "{after:?}");
    assert_eq!(after.len(), before.len() + 1);
}

/// An empty string between two others (`"a" "" "b"`, taken, listed and served string by string,
/// observed on 2026-12-09) is written in the kept reading as its canonical text, read back
/// equal and canonical, served as three strings, and `Unchanged` on a repeat with no write.
#[tokio::test]
async fn cloudflare_kept_txt_empty_string_between_others() {
    let (mock, client) = setup().await;
    let set = kept_set(REC, &[&[b"a", b"", b"b"]]);
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let posts = mock.log().matching(Some("POST"), RECORDS);
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].body_json().unwrap()["content"], r#""a" "" "b""#);
    let stored: Vec<String> = mock
        .control()
        .records_of(REC, "TXT")
        .into_iter()
        .map(|r| r.content)
        .collect();
    assert_eq!(stored, [r#""a" "" "b""#]);
    let read = client
        .get_rrset_with(
            &zone(),
            &dn(REC),
            RecordType::TXT,
            zonewright::TxtBoundaries::Kept,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(read.same_records(&set), "{read:?}");
    assert!(read.records().iter().all(RecordData::is_canonical));
    let before = record_writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(record_writes(&mock), before);
}

/// DS at a delegation (an NS set at the name first) is written from its fields, the digest in
/// lower case, read back canonical although the API lists the digest in upper case, listed so,
/// and `Unchanged` on a repeat; a DS at a name without an NS set is refused by the API (code
/// 9210, observed on 2026-12-09), which the client reports as `InvalidInput` with that code and
/// `maybe_applied` false, nothing stored. A DS at the zone apex is refused before any request.
#[tokio::test]
async fn cloudflare_ds_at_a_delegation() {
    let (mock, client) = setup().await;
    let digest = "0123456789abcdef".repeat(4);
    let text = format!("12345 13 2 {digest}");
    let alone = rrset("alone.example.org", RecordType::DS, Some(60), &[&text]);
    let e = client
        .set_rrset(&zone(), &alone, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("9210"));
    assert!(!e.maybe_applied(), "{e:?}");
    assert!(e.to_string().contains("NS"), "{e}");
    assert!(
        mock.control()
            .records_of("alone.example.org", "DS")
            .is_empty()
    );

    let ns = rrset(
        "deleg.example.org",
        RecordType::NS,
        Some(60),
        &["ns1.example.net.", "ns2.example.net."],
    );
    client
        .set_rrset(&zone(), &ns, Expect::Absent)
        .await
        .unwrap();
    let ds = rrset("deleg.example.org", RecordType::DS, Some(60), &[&text]);
    let posts = mock.log().count(Some("POST"), RECORDS);
    assert_eq!(
        client
            .set_rrset(&zone(), &ds, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    assert_eq!(mock.log().count(Some("POST"), RECORDS), posts + 1);
    let sent = mock.log().matching(Some("POST"), RECORDS);
    let body = sent.last().unwrap().body_json().unwrap();
    assert_eq!(
        body["data"],
        serde_json::json!({"key_tag": 12345, "algorithm": 13, "digest_type": 2, "digest": digest})
    );
    let [stored] = mock
        .control()
        .records_of("deleg.example.org", "DS")
        .try_into()
        .unwrap();
    assert_eq!(
        stored.content,
        format!("12345 13 2 {}", digest.to_ascii_uppercase())
    );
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
    let writes = record_writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &ds, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(record_writes(&mock), writes);

    let requests = mock.log().len();
    let apex = rrset("example.org", RecordType::DS, Some(60), &[&text]);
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

/// The kept reading tells `"a" "b"` from `"ab"`, and a change of the cuts alone is a write
/// (`common::kept`).
#[tokio::test]
async fn cloudflare_kept_txt_tells_cuts_apart() {
    let (_mock, client) = setup().await;
    common::kept::tells_cuts_apart(&client, &zone(), "kept-cuts").await;
}

/// A joined write, a TTL change and the TXT value operations next to a record of several
/// strings keep its strings (`common::kept`).
#[tokio::test]
async fn cloudflare_kept_txt_joined_writes_keep_cuts() {
    let (_mock, client) = setup().await;
    common::kept::joined_writes_keep_cuts(&client, &zone(), "kept-joined").await;
}

/// Quoted content in a shape not seen listed (two strings with nothing between them, an empty
/// string in any form but `"a" "" "b"`: first, last, two in a row, or with more strings around
/// it) is non-canonical data in the kept reading; `"a" "" "b"`, seen listed and served on
/// 2026-12-09 and the one such form the client writes, is read string by string (decision 149
/// (7)).
#[tokio::test]
async fn cloudflare_kept_read_of_unseen_shapes() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for (index, (content, strings)) in [
        (
            r#""a" "" "b""#,
            Some(&[b"a" as &[u8], b"", b"b"] as &[&[u8]]),
        ),
        (r#""a""b""#, None),
        (r#""" "x""#, None),
        (r#""x" """#, None),
        (r#""a" "" "" "b""#, None),
        (r#""a" "" "b" "" "c""#, None),
        (r#""a" "b" "" "c""#, None),
    ]
    .into_iter()
    .enumerate()
    {
        let at = format!("shape{index}.example.org");
        control.insert_record("example.org", &at, "TXT", content, 300);
        let read = client
            .get_rrset_with(
                &zone(),
                &dn(&at),
                RecordType::TXT,
                zonewright::TxtBoundaries::Kept,
            )
            .await
            .unwrap()
            .unwrap();
        let [record] = read.records() else {
            panic!("{content}: {read:?}");
        };
        match strings {
            Some(strings) => assert_eq!(
                record.as_str(),
                kept(strings).to_data().unwrap().as_str(),
                "{content}"
            ),
            None => {
                assert!(!record.is_canonical(), "{content}: {record:?}");
                assert_eq!(record.as_str(), content);
            }
        }
    }
}

/// A kept set in which two records hold one joined value in different strings is refused after
/// the read and before any write, whether both are new or one is held already: whether
/// Cloudflare takes such a pair was not observed.
#[tokio::test]
async fn cloudflare_kept_txt_refuses_two_cuts_of_one_value() {
    let (mock, client) = setup().await;
    let both = kept_set(REC, &[&[b"ab"], &[b"a", b"b"]]);
    let before = record_writes(&mock);
    let e = client
        .set_rrset(&zone(), &both, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(record_writes(&mock), before);
    assert!(mock.control().records_of(REC, "TXT").is_empty());

    let one = kept_set(REC, &[&[b"ab"]]);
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
            &dn(REC),
            RecordType::TXT,
            zonewright::TxtBoundaries::Kept,
        )
        .await
        .unwrap()
        .unwrap();
    let before = record_writes(&mock);
    let e = client
        .set_rrset(&zone(), &both, Expect::Matches(&read))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(record_writes(&mock), before);
    // A change of the cuts that replaces the record is a write as before.
    let recut = kept_set(REC, &[&[b"a", b"b"]]);
    assert_eq!(
        client
            .set_rrset(&zone(), &recut, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
}

/// What Cloudflare does not offer is `Unsupported` before any request: the SOA (on the Free
/// plan of the probe of 2026-12-09 every field was refused with code 1003, and `dns_settings`
/// reports no serial) and a write of the NS rrset at the zone apex (an apex NS record was taken
/// and listed but not served, the same day: the assigned name servers are what is served).
#[tokio::test]
async fn cloudflare_extras_not_offered_send_nothing() {
    let (mock, client) = setup().await;
    let e = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
    let update = zonewright::SoaFields {
        minimum: Some(300),
        ..zonewright::SoaFields::default()
    };
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
    let apex = rrset("example.org", RecordType::NS, None, &["ns1.example.net."]);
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
