//! Tests of the Cloud.ru client (`cloud_ru`) against its mock.
#![cfg(feature = "cloud_ru")]
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    // The live tests print what they observed: their output is the record of a run.
    clippy::print_stderr
)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use secrecy::SecretString;
use serde_json::{Value, json};
use zonewright::providers::cloud_ru::{CloudRu, CloudRuConfig, CloudRuCredentials};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome,
    SkipReason, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::axum;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::cloud_ru::{CloudRuMock, NameStyle, Seed};
use zonewright_mock::echo::{DEFAULT_ISSUED_TOKEN, EchoServer, Echoed, Render};

use common::echo::{CANARY_KEY, CANARY_PASSWORD, LogCapture, REDACTED, assert_clean, dialects};
use common::live::Dns;
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The project, access key ID and secret of the standard seed.
const PROJECT: &str = "0f1e2d3c-0000-4000-8000-000000000001";
const KEY_ID: &str = "zw-test-key-id";
const SECRET: &str = "test-only-secret";

/// The zone and the owner name most tests write to.
const ZONE: &str = "example.org";
const NAME: &str = "_acme-challenge.example.org";

/// Fault patterns of the mock's paths.
const TOKENS: &str = "/api/v1/auth/token";
const ZONES: &str = "/v1/publicZonesSole";
const RECORDS: &str = "/v1/publicRecordsSole";
const RECORD: &str = "/v1/publicRecordsSole/*";
const OPERATIONS: &str = "/v1/operations/*";

fn zone() -> DomainName {
    dn(ZONE)
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// Settings for the standard seed, pointed at `mock`, with the shortest polling interval.
fn settings(mock: &CloudRuMock) -> CloudRuConfig {
    let mut config = CloudRuConfig::new(PROJECT.into(), KEY_ID.into());
    config.dns_url = mock.dns_url();
    config.iam_url = mock.iam_url();
    config.operation_poll_ms = 250;
    config
}

fn credentials(secret: &str) -> CloudRuCredentials {
    CloudRuCredentials::new(SecretString::from(secret.to_owned()))
}

fn client_with(mock: &CloudRuMock, secret: &str, ctx: &Context) -> CloudRu {
    CloudRu::new(settings(mock), credentials(secret), ctx).unwrap()
}

async fn setup() -> (CloudRuMock, CloudRu) {
    setup_with(Seed::standard()).await
}

async fn setup_with(seed: Seed) -> (CloudRuMock, CloudRu) {
    let mock = CloudRuMock::start(seed).await;
    let client = client_with(&mock, SECRET, &context());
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
fn writes(mock: &CloudRuMock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), RECORDS)
        + log.count(Some("PATCH"), RECORD)
        + log.count(Some("DELETE"), RECORD)
}

/// The values at [`NAME`].
fn values(mock: &CloudRuMock) -> Vec<String> {
    mock.control().txt_values(NAME)
}

/// The owner name most record-level tests write to.
const REC: &str = "rec.example.org";

/// SPF, type code 99.
const SPF: RecordType = RecordType::from_code(99);

/// Canonical data of `rtype`.
fn rd(rtype: RecordType, text: &str) -> RecordData {
    RecordData::parse(rtype, text).unwrap()
}

/// The rrset of `name` and `rtype` with `data`.
fn rrset_of(name: &str, rtype: RecordType, ttl: Option<u32>, data: Vec<RecordData>) -> RrSet {
    RrSet::new(
        dn(name),
        rtype,
        ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
        data,
    )
    .unwrap()
}

/// The rrset of `name` and `rtype` with `texts`, each parsed as canonical data.
fn rrset(name: &str, rtype: RecordType, ttl: Option<u32>, texts: &[&str]) -> RrSet {
    rrset_of(
        name,
        rtype,
        ttl,
        texts.iter().map(|t| rd(rtype, t)).collect(),
    )
}

/// TXT data holding `text` as the value itself.
fn txt_data(text: &str) -> RecordData {
    txt(text).to_data().unwrap()
}

/// SPF data holding `text` as one character-string, as the inspector would see it.
fn spf_data(text: &str) -> RecordData {
    let mut wire = vec![u8::try_from(text.len()).unwrap()];
    wire.extend_from_slice(text.as_bytes());
    RecordData::from_wire(SPF, &wire).unwrap()
}

/// The values of the record of `name` and `rtype` (lowercase) at the mock, sorted.
fn stored(mock: &CloudRuMock, name: &str, rtype: &str) -> Vec<String> {
    let mut values = mock
        .control()
        .record(name, rtype)
        .map(|r| r.values)
        .unwrap_or_default();
    values.sort_unstable();
    values
}

/// Number of record listings the mock answered.
fn listings(mock: &CloudRuMock) -> usize {
    mock.log().count(Some("GET"), RECORDS)
}

/// The standard mock with operations that are done in the write's answer, so that record-level
/// tests do not wait for polls.
async fn setup_records() -> (CloudRuMock, CloudRu) {
    let (mock, client) = setup().await;
    mock.control().set_operation_polls(0);
    (mock, client)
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

assert_not_impl!(CloudRu: std::fmt::Display, serde::Serialize);
assert_not_impl!(CloudRuCredentials: std::fmt::Display, serde::Serialize);

/// What the echo's DNS paths answer like the API before the request under test meets the echo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Write {
    /// No record: the add creates one (`POST`).
    Create,
    /// A record with a foreign value: the add updates it (`PATCH`).
    Update,
    /// A record with our value only: the removal deletes it (`DELETE`).
    Delete,
}

/// How the write's operation meets the echo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Poll {
    /// The write itself is answered by the echo.
    No,
    /// The write is accepted with an unfinished operation; its poll is answered by the echo.
    Echoed,
    /// The poll answers `200` with a finished operation whose error message is the echo text.
    OperationError,
}

/// `check` and a write against an echo that quotes every request back, for every dialect: no
/// canary, no issued token and no JWT in any error, `ZoneCheck::detail` or `Debug`, and the
/// write's error shows the redaction. Passes per dialect: the API echoes (the issued token in
/// `Authorization`); the token service echoes (the key ID and the secret in its body); and the
/// reads answer like the API so that each write (create, update, delete) and the poll of its
/// operation reach the echo, from the TXT value operations and from `set_rrset` and
/// `delete_rrset`.
#[tokio::test]
async fn cloud_ru_secret_echo() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    let secrets = [CANARY_PASSWORD, CANARY_KEY, DEFAULT_ISSUED_TOKEN];
    for dialect in dialects() {
        for status in [400, 401] {
            let label = format!("{} {:?} {status} api", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status));
            let client = echo_client(&echo, &echo.token_url(), &ctx);
            echo_round(&label, &client, Write::Create, &secrets).await;
            assert!(echo.api_requests() > 0, "{label}: the API was not reached");
            assert!(echo.token_requests() > 0, "{label}: no token was issued");

            let label = format!("{} {:?} {status} iam", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status).token_path("/no-token-endpoint"));
            let client = echo_client(&echo, &echo.url(TOKENS), &ctx);
            echo_round(&label, &client, Write::Create, &secrets).await;
            assert!(
                echo.log().count(Some("POST"), TOKENS) > 0,
                "{label}: the token service was not reached"
            );
        }
        for status in [400, 403, 409, 422, 500] {
            for write in [Write::Create, Write::Update, Write::Delete] {
                // A poll answered 5xx is retried with back-off; the 4xx polls cover the path.
                let polls: &[Poll] = if status < 500 {
                    &[Poll::No, Poll::Echoed, Poll::OperationError]
                } else {
                    &[Poll::No]
                };
                for &poll in polls {
                    let label = format!(
                        "{} {:?} {status} {write:?} poll={poll:?}",
                        dialect.name, dialect.spelling
                    );
                    echo.reset(
                        dialect
                            .echo(status)
                            .render_under("/v1", reads_then(dialect.render.clone(), write, poll)),
                    );
                    let client = echo_client(&echo, &echo.token_url(), &ctx);
                    echo_round(&label, &client, write, &secrets).await;
                    assert_write_reached(&echo, &label, write, poll);
                    // The same write through the record level.
                    let label = format!("{label} record");
                    echo.reset(
                        dialect
                            .echo(status)
                            .render_under("/v1", reads_then(dialect.render.clone(), write, poll)),
                    );
                    let client = echo_client(&echo, &echo.token_url(), &ctx);
                    echo_round_at(&label, &client, write, true, &secrets).await;
                    assert_write_reached(&echo, &label, write, poll);
                }
            }
        }
    }
}

/// The echo received exactly one `write` request, and polls when the write was accepted.
fn assert_write_reached(echo: &EchoServer, label: &str, write: Write, poll: Poll) {
    let (method, path) = match write {
        Write::Create => ("POST", RECORDS),
        Write::Update => ("PATCH", RECORD),
        Write::Delete => ("DELETE", RECORD),
    };
    assert_eq!(
        echo.log().count(Some(method), path),
        1,
        "{label}: the write did not reach the echo"
    );
    if poll != Poll::No {
        assert!(
            echo.log().count(Some("GET"), OPERATIONS) > 0,
            "{label}: the operation was not polled"
        );
    }
}

/// A renderer that answers the reads like the API (one zone; no record, a TXT record with a
/// foreign value, or one with our value only) and the write or the poll with `errors`.
fn reads_then(errors: Render, write: Write, poll: Poll) -> Render {
    Arc::new(move |e: &Echoed| {
        let ok = |body: Value| (StatusCode::OK, axum::Json(body)).into_response();
        if e.method != Method::GET {
            return match poll {
                Poll::No => errors(e),
                Poll::Echoed | Poll::OperationError => {
                    ok(json!({"id": "00000000-0000-4000-8000-0000000000f1", "done": false}))
                }
            };
        }
        if e.path.starts_with("/v1/operations/") {
            return match poll {
                Poll::OperationError => ok(json!({
                    "id": "00000000-0000-4000-8000-0000000000f1",
                    "done": true,
                    "error": {"code": 3, "message": e.text, "details": []}
                })),
                Poll::No | Poll::Echoed => errors(e),
            };
        }
        if e.path.ends_with("/publicZonesSole") {
            return ok(json!({"zones": [{
                "id": "00000000-0000-4000-8000-000000000001",
                "projectId": PROJECT,
                "name": "example.org",
                "domain": "example.org."
            }]}));
        }
        let records = match write {
            Write::Create => json!([]),
            Write::Update | Write::Delete => json!([{
                "id": "00000000-0000-4000-8000-000000000002",
                "publicZoneId": "00000000-0000-4000-8000-000000000001",
                "name": "_acme-challenge",
                "type": "txt",
                "values": [if write == Write::Update { "foreign" } else { "v1" }],
                "ttl": "60"
            }]),
        };
        ok(json!({ "records": records }))
    })
}

fn echo_client(echo: &EchoServer, iam_url: &str, ctx: &Context) -> CloudRu {
    let mut config = CloudRuConfig::new(PROJECT.into(), CANARY_KEY.into());
    config.dns_url = echo.base_url();
    config.iam_url = iam_url.to_owned();
    config.operation_poll_ms = 250;
    CloudRu::new(config, credentials(CANARY_PASSWORD), ctx).unwrap()
}

async fn echo_round(label: &str, client: &CloudRu, write: Write, secrets: &[&str]) {
    echo_round_at(label, client, write, false, secrets).await;
}

/// [`echo_round`] with the write made by `set_rrset` / `delete_rrset` when `record` is true.
async fn echo_round_at(
    label: &str,
    client: &CloudRu,
    write: Write,
    record: bool,
    secrets: &[&str],
) {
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
    let set = RrSet::new(
        name(),
        RecordType::TXT,
        None,
        [txt("v1").to_data().unwrap()],
    )
    .unwrap();
    let result = match (record, write == Write::Delete) {
        (false, true) => remove(client, "v1").await.map(|o| format!("{o:?}")),
        (false, false) => add(client, "v1").await.map(|o| format!("{o:?}")),
        (true, true) => client
            .delete_rrset(&zone(), &name(), RecordType::TXT, Expect::Any)
            .await
            .map(|o| format!("{o:?}")),
        (true, false) => client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .map(|o| format!("{o:?}")),
    };
    let write = match result {
        Ok(outcome) => panic!("{label}: the echo accepted a write: {outcome}"),
        Err(e) => format!("{e} | {e:?}"),
    };
    assert!(
        write.contains(REDACTED),
        "{label}: the echo did not reach the error: {write}"
    );
    texts.push(write);
    for text in &texts {
        assert_clean(label, text, secrets);
    }
}

/// A `TRACE` capture over a success, a renewed token, repeated 401s, a 500, an operation error
/// and a secret the token service refuses: the transport's events are there, and no canary and
/// no issued token is.
#[tokio::test(flavor = "current_thread")]
async fn cloud_ru_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.key_id = CANARY_KEY.into();
    seed.secret = CANARY_PASSWORD.into();
    let mock = CloudRuMock::start(seed).await;
    let mut config = settings(&mock);
    config.key_id = CANARY_KEY.into();
    let client = CloudRu::new(config.clone(), credentials(CANARY_PASSWORD), &context()).unwrap();
    let mut texts = Vec::new();

    add(&client, "v1").await.unwrap();
    mock.control().revoke_tokens();
    add(&client, "v2").await.unwrap();

    mock.faults()
        .push(Fault::on("GET", RECORDS).always().status(401));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?}"));
    mock.faults().clear();

    mock.faults().push(Fault::on("PATCH", RECORD).status(500));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    mock.control().fail_next_operation("operation failed");
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    let wrong = CloudRu::new(config, credentials("wrong-secret"), &context()).unwrap();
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
    let mut secrets = vec![CANARY_PASSWORD, CANARY_KEY];
    secrets.extend(tokens.iter().map(String::as_str));
    for text in &texts {
        assert_clean("cloud_ru logs and errors", text, &secrets);
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request, token requests included: another
/// zone, a name that merely ends with the zone's text, the zone's text inside another name, and
/// a sibling zone.
#[tokio::test]
async fn cloud_ru_name_outside_zone_sends_nothing() {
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
    assert_eq!(mock.control().tokens_issued(), 0);
}

/// `Created`, `Appended` for a second value (the apex and the wildcard of one certificate share
/// a name), then `AlreadyPresent` without a write. One record holds both values.
#[tokio::test]
async fn cloud_ru_add_is_idempotent() {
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
    assert_eq!(values(&mock), ["AAA", "BBB"]);
    assert_eq!(
        mock.control().records().len(),
        1,
        "one record per name and type"
    );
    assert_eq!(mock.log().count(Some("POST"), RECORDS), 1);
    assert_eq!(mock.log().count(Some("PATCH"), RECORD), 1);
    assert!(
        mock.log().count(Some("GET"), OPERATIONS) >= 2,
        "operations polled"
    );
    assert_eq!(mock.control().tokens_issued(), 1, "token cached");
}

/// Removing an absent value next to foreign ones writes nothing; adding and removing our value
/// leaves the foreign values, the TTL, the description and the tags as they were. A single
/// foreign value is never a reason to delete the record.
#[tokio::test]
async fn cloud_ru_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record(ZONE, NAME, "txt", 600, &["foreign", "\"foreign-quoted\""]);
    control.set_attributes(NAME, "txt", Some("set by hand"), &["keep"]);
    control.insert_record(ZONE, "other.example.org", "txt", 300, &["ours"]);
    let original = control.record(NAME, "txt").unwrap();

    let ours = txt("ours");
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 0);
    assert_eq!(
        client
            .add_txt_value(&zone(), &name(), &ours, None)
            .await
            .unwrap(),
        AddOutcome::Appended
    );
    let during = control.record(NAME, "txt").unwrap();
    assert_eq!(during.ttl, 600);
    assert_eq!(during.description.as_deref(), Some("set by hand"));
    assert_eq!(during.tags, ["keep"]);
    let patch = mock.log().matching(Some("PATCH"), RECORD).pop().unwrap();
    let body = patch.body_json().unwrap();
    assert_eq!(body["description"], "set by hand");
    assert_eq!(body["tags"], json!(["keep"]));
    assert_eq!(body["ttl"], 600);
    assert_eq!(values(&mock), ["foreign", "\"foreign-quoted\"", "ours"]);
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.record(NAME, "txt").unwrap(), original);
    assert_eq!(control.txt_values("other.example.org"), ["ours"]);
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 0);

    // A single foreign value: nothing is deleted.
    let other = "_acme-challenge.www.example.org";
    control.insert_record(ZONE, other, "txt", 60, &["foreign"]);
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

#[tokio::test]
async fn cloud_ru_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().records().is_empty());
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1);
    assert_eq!(mock.log().count(Some("PATCH"), RECORD), 0);
}

#[tokio::test]
async fn cloud_ru_remove_is_idempotent() {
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
    for _ in 0..2 {
        assert_eq!(
            remove(&client, "BBB").await.unwrap(),
            RemoveOutcome::NotPresent
        );
    }
    assert!(mock.control().records().is_empty());
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1);
}

/// Two clients sharing a `Context` add to one name at once, the first write delayed: both values
/// end up in the record. Without the name lock both would read "no record" and the second create
/// would be refused.
#[tokio::test]
async fn cloud_ru_concurrent_adds_are_serialized() {
    let mock = CloudRuMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, SECRET, &ctx);
    let b = client_with(&mock, SECRET, &ctx);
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
    let mut values = values(&mock);
    values.sort();
    assert_eq!(values, ["AAA", "BBB"]);
}

/// The zone is deleted and created again under a new identifier while the client has the old
/// one cached. A read with the stale identifier is answered 404, the zone is looked up again and
/// the read repeated: a removal never reports `NotPresent` for a value that is there. A write
/// that meets the stale identifier fails cleanly with a retryable error and drops it; the next
/// operation succeeds.
#[tokio::test]
async fn cloud_ru_stale_zone_id() {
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
    assert_eq!(values(&mock), ["v2", "v3"]);

    // The zone is recreated between the re-read and the write.
    let hook = control.clone();
    mock.faults().push(Fault::on("PATCH", RECORD).run(move || {
        hook.recreate_zone(ZONE);
    }));
    let e = add(&client, "v4").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(add(&client, "v4").await.unwrap(), AddOutcome::Appended);
    assert_eq!(values(&mock), ["v2", "v3", "v4"]);

    // `check` looks the zone up afresh and refreshes the cache.
    control.recreate_zone(ZONE);
    assert!(client.check(&[zone()]).await.unwrap().zones[0].found);
    let before = lookups();
    assert_eq!(add(&client, "v5").await.unwrap(), AddOutcome::Appended);
    assert_eq!(lookups(), before);
}

/// Record types the client does not offer, and SOA, are `UnsupportedRecordType` for every
/// record-level operation that names one, before any request.
#[tokio::test]
async fn cloud_ru_unsupported_record_types_send_nothing() {
    let (mock, client) = setup().await;
    for (rtype, text) in [
        (RecordType::PTR, "host.example.org."),
        (RecordType::TLSA, "3 1 1 0a1b"),
        (RecordType::DNAME, "target.example.net."),
        (
            RecordType::SOA,
            "ns.example.net. admin.example.net. 1 7200 3600 1209600 300",
        ),
    ] {
        let set = rrset(REC, rtype, None, &[text]);
        let errors = [
            client
                .set_rrset(&zone(), &set, Expect::Any)
                .await
                .unwrap_err(),
            client
                .delete_rrset(&zone(), &dn(REC), rtype, Expect::Any)
                .await
                .unwrap_err(),
            client
                .get_rrset(&zone(), &dn(REC), rtype)
                .await
                .unwrap_err(),
        ];
        for e in errors {
            assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{rtype}: {e:?}");
        }
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
    assert_eq!(mock.control().tokens_issued(), 0);
}

/// A create, an update and a delete of the record are each sent once whatever happens: a 502,
/// a 429 and a 401 are the operation's error, and the repeat starts with a read.
#[tokio::test]
async fn cloud_ru_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let inject = |method: &str, path: &str, status: u16| {
        let fault = Fault::on(method, path);
        mock.faults().push(if status == 429 {
            fault.rate_limited("1")
        } else {
            fault.status(status)
        });
    };
    let expected = |status: u16| match status {
        429 => ErrorKind::RateLimited,
        _ => ErrorKind::Transient,
    };
    let count = |method: &str, path: &str| mock.log().count(Some(method), path);
    for status in [502, 429, 401] {
        // Create.
        let before = count("POST", RECORDS);
        inject("POST", RECORDS, status);
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), expected(status), "{status}: {e:?}");
        assert_eq!(count("POST", RECORDS), before + 1, "{status}");
        assert!(mock.control().records().is_empty());
        assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);

        // Update that appends.
        let before = count("PATCH", RECORD);
        inject("PATCH", RECORD, status);
        let e = add(&client, "BBB").await.unwrap_err();
        assert_eq!(e.kind(), expected(status), "{status}: {e:?}");
        assert_eq!(count("PATCH", RECORD), before + 1, "{status}");
        assert_eq!(values(&mock), ["AAA"]);
        assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);

        // Update that removes.
        let before = count("PATCH", RECORD);
        inject("PATCH", RECORD, status);
        let e = remove(&client, "BBB").await.unwrap_err();
        assert_eq!(e.kind(), expected(status), "{status}: {e:?}");
        assert_eq!(count("PATCH", RECORD), before + 1, "{status}");
        assert_eq!(values(&mock), ["AAA", "BBB"]);
        assert_eq!(
            remove(&client, "BBB").await.unwrap(),
            RemoveOutcome::Removed
        );

        // Delete.
        let before = count("DELETE", RECORD);
        inject("DELETE", RECORD, status);
        let e = remove(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), expected(status), "{status}: {e:?}");
        assert_eq!(count("DELETE", RECORD), before + 1, "{status}");
        assert_eq!(values(&mock), ["AAA"]);
        assert_eq!(
            remove(&client, "AAA").await.unwrap(),
            RemoveOutcome::RrsetDeleted
        );
    }

    // The delete is answered 502 and not applied; meanwhile another writer adds a value. A
    // repeat of the delete would remove it.
    add(&client, "AAA").await.unwrap();
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("DELETE", RECORD)
            .run(move || hook.append_txt(NAME, "foreign"))
            .status(502),
    );
    let before = count("DELETE", RECORD);
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(count("DELETE", RECORD), before + 1);
    assert_eq!(values(&mock), ["AAA", "foreign"]);
    // The repeat reads the new state and removes only our value.
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(values(&mock), ["foreign"]);
}

/// A delete answered 404 is a success only when a new read finds no record: removed meanwhile
/// by someone else, the record is gone; with the zone recreated (and the record in it) the value
/// is still published, and the answer is a retryable `Conflict`.
#[tokio::test]
async fn cloud_ru_delete_not_found_reads_again() {
    let (mock, client) = setup().await;
    let control = mock.control();
    add(&client, "AAA").await.unwrap();
    let hook = control.clone();
    mock.faults().push(Fault::on("DELETE", RECORD).run(move || {
        hook.delete_record(NAME, "txt");
    }));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.records().is_empty());

    add(&client, "AAA").await.unwrap();
    let hook = control.clone();
    mock.faults().push(Fault::on("DELETE", RECORD).run(move || {
        hook.recreate_zone(ZONE);
    }));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(values(&mock), ["AAA"]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.records().is_empty());
}

/// The zone's listing shows every record at the name, so a CNAME next to other data, or other
/// data next to a CNAME, is refused after the read and before the second read and any write
/// (RFC 1034 section 3.6.2). Wildcard owners are told apart from the name below which they
/// apply, and data at other names does not count.
#[tokio::test]
async fn cloud_ru_cname_next_to_other_data_is_refused() {
    let (mock, client) = setup_records().await;
    let control = mock.control();
    control.insert_record(ZONE, "www.example.org", "a", 300, &["192.0.2.1"]);
    control.insert_record(
        ZONE,
        "alias.example.org",
        "cname",
        300,
        &["target.example.net"],
    );
    control.insert_record(ZONE, "*.w.example.org", "a", 300, &["192.0.2.1"]);
    control.insert_record(ZONE, "v.example.org", "a", 300, &["192.0.2.1"]);
    let before = control.records();

    let refused = [
        rrset(
            "www.example.org",
            RecordType::CNAME,
            None,
            &["target.example.net."],
        ),
        rrset("alias.example.org", RecordType::A, None, &["192.0.2.2"]),
        rrset("alias.example.org", RecordType::TXT, None, &["\"v\""]),
        rrset(
            "*.w.example.org",
            RecordType::CNAME,
            None,
            &["target.example.net."],
        ),
    ];
    for set in &refused {
        let listed = listings(&mock);
        let e = client
            .set_rrset(&zone(), set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
        // One read, no second read before a write, no write.
        assert_eq!(listings(&mock), listed + 1, "{set:?}");
    }
    assert_eq!(writes(&mock), 0);
    assert_eq!(control.records(), before);

    // At names without the other kind of data the same writes go through: the wildcard below
    // `v` is not `v`, and `w` is not the wildcard below it.
    for set in [
        rrset(
            "*.v.example.org",
            RecordType::CNAME,
            None,
            &["target.example.net."],
        ),
        rrset(
            "w.example.org",
            RecordType::CNAME,
            None,
            &["target.example.net."],
        ),
        rrset(
            "new.example.org",
            RecordType::CNAME,
            None,
            &["target.example.net."],
        ),
        rrset("www2.example.org", RecordType::A, None, &["192.0.2.2"]),
    ] {
        assert_eq!(
            client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
            SetOutcome::Created,
            "{set:?}"
        );
    }
}

// ---- The re-read before the write (design section 3.5) -----------------------------------------

/// A foreign value appears between the read and the re-read of an add that appends: nothing is
/// written, the answer is a retryable `Conflict`, and the repeat keeps the foreign value. Same
/// for a removal that leaves other values.
#[tokio::test]
async fn cloud_ru_reread_before_update() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("GET", RECORDS)
            .skip(1)
            .run(move || hook.append_txt(NAME, "foreign")),
    );
    let patches = mock.log().count(Some("PATCH"), RECORD);
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(mock.log().count(Some("PATCH"), RECORD), patches);
    assert_eq!(values(&mock), ["AAA", "foreign"]);
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    assert_eq!(values(&mock), ["AAA", "foreign", "BBB"]);

    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("GET", RECORDS)
            .skip(1)
            .run(move || hook.append_txt(NAME, "foreign2")),
    );
    let patches = mock.log().count(Some("PATCH"), RECORD);
    let e = remove(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(mock.log().count(Some("PATCH"), RECORD), patches);
    assert_eq!(values(&mock), ["AAA", "foreign", "BBB", "foreign2"]);
    assert_eq!(
        remove(&client, "BBB").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(values(&mock), ["AAA", "foreign", "foreign2"]);
}

/// A foreign value appears between the read and the re-read of a removal of our last value: the
/// record is not deleted, and the repeat removes only our value.
#[tokio::test]
async fn cloud_ru_reread_before_delete() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("GET", RECORDS)
            .skip(1)
            .run(move || hook.append_txt(NAME, "foreign")),
    );
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 0);
    assert_eq!(values(&mock), ["AAA", "foreign"]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(values(&mock), ["foreign"]);
}

/// A record appears between the read and the re-read of an add that would create one: nothing
/// is created, and the repeat appends to the new record.
#[tokio::test]
async fn cloud_ru_reread_before_create() {
    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("GET", RECORDS)
            .skip(1)
            .run(move || hook.append_txt(NAME, "foreign")),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(mock.log().count(Some("POST"), RECORDS), 0);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);
    assert_eq!(values(&mock), ["foreign", "AAA"]);
}

/// A record created by someone else after both reads makes the create fail; the client reads
/// again, finds the record and answers a retryable `Conflict`. A refusal with no record there is
/// the refusal.
#[tokio::test]
async fn cloud_ru_create_conflict_is_conflict() {
    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("POST", RECORDS).run(move || hook.append_txt(NAME, "foreign")));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(values(&mock), ["foreign"]);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);

    let other = dn("_acme-challenge.www.example.org");
    mock.faults().push(Fault::on("POST", RECORDS).respond(
        400,
        r#"{"code":3,"message":"values are invalid","details":[]}"#,
    ));
    let e = client
        .add_txt_value(&zone(), &other, &txt("AAA"), None)
        .await
        .unwrap_err();
    match e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(status, Some(400));
            assert_eq!(detail.as_str(), "values are invalid");
        }
        other => panic!("{other:?}"),
    }
}

/// A refusal carries the `code` of the `rpcStatus`, in decimal: in an error answer and in the
/// `error` of a finished operation. The kinds do not change.
#[tokio::test]
async fn cloud_ru_refusal_carries_the_provider_code() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", RECORDS).respond(
        400,
        r#"{"code":3,"message":"values are invalid","details":[]}"#,
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("3"));
    // The mock's failed operation has code 9.
    mock.control().fail_next_operation("quota exceeded");
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("9"));
    // A listing refused without a code.
    mock.faults()
        .push(Fault::on("GET", ZONES).respond(400, r#"{"message":"bad"}"#));
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code(), None);
}

/// A code that echoes a credential is not carried, and the credential appears nowhere in the
/// error. The codes are numbers, so the access key's ID and secret are numeric here.
#[tokio::test]
async fn cloud_ru_provider_code_never_carries_a_credential() {
    let mut seed = Seed::standard();
    seed.key_id = "7700112233".into();
    seed.secret = "8800445566".into();
    let mock = CloudRuMock::start(seed.clone()).await;
    let mut config = settings(&mock);
    config.key_id = seed.key_id.clone();
    let client = CloudRu::new(config, credentials(&seed.secret), &context()).unwrap();
    for secret in [&seed.key_id, &seed.secret] {
        let body = format!(r#"{{"code":{secret},"message":"refused","details":[]}}"#);
        mock.faults()
            .push(Fault::on("POST", RECORDS).respond(400, body));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
        assert_eq!(e.provider_code(), None, "{secret}");
        let text = format!("{e} | {e:?}");
        assert!(!text.contains(secret.as_str()), "{text}");
    }
}

// ---- Operations (design section 3.7) -----------------------------------------------------------

/// The operation is polled until it is done; an operation done in the write's answer is not
/// polled; one that finishes with an error is `Rejected` with the provider's message and nothing
/// changed; a poll that fails with a server error is followed by another; a poll that is refused
/// is `Transient`, and the repeat converges.
#[tokio::test]
async fn cloud_ru_operations_are_polled() {
    let (mock, client) = setup().await;
    let polls = || mock.log().count(Some("GET"), OPERATIONS);
    mock.control().set_operation_polls(3);
    add(&client, "AAA").await.unwrap();
    assert_eq!(polls(), 3);
    mock.control().set_operation_polls(0);
    add(&client, "BBB").await.unwrap();
    assert_eq!(polls(), 3, "done at once");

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
    assert_eq!(values(&mock), ["AAA", "BBB"]);

    // One look fails with all its attempts (three answers 500): the polling goes on, and the
    // next look finds the operation done.
    let before = polls();
    mock.faults()
        .push(Fault::on("GET", OPERATIONS).times(3).status(500));
    assert_eq!(add(&client, "CCC").await.unwrap(), AddOutcome::Appended);
    assert_eq!(polls(), before + 4, "three failed attempts and one look");

    // A look that fails in a way another look cannot cure ends the polling at once.
    let before = polls();
    mock.faults().push(Fault::on("GET", OPERATIONS).status(403));
    let e = add(&client, "DDD").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(polls(), before + 1);
    // The write was accepted; its outcome is unknown to the client. A repeat converges.
    assert_eq!(
        add(&client, "DDD").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
}

/// A write the provider accepted (2xx) whose operation cannot be read is `Transient`, not
/// `Protocol`: the write may have happened, and a repeat converges.
#[tokio::test]
async fn cloud_ru_unreadable_operation_is_transient() {
    let (mock, client) = setup().await;
    // Not an operation at all; the create is not applied by the fault.
    mock.faults()
        .push(Fault::on("POST", RECORDS).respond(200, "<html>accepted</html>"));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.is_retryable());
    // An operation whose identifier cannot go into a URL.
    mock.faults()
        .push(Fault::on("POST", RECORDS).respond(200, r#"{"id":"../../v1/x","done":false}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

/// An operation `error` without a code: empty, it is `OK` (Proto3 JSON omits a zero); with a
/// message, it is a refusal rather than a success.
#[tokio::test]
async fn cloud_ru_operation_error_without_code() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("GET", OPERATIONS).respond(
        200,
        r#"{"id":"00000000-0000-4000-8000-0000000000aa","done":true,"error":{}}"#,
    ));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    mock.faults().push(Fault::on("GET", OPERATIONS).respond(
        200,
        r#"{"id":"00000000-0000-4000-8000-0000000000aa","done":true,"error":{"message":"quota exceeded"}}"#,
    ));
    let e = add(&client, "BBB").await.unwrap_err();
    match e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(status, None);
            assert_eq!(detail.as_str(), "quota exceeded");
        }
        other => panic!("{other:?}"),
    }
}

/// An operation that never finishes keeps the add waiting through look after look, and the
/// write is sent once. That the looks are bounded, and that the add then ends with `Transient`,
/// is the unit test `an_operation_that_keeps_running_is_transient_after_the_last_look` in
/// `src/providers/cloud_ru/api.rs` with a lowered bound: the production bound of 60 looks at the 250 ms floor takes 15
/// seconds.
#[tokio::test]
async fn cloud_ru_unfinished_operation_keeps_being_polled() {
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

/// A delete whose operation finishes with `NOT_FOUND` is treated like a delete answered 404:
/// done once a new read finds no record.
#[tokio::test]
async fn cloud_ru_delete_operation_not_found_reads_again() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("DELETE", RECORD)
            .run(move || hook.delete_record(NAME, "txt"))
            .respond(
                200,
                r#"{"id":"00000000-0000-4000-8000-0000000000aa","done":true,"error":{"code":5,"message":"record not found"}}"#,
            ),
    );
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
}

// ---- Listings ----------------------------------------------------------------------------------

/// A listing page without its list field is an empty page: the OpenAPI marks the field optional
/// and Proto3 JSON omits an empty repeated field. A list given as `null` or as another type is
/// `Protocol`, never "empty". Either way no record is created over one the client could not see:
/// an empty page read over an existing record leads to a refused create, a new read and
/// `Conflict`.
#[tokio::test]
async fn cloud_ru_missing_list_is_protocol() {
    let (mock, client) = setup().await;
    mock.control().append_txt(NAME, "foreign");
    for (path, body) in [
        // The zones first: after a successful lookup the zone identifier is cached.
        (ZONES, r#"{"zones":null}"#),
        (ZONES, r#"{"zones":{}}"#),
        (ZONES, r#"{"zones":[],"nextPageToken":7}"#),
        (RECORDS, r#"{"records":null}"#),
        (RECORDS, r#"{"records":"none"}"#),
    ] {
        mock.faults()
            .push(Fault::on("GET", path).respond(200, body));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{path} {body}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);

    // An omitted list is an empty page: no zone, or no record.
    let other = DomainName::parse("example.net").unwrap();
    mock.faults()
        .push(Fault::on("GET", ZONES).respond(200, r#"{"nextPageToken":""}"#));
    let e = client
        .add_txt_value(&other, &dn("x.example.net"), &txt("AAA"), None)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    // The read and the re-read see an empty zone; the create meets the existing record and is
    // refused; the new read finds it.
    mock.faults()
        .push(Fault::on("GET", RECORDS).times(2).respond(200, "{}"));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(values(&mock), ["foreign"]);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);
}

/// A listing whose pages do not end is an error, never a shorter result: a page token that does
/// not advance.
#[tokio::test]
async fn cloud_ru_truncated_listing_is_protocol() {
    let (mock, client) = setup().await;
    mock.faults().push(
        Fault::on("GET", ZONES)
            .times(2)
            .respond(200, r#"{"zones":[],"nextPageToken":"pg-same"}"#),
    );
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults().push(
        Fault::on("GET", RECORDS)
            .times(2)
            .respond(200, r#"{"records":[],"nextPageToken":"pg-same"}"#),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// A record listing that holds a record of another zone, or one without `publicZoneId`, did
/// not honor its filter: `Protocol`, nothing written.
#[tokio::test]
async fn cloud_ru_listing_of_another_zone_is_protocol() {
    let (mock, client) = setup().await;
    let zone_id = mock.control().zone_id(ZONE);
    for zone_field in [json!("00000000-0000-4000-8000-0000000000ee"), Value::Null] {
        let mut record = json!({
            "id": "00000000-0000-4000-8000-0000000000aa",
            "name": "_acme-challenge",
            "type": "txt",
            "values": ["AAA"],
            "ttl": "60"
        });
        if !zone_field.is_null() {
            record["publicZoneId"] = zone_field.clone();
        }
        let body = json!({"records": [record]}).to_string();
        mock.faults()
            .push(Fault::on("GET", RECORDS).respond(200, body.clone()));
        let e = remove(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{zone_field}: {e:?}");
        mock.faults()
            .push(Fault::on("GET", RECORDS).respond(200, body));
        let e = add(&client, "BBB").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{zone_field}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);
    // The same record in the right zone is read.
    let body = json!({"records": [{
        "id": "00000000-0000-4000-8000-0000000000aa",
        "publicZoneId": zone_id,
        "name": "_acme-challenge",
        "type": "txt",
        "values": ["AAA"],
        "ttl": "60"
    }]})
    .to_string();
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(200, body));
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
}

/// Every page of the record listing is read: the TXT record on the last page is found.
#[tokio::test]
async fn cloud_ru_listings_read_every_page() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_page_size_cap(2);
    for i in 0..5 {
        control.insert_record(
            ZONE,
            &format!("host{i}.example.org"),
            "a",
            300,
            &["192.0.2.1"],
        );
    }
    control.insert_record(ZONE, NAME, "txt", 60, &["AAA"]);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    // Six records, two per page; the add reads once (nothing is written, so no re-read).
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 3);
}

/// Two TXT records for one name contradict the documented model: `Protocol`, nothing written.
#[tokio::test]
async fn cloud_ru_several_txt_records_are_protocol() {
    let (mock, client) = setup().await;
    mock.control().insert_record(ZONE, NAME, "txt", 60, &["a"]);
    mock.control().insert_record(ZONE, NAME, "txt", 60, &["b"]);
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    let e = remove(&client, "a").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// Owner names are recognized in the relative form, as `@` for the zone itself, and in the
/// absolute form with a trailing dot; the client sends the relative form and `@`. A name
/// without a trailing dot that also reads as an absolute name inside the zone cannot be placed:
/// when either reading is the requested name, the operation is `Protocol` and writes nothing,
/// so a published value is never reported absent and no create goes to an occupied name.
#[tokio::test]
async fn cloud_ru_owner_names() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record(ZONE, NAME, "txt", 60, &["AAA"]);
    control.insert_record(ZONE, ZONE, "txt", 60, &["apex"]);
    for style in [NameStyle::Relative, NameStyle::Absolute] {
        control.set_name_style(style);
        assert_eq!(
            add(&client, "AAA").await.unwrap(),
            AddOutcome::AlreadyPresent,
            "{style:?}"
        );
        assert_eq!(
            client
                .add_txt_value(&zone(), &zone(), &txt("apex"), None)
                .await
                .unwrap(),
            AddOutcome::AlreadyPresent,
            "{style:?}"
        );
    }

    // The API spells absolute names without the dot: `_acme-challenge.example.org`.
    control.set_name_style(NameStyle::AbsoluteNoDot);
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    let e = client
        .add_txt_value(&zone(), &zone(), &txt("x"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
    assert_eq!(values(&mock), ["AAA"]);

    // A relative name that ends with the zone's text is ambiguous in the same way.
    control.set_name_style(NameStyle::Relative);
    let deep = "_acme-challenge.example.org.example.org";
    control.insert_record(ZONE, deep, "txt", 60, &["BBB"]);
    let e = client
        .remove_txt_value(&zone(), &dn(deep), &txt("BBB"))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
    control.delete_record(deep, "txt");

    let other = dn("_acme-challenge.www.example.org");
    client
        .add_txt_value(&zone(), &other, &txt("CCC"), None)
        .await
        .unwrap();
    control.delete_record(ZONE, "txt");
    client
        .add_txt_value(&zone(), &zone(), &txt("DDD"), None)
        .await
        .unwrap();
    let names: Vec<Value> = mock
        .log()
        .matching(Some("POST"), RECORDS)
        .iter()
        .map(|r| r.body_json().unwrap()["name"].clone())
        .collect();
    assert_eq!(names, [json!("_acme-challenge.www"), json!("@")]);
}

/// A record with the wildcard flag stands for the names below its owner, never for the owner
/// itself; a wildcard owner name is refused before any request.
#[tokio::test]
async fn cloud_ru_wildcards() {
    let (mock, client) = setup().await;
    let wildcard = json!({"records": [{
        "id": "00000000-0000-4000-8000-0000000000aa",
        "publicZoneId": mock.control().zone_id(ZONE),
        "name": "_acme-challenge",
        "type": "txt",
        "values": ["AAA"],
        "ttl": "60",
        "wildcard": true
    }]})
    .to_string();
    // The read, then the re-read.
    mock.faults()
        .push(Fault::on("GET", RECORDS).times(2).respond(200, wildcard));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(values(&mock), ["AAA"]);

    mock.log().clear();
    let e = client
        .add_txt_value(&zone(), &dn("*.example.org"), &txt("AAA"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty());
}

// ---- TXT records -------------------------------------------------------------------------------

/// The first value creates the record: the relative name, lowercase type, the configured TTL,
/// the value unquoted. A requested TTL is used for a new record only; an existing record keeps
/// its TTL.
#[tokio::test]
async fn cloud_ru_add_creates_record() {
    let (mock, client) = setup().await;
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    let post = mock.log().matching(Some("POST"), RECORDS).pop().unwrap();
    let zone_id = mock.control().zone_id(ZONE);
    assert_eq!(
        post.body_json().unwrap(),
        json!({
            "publicZoneId": zone_id,
            "name": "_acme-challenge",
            "type": "txt",
            "values": ["AAA"],
            "ttl": 60
        })
    );
    assert_eq!(post.header("content-type"), Some("application/json"));
    assert!(
        post.header("authorization")
            .is_some_and(|h| h.starts_with("Bearer eyJ-mock-"))
    );
    assert_eq!(mock.control().record(NAME, "txt").unwrap().ttl, 60);

    let other = dn("_acme-challenge.www.example.org");
    let ttl = zonewright::RrsetTtl::from_secs(300).unwrap();
    client
        .add_txt_value(&zone(), &other, &txt("AAA"), Some(ttl))
        .await
        .unwrap();
    assert_eq!(
        mock.control().record(other.as_str(), "txt").unwrap().ttl,
        300
    );
    client
        .add_txt_value(&zone(), &other, &txt("BBB"), Some(ttl))
        .await
        .unwrap();
    mock.control()
        .insert_record(ZONE, "x.example.org", "txt", 3600, &["foreign"]);
    client
        .add_txt_value(&zone(), &dn("x.example.org"), &txt("AAA"), Some(ttl))
        .await
        .unwrap();
    assert_eq!(
        mock.control().record("x.example.org", "txt").unwrap().ttl,
        3600
    );
}

/// The TXT dialect: a quoted value is read as its content, an unquoted one as it is, and text
/// the dialect cannot decode is a foreign value written back unchanged.
#[tokio::test]
async fn cloud_ru_txt_dialect() {
    let (mock, client) = setup().await;
    let undecodable = "\"a\" b \"";
    mock.control()
        .insert_record(ZONE, NAME, "txt", 60, &["\"AAA\"", "BBB", undecodable]);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        add(&client, "BBB").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(add(&client, "CCC").await.unwrap(), AddOutcome::Appended);
    assert_eq!(values(&mock), ["\"AAA\"", "BBB", undecodable, "CCC"]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(values(&mock), ["BBB", undecodable, "CCC"]);
    // Only plain values are accepted, before any request.
    mock.log().clear();
    let e = client
        .add_txt_value(&zone(), &name(), &Txt::new("a b").unwrap(), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty());
}

/// A read-only record refuses every write with `Rejected` before any write request; a value it
/// already holds is reported present, and an absent value not present.
#[tokio::test]
async fn cloud_ru_read_only_record_is_rejected() {
    let (mock, client) = setup().await;
    mock.control()
        .insert_record(ZONE, NAME, "txt", 60, &["AAA", "BBB"]);
    mock.control().set_read_only(NAME, "txt", true);
    let e = add(&client, "CCC").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        remove(&client, "CCC").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    mock.control().delete_record(NAME, "txt");
    mock.control()
        .insert_record(ZONE, NAME, "txt", 60, &["AAA"]);
    mock.control().set_read_only(NAME, "txt", true);
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// A TXT record with GSLB links is not an rrset: an add or a remove at its name is `Rejected`
/// after the read, whatever the values hold, and nothing is written (design section 3.4).
#[tokio::test]
async fn cloud_ru_gslb_txt_record_is_rejected() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record(ZONE, NAME, "txt", 60, &["AAA"]);
    control.set_gslb(
        NAME,
        "txt",
        Some(json!({
            "links": [{"fqdn": "server1.example.org", "isEnabled": true}],
            "balancingPolicy": "BALANCING_POLICY_ROUND_ROBIN"
        })),
    );
    let before = control.record(NAME, "txt").unwrap();
    for value in ["AAA", "BBB"] {
        let e = add(&client, value).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{value}: {e:?}");
        let e = remove(&client, value).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{value}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);
    assert_eq!(control.record(NAME, "txt").unwrap(), before);
    // GSLB data without links leaves the record an rrset.
    control.set_gslb(NAME, "txt", Some(json!({"links": []})));
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
}

#[tokio::test]
async fn cloud_ru_other_types_at_the_name_are_untouched() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record(ZONE, NAME, "a", 300, &["192.0.2.1"]);
    let before = control.record(NAME, "a").unwrap();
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
    assert_eq!(control.record(NAME, "a").unwrap(), before);
    assert!(control.record(NAME, "txt").is_none());
}

// ---- Zones -------------------------------------------------------------------------------------

/// A zone the project does not have: `ZoneNotFound` for every operation, nothing written;
/// `check` reports it as not found.
#[tokio::test]
async fn cloud_ru_zone_not_found() {
    let (mock, client) = setup().await;
    let (other_zone, other_name) = (dn("example.net"), dn("x.example.net"));
    let e = client
        .add_txt_value(&other_zone, &other_name, &txt("A"), None)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    let e = client
        .remove_txt_value(&other_zone, &other_name, &txt("A"))
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    let report = client.check(&[zone(), other_zone]).await.unwrap();
    assert!(report.credentials_verified);
    assert!(report.zones[0].found && !report.zones[1].found);
    assert_eq!(writes(&mock), 0);
}

/// Two zones of the project with one name: the client cannot tell which holds the records and
/// never takes the first, so every operation on the name is `Config` with a text that says so;
/// `check` reports the zone as not found with the same reason, and `list_zones` lists the name
/// but does not cache an identifier for it.
#[tokio::test]
async fn cloud_ru_several_zones_with_one_name_are_a_config_error() {
    let (mock, client) = setup().await;
    mock.control().insert_zone(ZONE, PROJECT);
    let ambiguous = |e: Error| {
        assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
        assert!(
            e.to_string()
                .contains("more than one public zone of this name"),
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
    let set = rrset_of(
        NAME,
        RecordType::TXT,
        None,
        vec![rd(RecordType::TXT, "\"v\"")],
    );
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
        detail.as_str().contains("more than one public zone"),
        "{detail}"
    );
    let zones = client.list_zones().await.unwrap();
    assert_eq!(zones.len(), 1);
    ambiguous(remove(&client, "AAA").await.unwrap_err());
    assert_eq!(writes(&mock), 0);
}

/// A name whose identifier is cached loses it when `list_zones` finds that a second zone of the
/// project now carries the name, or that its zone is now read-only: the operation after it is
/// refused before any write, where it would have gone on with the cached identifier (design
/// section 3.8).
#[tokio::test]
async fn cloud_ru_list_zones_forgets_a_name_it_cannot_use() {
    let (mock, client) = setup().await;
    assert_eq!(client.list_zones().await.unwrap().len(), 1);
    mock.control().insert_zone(ZONE, PROJECT);
    assert_eq!(client.list_zones().await.unwrap().len(), 1);
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
    assert_eq!(writes(&mock), 0);

    let (mock, client) = setup().await;
    assert_eq!(client.list_zones().await.unwrap().len(), 1);
    mock.control().set_zone_read_only(ZONE, true);
    assert!(client.list_zones().await.unwrap().is_empty());
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// A zone that the listing holds twice, under one identifier, is one zone and not a name that
/// two zones carry: the operations work, `check` finds the zone, and `list_zones` lists the
/// name once and caches its identifier.
#[tokio::test]
async fn cloud_ru_a_zone_listed_twice_is_one_zone() {
    let (mock, client) = setup().await;
    let id = mock.control().zone_id(ZONE);
    let entry = serde_json::json!({
        "id": id, "projectId": PROJECT, "name": ZONE, "domain": "example.org.",
        "readOnly": false,
    });
    let body = serde_json::json!({"zones": [entry.clone(), entry]});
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
    let client = client_with(&mock, SECRET, &context());
    let zones = client.list_zones().await.unwrap();
    assert_eq!(zones.len(), 1);
    assert_eq!(zones[0].name, zone());
    let lookups = mock.log().count(Some("GET"), ZONES);
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    assert_eq!(mock.log().count(Some("GET"), ZONES), lookups);
    assert_eq!(values(&mock), ["AAA", "BBB"]);
}

/// A read-only zone is reported as not usable by `check`, refused for writes, and left out of
/// `list_zones`.
#[tokio::test]
async fn cloud_ru_read_only_zone() {
    let (mock, client) = setup().await;
    mock.control().set_zone_read_only(ZONE, true);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(!report.zones[0].found);
    assert!(report.zones[0].detail.is_some());
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(client.list_zones().await.unwrap().is_empty());
    assert_eq!(writes(&mock), 0);
}

/// `check` lists the project's zones once for all the zones it is given.
#[tokio::test]
async fn cloud_ru_check_lists_the_zones_once() {
    let (mock, client) = setup().await;
    let report = client
        .check(&[zone(), dn("missing.example"), dn("example.net")])
        .await
        .unwrap();
    assert_eq!(report.zones.len(), 3);
    assert!(report.zones[0].found);
    assert!(!report.zones[1].found && !report.zones[2].found);
    assert_eq!(mock.log().count(Some("GET"), ZONES), 1);
    client.check(&[]).await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), ZONES), 1);
}

/// Every call of `check` exchanges the access key again, even with a valid token cached, and
/// reads the records of each zone it finds.
#[tokio::test]
async fn cloud_ru_check_exercises_the_credentials() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.control().tokens_issued(), 1);
    let report = client.check(&[]).await.unwrap();
    assert!(report.credentials_verified);
    assert_eq!(mock.control().tokens_issued(), 2);
    let reads = mock.log().count(Some("GET"), RECORDS);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found);
    assert_eq!(mock.control().tokens_issued(), 3);
    assert_eq!(mock.log().count(Some("GET"), RECORDS), reads + 1);
}

/// A project the key cannot use is an error, never an empty result.
#[tokio::test]
async fn cloud_ru_foreign_project_is_forbidden() {
    let mock = CloudRuMock::start(Seed::standard()).await;
    let mut config = settings(&mock);
    config.project_id = "6f0d2b1e-0000-4000-8000-0000000000ff".into();
    let client = CloudRu::new(config, credentials(SECRET), &context()).unwrap();
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
}

/// The public zones of the project, every page, sorted; read-only and foreign ones left out.
#[tokio::test]
async fn cloud_ru_list_zones() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_page_size_cap(1);
    control.insert_zone("b.example.net", PROJECT);
    control.insert_zone("a.example.net", PROJECT);
    control.insert_zone("ro.example.net", PROJECT);
    control.set_zone_read_only("ro.example.net", true);
    let zones: Vec<String> = client
        .list_zones()
        .await
        .unwrap()
        .into_iter()
        .map(|z| z.name.as_str().to_owned())
        .collect();
    assert_eq!(zones, ["a.example.net.", "b.example.net.", "example.org."]);
    assert_eq!(mock.log().count(Some("GET"), ZONES), 4);
    // The identifiers were cached: an add needs no zone lookup.
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), ZONES), 4);
}

// ---- Tokens ------------------------------------------------------------------------------------

/// The token request carries the key ID and the secret as JSON, and no authorization header.
#[tokio::test]
async fn cloud_ru_token_request_shape() {
    let (mock, client) = setup().await;
    client.check(&[]).await.unwrap();
    let request = mock.log().matching(Some("POST"), TOKENS).pop().unwrap();
    assert_eq!(
        request.body_json().unwrap(),
        json!({"keyId": KEY_ID, "secret": SECRET})
    );
    assert_eq!(request.header("content-type"), Some("application/json"));
    assert_eq!(request.header("authorization"), None);
}

#[tokio::test]
async fn cloud_ru_token_is_cached() {
    let (mock, client) = setup().await;
    for i in 0..5 {
        add(&client, &format!("V{i}")).await.unwrap();
    }
    assert_eq!(mock.control().tokens_issued(), 1);
}

/// Concurrent operations of one client share one token request.
#[tokio::test]
async fn cloud_ru_token_single_flight() {
    let (mock, client) = setup().await;
    let client = Arc::new(client);
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..10 {
        let client = client.clone();
        tasks.spawn(async move {
            let name = dn(&format!("d{i}.example.org"));
            client
                .add_txt_value(&zone(), &name, &txt("AAA"), None)
                .await
                .unwrap();
        });
    }
    while let Some(done) = tasks.join_next().await {
        done.unwrap();
    }
    assert_eq!(mock.control().tokens_issued(), 1);
}

/// A revoked token is answered 401; the client obtains a new one and repeats the read.
#[tokio::test]
async fn cloud_ru_rejected_token_is_renewed() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    mock.control().revoke_tokens();
    remove(&client, "AAA").await.unwrap();
    assert_eq!(mock.control().tokens_issued(), 2);
}

/// A 401 for a freshly obtained token is `Auth`.
#[tokio::test]
async fn cloud_ru_repeated_401_is_auth() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", RECORDS).times(5).status(401));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// A secret the token service refuses is `Auth` for every operation, and no DNS request is made
/// without a token; the error does not quote the secret.
#[tokio::test]
async fn cloud_ru_wrong_secret_is_auth() {
    let mock = CloudRuMock::start(Seed::standard()).await;
    let client = client_with(&mock, "wrong-canary-5", &context());
    let results = [
        client.check(&[zone()]).await.map(|_| ()),
        client.list_zones().await.map(|_| ()),
        add(&client, "A").await.map(|_| ()),
        remove(&client, "A").await.map(|_| ()),
    ];
    for result in results {
        let e = result.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
        assert!(!format!("{e} {e:?} {client:?}").contains("wrong-canary-5"));
    }
    assert_eq!(mock.log().count(None, "/v1/**"), 0);
    // A 400 from the token service is an authentication error too.
    mock.faults()
        .push(Fault::on("POST", TOKENS).respond(400, r#"{"code":3,"message":"bad key"}"#));
    let good = client_with(&mock, SECRET, &context());
    let e = good.check(&[]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
}

// ---- Transport ---------------------------------------------------------------------------------

/// A short `Retry-After` on a read is waited out; a long one is `RateLimited` with the wait.
#[tokio::test]
async fn cloud_ru_rate_limit() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", RECORDS).rate_limited("1"));
    add(&client, "AAA").await.unwrap();
    mock.faults()
        .push(Fault::on("GET", RECORDS).rate_limited("120"));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), Some(Duration::from_secs(120)));
}

/// A 5xx on a read is retried; three in a row are `Transient`, which is retryable.
#[tokio::test]
async fn cloud_ru_server_errors_are_retried_then_transient() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("GET", RECORDS).status(500));
    add(&client, "AAA").await.unwrap();
    mock.faults()
        .push(Fault::on("GET", RECORDS).times(3).status(503));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(writes(&mock), 1);
}

/// Error answers are `Rejected` with the status and the `rpcStatus` message.
#[tokio::test]
async fn cloud_ru_refusals_are_rejected() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("GET", RECORDS).respond(
        400,
        r#"{"code":3,"message":"invalid page token","details":[]}"#,
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    match e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(status, Some(400));
            assert_eq!(detail.as_str(), "invalid page token");
        }
        other => panic!("{other:?}"),
    }
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn cloud_ru_from_json_builds_the_client() {
    let mock = CloudRuMock::start(Seed::standard()).await;
    let settings = json!({
        "project_id": PROJECT,
        "key_id": KEY_ID,
        "operation_poll_ms": 250,
        "dns_url": mock.dns_url(),
        "iam_url": mock.iam_url(),
    })
    .to_string();
    let client = AnyProvider::from_json(
        ProviderId::CloudRu,
        &settings,
        &SecretString::from(format!("{{\"secret\": \"{SECRET}\", \"other\": 1}}")),
        &context(),
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::CloudRu);
    assert!(client.check(&[zone()]).await.unwrap().zones[0].found);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

/// Configuration errors are `Config`, name the key and never repeat a value.
#[test]
fn cloud_ru_config_errors_name_no_value() {
    let ctx = context();
    let canary = "cfg-canary-91d2";
    let base = || {
        json!({
            "project_id": PROJECT,
            "key_id": KEY_ID,
            "dns_url": "http://127.0.0.1:1",
            "iam_url": "http://127.0.0.1:1/api/v1/auth/token",
        })
    };
    let with = |key: &str, value: Value| {
        let mut settings = base();
        settings[key] = value;
        settings
    };
    let without = |key: &str| {
        let mut settings = base();
        settings.as_object_mut().unwrap().remove(key);
        settings
    };
    let secret = json!({"secret": "s"}).to_string();
    let cases = [
        (without("project_id"), secret.clone(), "project_id"),
        (without("key_id"), secret.clone(), "key_id"),
        (with(canary, json!(canary)), secret.clone(), "unknown keys"),
        (with("project_id", json!("")), secret.clone(), "project_id"),
        (
            with("project_id", json!(format!("{canary}\n"))),
            secret.clone(),
            "project_id",
        ),
        (
            with("key_id", json!(format!("{canary}\u{7}"))),
            secret.clone(),
            "key_id",
        ),
        (with("ttl", json!(30)), secret.clone(), "ttl"),
        (with("ttl", json!(86_401)), secret.clone(), "ttl"),
        (
            with("operation_poll_ms", json!(10)),
            secret.clone(),
            "operation_poll_ms",
        ),
        (
            with(
                "dns_url",
                json!(format!("https://u:{canary}@dns.example.org")),
            ),
            secret.clone(),
            "dns_url",
        ),
        (
            with(
                "iam_url",
                json!(format!("https://iam.example.org/?{canary}")),
            ),
            secret.clone(),
            "iam_url",
        ),
        (
            base(),
            json!({"secret": 5, canary: canary}).to_string(),
            "secret",
        ),
        (base(), json!({"password": canary}).to_string(), "secret"),
        (base(), json!({"secret": ""}).to_string(), "secret"),
    ];
    for (settings, credentials, key) in cases {
        let e = AnyProvider::from_json(
            ProviderId::CloudRu,
            &settings.to_string(),
            &SecretString::from(credentials),
            &ctx,
        )
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config, "{key}: {e:?}");
        let text = format!("{e} | {e:?}");
        assert!(text.contains(key), "{key}: {text}");
        assert!(!text.contains(canary), "{key}: {text}");
    }
}

/// Every key of the metadata is a key of the settings or of the credentials, and the other way
/// round; the defaults agree.
#[test]
fn cloud_ru_config_keys_match_metadata() {
    let meta = ProviderId::CloudRu.meta();
    let config = CloudRuConfig::new("p".into(), "k".into());
    let settings = serde_json::to_value(&config).unwrap();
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
    assert_eq!(secret, ["secret"]);
    let mut required: Vec<&str> = meta
        .fields
        .iter()
        .filter(|f| f.required)
        .map(|f| f.key)
        .collect();
    required.sort_unstable();
    assert_eq!(required, ["key_id", "project_id", "secret"]);
    for field in meta.fields.iter().filter(|f| f.default.is_some()) {
        let value = &settings[field.key];
        let text = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        assert_eq!(Some(text.as_str()), field.default, "{}", field.key);
    }
    // The client's `Debug` shows the settings but not the key ID.
    let mock_free = CloudRu::new(
        {
            let mut c = CloudRuConfig::new("p".into(), "key-id-canary-77".into());
            c.dns_url = "http://127.0.0.1:1".into();
            c.iam_url = "http://127.0.0.1:1/token".into();
            c
        },
        credentials("s"),
        &context(),
    )
    .unwrap();
    let debug = format!("{mock_free:?}");
    assert!(
        debug.contains("project_id") && !debug.contains("key-id-canary-77"),
        "{debug}"
    );
}

// ---- Record level ------------------------------------------------------------------------------

/// Every type in the record-level list goes through set, get and list with canonical equality,
/// at an ordinary name, the apex, an internationalized name and wildcard names; is written in
/// the form of the provider's record types page (names without the final dot, TXT and SPF as
/// the text itself, a long TXT value as one string); is `Unchanged` on a repeat without a write;
/// and is deleted under an exact expectation.
#[tokio::test]
async fn cloud_ru_record_round_trips() {
    let (mock, client) = setup_records().await;
    let long = "k".repeat(300);
    let idn = dn("пример.example.org");
    let idn_name = idn.as_str().to_owned();
    let cases: Vec<(&str, RecordType, Vec<RecordData>, Vec<&str>)> = vec![
        (
            REC,
            RecordType::A,
            vec![
                rd(RecordType::A, "192.0.2.1"),
                rd(RecordType::A, "192.0.2.2"),
            ],
            vec!["192.0.2.1", "192.0.2.2"],
        ),
        (
            REC,
            RecordType::AAAA,
            vec![
                rd(RecordType::AAAA, "2001:db8::1"),
                rd(RecordType::AAAA, "2001:db8::2:1"),
            ],
            vec!["2001:db8::1", "2001:db8::2:1"],
        ),
        (
            REC,
            RecordType::CAA,
            vec![
                rd(RecordType::CAA, "0 issue \"ca.example.net\""),
                rd(RecordType::CAA, "128 iodef \"mailto:ops@example.org\""),
            ],
            vec![
                "0 issue \"ca.example.net\"",
                "128 iodef \"mailto:ops@example.org\"",
            ],
        ),
        (
            "cname.example.org",
            RecordType::CNAME,
            vec![rd(RecordType::CNAME, "target.example.net.")],
            vec!["target.example.net"],
        ),
        (
            REC,
            RecordType::MX,
            vec![
                rd(RecordType::MX, "10 mail.example.org."),
                rd(RecordType::MX, "20 mx2.example.net."),
            ],
            vec!["10 mail.example.org", "20 mx2.example.net"],
        ),
        (
            "nomail.example.org",
            RecordType::MX,
            vec![rd(RecordType::MX, "0 .")],
            vec!["0 ."],
        ),
        (
            "sub.example.org",
            RecordType::NS,
            vec![
                rd(RecordType::NS, "ns1.example.net."),
                rd(RecordType::NS, "ns2.example.net."),
            ],
            vec!["ns1.example.net", "ns2.example.net"],
        ),
        (
            REC,
            SPF,
            vec![spf_data("v=spf1 ip4:192.0.2.0/24 -all")],
            vec!["v=spf1 ip4:192.0.2.0/24 -all"],
        ),
        (
            "_sip._tcp.example.org",
            RecordType::SRV,
            vec![
                rd(RecordType::SRV, "10 20 5060 sip.example.org."),
                rd(RecordType::SRV, "0 5 5061 sip2.example.org."),
            ],
            vec!["0 5 5061 sip2.example.org", "10 20 5060 sip.example.org"],
        ),
        (
            REC,
            RecordType::TXT,
            vec![txt_data("v=spf1 mx -all"), txt_data(&long)],
            vec![long.as_str(), "v=spf1 mx -all"],
        ),
        (
            ZONE,
            RecordType::A,
            vec![rd(RecordType::A, "192.0.2.10")],
            vec!["192.0.2.10"],
        ),
        (
            ZONE,
            RecordType::MX,
            vec![rd(RecordType::MX, "10 mail.example.org.")],
            vec!["10 mail.example.org"],
        ),
        (
            ZONE,
            RecordType::TXT,
            vec![txt_data("apex-value")],
            vec!["apex-value"],
        ),
        (
            &idn_name,
            RecordType::A,
            vec![rd(RecordType::A, "192.0.2.20")],
            vec!["192.0.2.20"],
        ),
        (
            "*.wild.example.org",
            RecordType::A,
            vec![rd(RecordType::A, "192.0.2.50")],
            vec!["192.0.2.50"],
        ),
        (
            "*.example.org",
            RecordType::TXT,
            vec![txt_data("wild-apex")],
            vec!["wild-apex"],
        ),
    ];
    let api = |rtype: RecordType| {
        if rtype == SPF {
            "spf".to_owned()
        } else {
            rtype.to_string().to_lowercase()
        }
    };
    for (name, rtype, data, texts) in &cases {
        let wanted = rrset_of(name, *rtype, Some(300), data.clone());
        assert_eq!(
            client
                .set_rrset(&zone(), &wanted, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{name} {rtype}"
        );
        let record = mock.control().record(name, &api(*rtype)).unwrap();
        assert_eq!(record.ttl, 300, "{name} {rtype}");
        assert_eq!(stored(&mock, name, &api(*rtype)), *texts, "{name} {rtype}");
        let read = client
            .get_rrset(&zone(), &dn(name), *rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, wanted, "{name} {rtype}");
        assert!(read.records().iter().all(RecordData::is_canonical));
        let before = writes(&mock);
        assert_eq!(
            client
                .set_rrset(&zone(), &wanted, Expect::Matches(&read))
                .await
                .unwrap(),
            SetOutcome::Unchanged,
            "{name} {rtype}"
        );
        assert_eq!(
            writes(&mock),
            before,
            "{name} {rtype}: an unchanged set wrote"
        );
    }
    // The owner names as sent: relative, `@` for the zone, the wildcard as a flag.
    let posts: Vec<(Value, Value)> = mock
        .log()
        .matching(Some("POST"), RECORDS)
        .iter()
        .map(|r| {
            let body = r.body_json().unwrap();
            (body["name"].clone(), body["wildcard"].clone())
        })
        .collect();
    for expected in [
        (json!("rec"), Value::Null),
        (json!("@"), Value::Null),
        (json!("xn--e1afmkfd"), Value::Null),
        (json!("wild"), json!(true)),
        (json!("@"), json!(true)),
    ] {
        assert!(posts.contains(&expected), "{expected:?} not in {posts:?}");
    }

    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
    for (name, rtype, data, _) in &cases {
        let wanted = rrset_of(name, *rtype, Some(300), data.clone());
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
            "{name} {rtype}"
        );
        assert!(mock.control().record(name, &api(*rtype)).is_none());
    }
    assert!(mock.control().records().is_empty());
}

/// Values the API returns in another valid spelling read as canonical data and compare equal
/// to the canonical form; writing the same set back is `Unchanged` and leaves the provider's
/// text alone.
#[tokio::test]
async fn cloud_ru_reads_provider_spellings() {
    let (mock, client) = setup_records().await;
    let control = mock.control();
    for (rtype, provider, canonical) in [
        (
            "aaaa",
            "2001:0DB8:0000::0001",
            rd(RecordType::AAAA, "2001:db8::1"),
        ),
        (
            "mx",
            "10 MAIL.Example.org.",
            rd(RecordType::MX, "10 mail.example.org."),
        ),
        (
            "cname",
            "target.example.net.",
            rd(RecordType::CNAME, "target.example.net."),
        ),
        ("txt", "\"quoted words\"", txt_data("quoted words")),
        (
            "caa",
            "0 ISSUE \"ca.example.net\"",
            rd(RecordType::CAA, "0 issue \"ca.example.net\""),
        ),
        (
            "srv",
            "1 2 3 Target.example.org.",
            rd(RecordType::SRV, "1 2 3 target.example.org."),
        ),
    ] {
        let name = format!("{rtype}.example.org");
        control.insert_record(ZONE, &name, rtype, 600, &[provider]);
        let rtype: RecordType = rtype.parse().unwrap();
        let read = client
            .get_rrset(&zone(), &dn(&name), rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            read,
            rrset_of(&name, rtype, Some(600), vec![canonical.clone()]),
            "{rtype}"
        );
        let before = writes(&mock);
        assert_eq!(
            client
                .set_rrset(
                    &zone(),
                    &rrset_of(&name, rtype, None, vec![canonical]),
                    Expect::Any
                )
                .await
                .unwrap(),
            SetOutcome::Unchanged
        );
        assert_eq!(writes(&mock), before);
        assert_eq!(
            stored(&mock, &name, &rtype.to_string().to_lowercase()),
            [provider]
        );
    }
}

#[tokio::test]
async fn cloud_ru_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup_records().await;
    let control = mock.control();
    control.insert_record(ZONE, REC, "a", 600, &["192.0.2.1"]);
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
    assert_eq!(writes(&mock), 0);
    assert_eq!(stored(&mock, REC, "a"), ["192.0.2.1"]);

    // The expectation holds: with the TTL, and without one.
    let current = rrset(REC, RecordType::A, Some(600), &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&current))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, REC, "a"), ["192.0.2.9"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &missing, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
}

/// `Expect::Any` replaces the values; the TTL is kept unless one is requested; the description,
/// the tags and GSLB data without links travel back; a new record gets the configured TTL and
/// only the documented fields.
#[tokio::test]
async fn cloud_ru_set_replaces_and_keeps_what_the_model_does_not_carry() {
    let (mock, client) = setup_records().await;
    let control = mock.control();
    control.insert_record(ZONE, REC, "a", 600, &["192.0.2.1", "192.0.2.2"]);
    control.set_attributes(REC, "a", Some("set by hand"), &["team-a"]);
    let gslb = json!({"links": [], "balancingPolicy": "BALANCING_POLICY_ROUND_ROBIN"});
    control.set_gslb(REC, "a", Some(gslb.clone()));
    let wanted = rrset(REC, RecordType::A, None, &["192.0.2.2", "192.0.2.9"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let record = control.record(REC, "a").unwrap();
    assert_eq!(record.ttl, 600, "the TTL is kept");
    assert_eq!(record.values, ["192.0.2.2", "192.0.2.9"]);
    assert_eq!(record.description.as_deref(), Some("set by hand"));
    assert_eq!(record.tags, ["team-a"]);
    assert_eq!(record.gslb, Some(gslb.clone()));
    let patch = mock.log().matching(Some("PATCH"), RECORD).pop().unwrap();
    assert_eq!(
        patch.body_json().unwrap(),
        json!({
            "values": ["192.0.2.2", "192.0.2.9"],
            "ttl": 600,
            "description": "set by hand",
            "tags": ["team-a"],
            "gslbData": gslb
        })
    );

    // A requested TTL is applied.
    let retuned = rrset(REC, RecordType::A, Some(120), &["192.0.2.2", "192.0.2.9"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &retuned, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(control.record(REC, "a").unwrap().ttl, 120);
    assert_eq!(
        control.record(REC, "a").unwrap().description.as_deref(),
        Some("set by hand")
    );

    // A new record without a TTL gets the configured one.
    let fresh = rrset("fresh.example.org", RecordType::A, None, &["192.0.2.1"]);
    client
        .set_rrset(&zone(), &fresh, Expect::Any)
        .await
        .unwrap();
    let post = mock.log().matching(Some("POST"), RECORDS).pop().unwrap();
    assert_eq!(
        post.body_json().unwrap(),
        json!({
            "publicZoneId": control.zone_id(ZONE),
            "name": "fresh",
            "type": "a",
            "values": ["192.0.2.1"],
            "ttl": 60
        })
    );
}

/// `delete_rrset` with each expectation: `Matches` deletes, a missing rrset is `NotPresent`
/// without a write, `Absent` is refused before any request.
#[tokio::test]
async fn cloud_ru_delete_rrset_expectations() {
    let (mock, client) = setup_records().await;
    let a = rrset(REC, RecordType::A, Some(300), &["192.0.2.1"]);
    client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap();
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Matches(&a))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(mock.control().record(REC, "a").is_none());
    let before = writes(&mock);
    for expect in [Expect::Any, Expect::Any] {
        assert_eq!(
            client
                .delete_rrset(&zone(), &dn(REC), RecordType::A, expect)
                .await
                .unwrap(),
            DeleteOutcome::NotPresent
        );
    }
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
        .insert_record(ZONE, REC, "a", 600, &["192.0.2.1", "192.0.2.2"]);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(mock.control().record(REC, "a").is_none());
}

/// SOA is not offered and the apex NS set belongs to the provider: writes are refused before
/// any request. A wildcard NS record is refused before any write. A read-only record reads like
/// any other and refuses every write after the read, without a second read or a write.
#[tokio::test]
async fn cloud_ru_protected_sets_send_nothing() {
    let (mock, client) = setup_records().await;
    let control = mock.control();
    let soa = rrset(
        ZONE,
        RecordType::SOA,
        None,
        &["ns.example.net. admin.example.net. 1 7200 3600 1209600 300"],
    );
    let apex_ns = rrset(ZONE, RecordType::NS, None, &["ns.example.com."]);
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
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());

    // The apex NS set is read.
    control.insert_record(
        ZONE,
        ZONE,
        "ns",
        3600,
        &["ns1.example.net", "ns2.example.net"],
    );
    control.set_read_only(ZONE, "ns", true);
    assert_eq!(
        client
            .get_rrset(&zone(), &zone(), RecordType::NS)
            .await
            .unwrap(),
        Some(rrset(
            ZONE,
            RecordType::NS,
            Some(3600),
            &["ns1.example.net.", "ns2.example.net."]
        ))
    );

    // A wildcard NS record: refused after the read, nothing written.
    let wild_ns = rrset(
        "*.sub.example.org",
        RecordType::NS,
        None,
        &["ns.example.com."],
    );
    let e = client
        .set_rrset(&zone(), &wild_ns, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), 0);

    // A read-only record.
    control.insert_record(ZONE, REC, "a", 600, &["192.0.2.1"]);
    control.set_read_only(REC, "a", true);
    let current = rrset(REC, RecordType::A, Some(600), &["192.0.2.1"]);
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(REC), RecordType::A)
            .await
            .unwrap(),
        Some(current.clone())
    );
    let reads = listings(&mock);
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.9"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Matches(&current))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(listings(&mock), reads + 2, "one read per operation");
    assert_eq!(writes(&mock), 0);
    // What it already holds is `Unchanged`.
    assert_eq!(
        client
            .set_rrset(&zone(), &current, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
}

/// The TTL range of the provider's limitations page, inclusive, is checked before any request.
#[tokio::test]
async fn cloud_ru_record_ttl_bounds() {
    let (mock, client) = setup_records().await;
    for ttl in [59, 86_401] {
        let set = rrset(REC, RecordType::A, Some(ttl), &["192.0.2.1"]);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{ttl}: {e:?}");
    }
    assert!(mock.log().is_empty());
    for ttl in [60, 86_400] {
        let set = rrset(REC, RecordType::A, Some(ttl), &["192.0.2.1"]);
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
        assert_eq!(mock.control().record(REC, "a").unwrap().ttl, u64::from(ttl));
    }
}

/// A value whose form the sources do not establish is not sent; one the record already holds is
/// written back exactly as the API returned it. Non-canonical data can be written back, never
/// introduced.
#[tokio::test]
async fn cloud_ru_unsendable_values_and_non_canonical_data() {
    let (mock, client) = setup_records().await;
    let control = mock.control();
    for set in [
        rrset_of(REC, RecordType::TXT, None, vec![txt_data("say \"hi\"")]),
        rrset_of(REC, RecordType::TXT, None, vec![txt_data("back\\slash")]),
        rrset_of(REC, RecordType::TXT, None, vec![txt_data("caf\u{e9}")]),
        rrset_of(REC, RecordType::TXT, None, vec![txt_data(" leading")]),
        rrset_of(
            REC,
            RecordType::TXT,
            None,
            vec![txt_data(&"k".repeat(65_001))],
        ),
        rrset_of(REC, SPF, None, vec![spf_data("v=spf1 \"x\" -all")]),
        rrset(REC, RecordType::CAA, None, &["1 issue \"ca.example.net\""]),
        rrset(REC, RecordType::CAA, None, &["0 tbs \"x\""]),
        rrset(REC, RecordType::SRV, None, &["0 0 0 ."]),
        rrset("c.example.org", RecordType::CNAME, None, &["."]),
    ] {
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);

    // Held by the provider: kept verbatim while a sendable value joins it.
    let held = "say \"hi\"";
    control.insert_record(ZONE, REC, "txt", 600, &[held]);
    let both = rrset_of(
        REC,
        RecordType::TXT,
        None,
        vec![txt_data(held), txt_data("plain words")],
    );
    assert_eq!(
        client.set_rrset(&zone(), &both, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        control.record(REC, "txt").unwrap().values,
        [held, "plain words"]
    );

    // Provider text the dialect cannot decode: non-canonical data, written back unchanged.
    let odd = "\"a\" b \"";
    control.insert_record(ZONE, "odd.example.org", "txt", 600, &[odd]);
    let listed = client
        .get_rrset(&zone(), &dn("odd.example.org"), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert!(!listed.records()[0].is_canonical());
    assert_eq!(listed.records()[0].as_str(), odd);
    let mut members = listed.records().to_vec();
    members.push(txt_data("added"));
    let extended = RrSet::new(dn("odd.example.org"), RecordType::TXT, None, members).unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &extended, Expect::Matches(&listed))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        control.record("odd.example.org", "txt").unwrap().values,
        [odd, "added"]
    );
    // The only public way to build non-canonical data is to deserialize a stored set.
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

/// The listing holds every record of every type, also outside the record-level list (SOA) and
/// the apex NS set, with wildcard records under their `*` name; values the parser refuses are
/// non-canonical data; what the model cannot hold (a type name the crate does not know, a record
/// with GSLB links, an owner name that cannot be placed, two values of a singleton type) is in
/// `skipped`; a record without values is absent.
#[tokio::test(flavor = "current_thread")]
async fn cloud_ru_listing_reports_skipped_sets() {
    let (capture, _guard) = LogCapture::install();
    let (mock, client) = setup_records().await;
    let control = mock.control();
    let soa_text = "evo-cns01.cloud.ru., admin.cloud.ru, 2026070606, 3600, 3600, 3600, 3600";
    control.insert_record(ZONE, ZONE, "soa", 3600, &[soa_text]);
    control.insert_record(ZONE, ZONE, "ns", 3600, &["ns1.example.net"]);
    control.insert_record(ZONE, REC, "a", 600, &["192.0.2.1"]);
    control.insert_record(ZONE, REC, "txt", 600, &["v=spf1 -all"]);
    control.insert_record(ZONE, REC, "spf", 600, &["v=spf1 -all"]);
    control.insert_record(ZONE, "*.wild.example.org", "a", 600, &["192.0.2.9"]);
    control.insert_record(ZONE, "odd.example.org", "a", 600, &["not-an-address"]);
    control.insert_record(ZONE, "g.example.org", "gslb", 600, &["server1.example.org"]);
    control.insert_record(ZONE, "lb.example.org", "a", 600, &[]);
    control.set_gslb(
        "lb.example.org",
        "a",
        Some(json!({
            "links": [{"fqdn": "server1.example.org", "priority": "10", "isEnabled": true}],
            "balancingPolicy": "BALANCING_POLICY_ROUND_ROBIN"
        })),
    );
    // Listed as `x.example.org`: relative, or absolute without the dot.
    control.insert_record(ZONE, "x.example.org.example.org", "txt", 600, &["v"]);
    let long_label = format!("{}.example.org", "x".repeat(64));
    control.insert_record(ZONE, &long_label, "a", 600, &["192.0.2.1"]);
    control.insert_record(
        ZONE,
        "c.example.org",
        "cname",
        600,
        &["a.example.net", "b.example.net"],
    );
    control.insert_record(ZONE, "empty.example.org", "a", 600, &[]);

    let listing = client.list_rrsets(&zone()).await.unwrap();
    let sets: Vec<(String, RecordType)> = listing
        .rrsets
        .iter()
        .map(|s| (s.name().to_string(), s.rtype()))
        .collect();
    assert_eq!(
        sets,
        [
            ("*.wild.example.org.".to_owned(), RecordType::A),
            ("example.org.".to_owned(), RecordType::NS),
            ("example.org.".to_owned(), RecordType::SOA),
            ("odd.example.org.".to_owned(), RecordType::A),
            ("rec.example.org.".to_owned(), RecordType::A),
            ("rec.example.org.".to_owned(), RecordType::TXT),
            ("rec.example.org.".to_owned(), SPF),
        ]
    );
    assert_eq!(
        listing.rrsets[0],
        rrset(
            "*.wild.example.org",
            RecordType::A,
            Some(600),
            &["192.0.2.9"]
        )
    );
    assert!(!listing.rrsets[2].records()[0].is_canonical(), "SOA");
    assert!(!listing.rrsets[3].records()[0].is_canonical());
    assert_eq!(listing.rrsets[3].records()[0].as_str(), "not-an-address");
    assert_eq!(listing.rrsets[5].records(), [txt_data("v=spf1 -all")]);
    assert_eq!(listing.rrsets[6].records(), [spf_data("v=spf1 -all")]);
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
                "cname".to_owned(),
                SkipReason::NotPlainRecords
            ),
            (
                "example.org.".to_owned(),
                "a".to_owned(),
                SkipReason::UnsupportedName
            ),
            (
                "example.org.".to_owned(),
                "txt".to_owned(),
                SkipReason::UnsupportedName
            ),
            (
                "g.example.org.".to_owned(),
                "gslb".to_owned(),
                SkipReason::UnknownType
            ),
            (
                "lb.example.org.".to_owned(),
                "a".to_owned(),
                SkipReason::NotPlainRecords
            ),
        ]
    );
    // One `WARN` event for the listing, with the number of skipped sets.
    let warnings: Vec<_> = capture
        .entries()
        .into_iter()
        .filter(|e| e.target == "zonewright::rrsets" && e.level == tracing::Level::WARN)
        .collect();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(warnings[0].field("skipped"), Some("5"));
    assert_eq!(warnings[0].field("provider"), Some("cloud_ru"));
    assert_eq!(listings(&mock), 1);
}

/// A record whose name cannot be placed (the API spelling absolute names without the dot) fails
/// a read, a set and a delete at the requested name with `Protocol` and writes nothing, while
/// the listing reports it in `skipped` and does not fail.
#[tokio::test]
async fn cloud_ru_ambiguous_names_at_record_level() {
    let (mock, client) = setup_records().await;
    let control = mock.control();
    control.insert_record(ZONE, REC, "a", 600, &["192.0.2.1"]);
    control.set_name_style(NameStyle::AbsoluteNoDot);
    let e = client
        .get_rrset(&zone(), &dn(REC), RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.2"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.rrsets.is_empty());
    assert_eq!(listing.skipped.len(), 1);
    assert_eq!(listing.skipped[0].reason, SkipReason::UnsupportedName);
    assert_eq!(stored(&mock, REC, "a"), ["192.0.2.1"]);
}

/// The listing reads every page; a listing whose pages do not end is an error, never a shorter
/// result, and a write after such a read sends nothing.
#[tokio::test]
async fn cloud_ru_record_listing_is_complete_or_fails() {
    let (mock, client) = setup_records().await;
    let control = mock.control();
    control.set_page_size_cap(2);
    for i in 0..5 {
        control.insert_record(ZONE, &format!("h{i}.example.org"), "a", 60, &["192.0.2.1"]);
    }
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets.len(), 5);
    assert_eq!(listings(&mock), 3);

    let page = r#"{"records":[],"nextPageToken":"pg-same"}"#;
    for _ in 0..2 {
        mock.faults()
            .push(Fault::on("GET", RECORDS).times(2).respond(200, page));
    }
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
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

/// Records at other names (a longer name, a name below, the wildcard below the name) and other
/// types at the same name are never touched by a set or a delete.
#[tokio::test]
async fn cloud_ru_record_operations_leave_other_sets_alone() {
    let (mock, client) = setup_records().await;
    let control = mock.control();
    let others = [
        ("xrec.example.org", "a", "198.51.100.1"),
        ("a.rec.example.org", "a", "198.51.100.1"),
        ("*.rec.example.org", "a", "198.51.100.1"),
        (REC, "txt", "foreign"),
        (REC, "mx", "10 mail.example.org"),
    ];
    for (name, rtype, value) in others {
        control.insert_record(ZONE, name, rtype, 900, &[value]);
    }
    let before: Vec<_> = others
        .iter()
        .map(|(name, rtype, _)| control.record(name, rtype).unwrap())
        .collect();
    let a = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap();
    let b = rrset(REC, RecordType::A, Some(120), &["192.0.2.2"]);
    client.set_rrset(&zone(), &b, Expect::Any).await.unwrap();
    client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap();
    for ((name, rtype, _), before) in others.iter().zip(before) {
        assert_eq!(
            control.record(name, rtype).unwrap(),
            before,
            "{name} {rtype}"
        );
    }
    assert!(control.record(REC, "a").is_none());
}

/// Two clients sharing a `Context` create the same rrset at once, the first write delayed: the
/// second reads after the first wrote and its `Absent` fails.
#[tokio::test]
async fn cloud_ru_concurrent_sets_are_serialized() {
    let mock = CloudRuMock::start(Seed::standard()).await;
    mock.control().set_operation_polls(0);
    let ctx = context();
    let a = client_with(&mock, SECRET, &ctx);
    let b = client_with(&mock, SECRET, &ctx);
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
    let (deleted, set) = tokio::join!(
        a.delete_rrset(&zone, &rec, RecordType::A, Expect::Any),
        b.set_rrset(&zone, &second, Expect::Any),
    );
    deleted.unwrap();
    set.unwrap();
    let left = stored(&mock, REC, "a");
    assert!(left.is_empty() || left == ["192.0.2.2"], "{left:?}");
}

/// A record-level create, update and delete are each sent once whatever happens: a 502, a 429
/// and a 401 are the operation's error, nothing changes, and the repeat starts with a read.
#[tokio::test]
async fn cloud_ru_record_writes_are_sent_once() {
    let (mock, client) = setup_records().await;
    let inject = |method: &str, path: &str, status: u16| {
        let fault = Fault::on(method, path);
        mock.faults().push(if status == 429 {
            fault.rate_limited("1")
        } else {
            fault.status(status)
        });
    };
    let expected = |status: u16| match status {
        429 => ErrorKind::RateLimited,
        _ => ErrorKind::Transient,
    };
    let count = |method: &str, path: &str| mock.log().count(Some(method), path);
    let one = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    let two = rrset(REC, RecordType::A, None, &["192.0.2.1", "192.0.2.2"]);
    for status in [502, 429, 401] {
        let before = count("POST", RECORDS);
        inject("POST", RECORDS, status);
        let e = client
            .set_rrset(&zone(), &one, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), expected(status), "{status}: {e:?}");
        assert_eq!(count("POST", RECORDS), before + 1, "{status}");
        assert!(mock.control().records().is_empty());
        assert_eq!(
            client.set_rrset(&zone(), &one, Expect::Any).await.unwrap(),
            SetOutcome::Created
        );

        let before = count("PATCH", RECORD);
        inject("PATCH", RECORD, status);
        let e = client
            .set_rrset(&zone(), &two, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), expected(status), "{status}: {e:?}");
        assert_eq!(count("PATCH", RECORD), before + 1, "{status}");
        assert_eq!(stored(&mock, REC, "a"), ["192.0.2.1"]);
        assert_eq!(
            client.set_rrset(&zone(), &two, Expect::Any).await.unwrap(),
            SetOutcome::Replaced
        );

        let before = count("DELETE", RECORD);
        inject("DELETE", RECORD, status);
        let e = client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), expected(status), "{status}: {e:?}");
        assert_eq!(count("DELETE", RECORD), before + 1, "{status}");
        assert_eq!(stored(&mock, REC, "a"), ["192.0.2.1", "192.0.2.2"]);
        assert_eq!(
            client
                .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
                .await
                .unwrap(),
            DeleteOutcome::Deleted
        );
    }
}

/// The record read again immediately before the write: a change made between the two reads is
/// a retryable `Conflict` and nothing is written, for a create, an update and a delete; the
/// repeat reads the new state.
#[tokio::test]
async fn cloud_ru_record_reread_before_write() {
    let (mock, client) = setup_records().await;
    let wanted = rrset(REC, RecordType::A, None, &["192.0.2.2"]);

    // Create: the record appears.
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("GET", RECORDS).skip(1).run(move || {
            hook.insert_record(ZONE, REC, "a", 600, &["198.51.100.1"]);
        }));
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(writes(&mock), 0);
    assert_eq!(stored(&mock, REC, "a"), ["198.51.100.1"]);

    // Update: another writer changes the values.
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("GET", RECORDS).skip(1).run(move || {
            hook.set_values(REC, "a", &["198.51.100.1", "198.51.100.2"]);
        }));
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(writes(&mock), 0);
    assert_eq!(stored(&mock, REC, "a"), ["198.51.100.1", "198.51.100.2"]);

    // Delete: another writer changes the values.
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("GET", RECORDS).skip(1).run(move || {
            hook.set_values(REC, "a", &["198.51.100.3"]);
        }));
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(writes(&mock), 0);
    assert_eq!(stored(&mock, REC, "a"), ["198.51.100.3"]);

    // The repeat converges.
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, REC, "a"), ["192.0.2.2"]);
}

/// A create refused because the record appeared after both reads is a retryable `Conflict`, and
/// nothing is overwritten (the mock's 409 is invented; the client decides by a new read).
#[tokio::test]
async fn cloud_ru_record_create_race_is_conflict() {
    let (mock, client) = setup_records().await;
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("POST", RECORDS).pass().run(move || {
            hook.insert_record(ZONE, REC, "a", 900, &["198.51.100.1"]);
        }));
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.1"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(stored(&mock, REC, "a"), ["198.51.100.1"]);
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.1"]),
            Expect::Absent,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
}

/// A record with GSLB links is not an rrset: read, set and delete at its name and type are
/// `Rejected` after the read, and nothing is written.
#[tokio::test]
async fn cloud_ru_gslb_records_are_not_changed() {
    let (mock, client) = setup_records().await;
    let control = mock.control();
    control.insert_record(ZONE, REC, "a", 600, &[]);
    let gslb = json!({
        "links": [{"fqdn": "server1.example.org", "isEnabled": true}],
        "balancingPolicy": "BALANCING_POLICY_ROUND_ROBIN"
    });
    control.set_gslb(REC, "a", Some(gslb));
    let e = client
        .get_rrset(&zone(), &dn(REC), RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.1"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

// ---- Live (design section 12.5, TESTING_PROVIDERS.md; run only by the maintainer) --------------
//
// The five tests of the standard, by their fixed names, and the mock-backed twin of the
// assumptions test. No run against the live API has happened yet: every duration stated below is
// an estimate. The provider's metadata states no propagation timeout, so a wait for the name
// servers lasts five minutes at most (`common::live::dns`). Every write of the client sends a
// listing of the whole zone twice (the read and the read again immediately before the write),
// the write, and at least one poll of its operation (every `operation_poll_ms`, 1000 by default).

/// The provider of the live tests.
const ID: ProviderId = ProviderId::CloudRu;

/// The TTL the live tests write sets that change with: the smallest the client accepts
/// (`TtlSupport::PerRrset { min: 60, .. }`, the provider's limitations page). A changed or
/// deleted set can be served from caches for the TTL it had, so the smallest is used.
const LIVE_TTL: u32 = 60;

/// The TTL the changes of the TTL alone ask for.
const LIVE_RAISED_TTL: u32 = 120;

/// The variables of the live tests that this file reads itself.
const LIVE_SETTINGS: &str = "ZONEWRIGHT_LIVE_CLOUD_RU_SETTINGS";
const LIVE_PREFIX: &str = "ZONEWRIGHT_LIVE_CLOUD_RU_PREFIX";

/// Name-server questions of one test that may fail before the rest are printed as not asked:
/// each failed one waits for the whole timeout (TESTING_PROVIDERS.md, section 5, item 10).
const LIVE_DNS_FAILURES: usize = 2;

/// An rrset of `rtype` at `name` with `ttl` and the records of `texts`.
fn live_set(name: &DomainName, rtype: RecordType, ttl: Option<u32>, texts: &[String]) -> RrSet {
    RrSet::new(
        name.clone(),
        rtype,
        ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
        texts.iter().map(|t| rd(rtype, t)),
    )
    .unwrap()
}

/// A TXT rrset at `name` with `ttl` and `values`.
fn live_txt_set(name: &DomainName, ttl: Option<u32>, values: &[Txt]) -> RrSet {
    RrSet::new(
        name.clone(),
        RecordType::TXT,
        ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
        values.iter().map(|v| v.to_data().unwrap()),
    )
    .unwrap()
}

/// An SPF rrset at `name` with `ttl` and one character-string per text.
fn live_spf_set(name: &DomainName, ttl: Option<u32>, texts: &[&str]) -> RrSet {
    RrSet::new(
        name.clone(),
        SPF,
        ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
        texts.iter().map(|t| spf_data(t)),
    )
    .unwrap()
}

/// A generated label below `zone`: `<prefix>-<16 hex digits>`.
fn label(zone: &DomainName, prefix: &str) -> DomainName {
    zone.prepend(&format!("{prefix}-{:016x}", common::live::random_u64()))
        .unwrap()
}

/// The TTL a new rrset gets when the caller states none: the `ttl` of `settings` (a number or a
/// decimal string), 60 when the settings have none (the default of the metadata).
fn configured_ttl(settings: &str) -> u32 {
    let value: Value = serde_json::from_str(settings).unwrap();
    value
        .get("ttl")
        .and_then(|t| {
            t.as_u64()
                .or_else(|| t.as_str().and_then(|s| s.parse().ok()))
        })
        .and_then(|t| u32::try_from(t).ok())
        .unwrap_or(60)
}

/// True when no request since `mark` of the live record was a write (anything but a `GET`, the
/// token exchange excepted).
fn live_wrote(mark: usize) -> bool {
    Requests::Live.wrote(mark)
}

/// Prints that the name servers are not asked for a delegation, which they answer with a
/// referral and not with the set (TESTING_PROVIDERS.md, section 5, item 4).
fn live_delegation_skipped(test: &str, name: &DomainName) {
    eprintln!(
        "live: {test}: NOT APPLICABLE: {name} NS at the name servers: an NS rrset below the zone \
         is a delegation, answered with a referral"
    );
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
        common::live::dns(ID, &zone, &name, rtype, Dns::Exact(expected)).await;
    })
    .await
    .is_ok()
}

/// Asks every authoritative name server of `zone` for `name` and `rtype` until each answers
/// exactly `expected` or `timeout` has passed, and prints what each server answered last and when
/// it first answered as expected. An observation: it fails nothing, whatever the servers say.
/// `ZONEWRIGHT_LIVE_DNS=off` skips it, as it skips `common::live::dns`.
#[cfg(feature = "inspector")]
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
            eprintln!("live: observe: {name} {rtype}: the name servers were not asked: {e:?}");
        }
    }
}

/// Without the `inspector` feature the name servers are not asked; the skip is printed.
#[cfg(not(feature = "inspector"))]
async fn live_observe(
    _zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    _expected: Vec<RecordData>,
    _timeout: Duration,
) {
    eprintln!("live: observe: SKIPPED for {name} {rtype} (built without the inspector feature)");
}

/// The connection check, the zone listing and the record listing, with counts, the types met,
/// what the listing skipped and the requests of each step (`common::live::read_only`). Writes
/// nothing and asks no name server. Requests: the token exchange, one zone listing per page for
/// the check and one for the zone listing, one record listing per page of 100 records. Expected
/// duration (estimate): a few seconds. Leaves nothing behind.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_cloud_ru_read_only() {
    common::live::read_only(ID).await;
}

/// Two TXT values at one generated name `<prefix>-<16 hex digits>` with the value operations:
/// `Created`, `Appended`, `AlreadyPresent`, then `Removed`, `NotPresent`, `RrsetDeleted`. The
/// set is created with TTL 60, the smallest the client accepts. After the adds the zone's name
/// servers are asked for exactly both values, after the last removal for no TXT set at the name
/// (`common::live::dns`, up to five minutes each).
///
/// Requests (estimate): about 25 (the check; per write two listings of the zone, the write and a
/// poll of its operation; one listing per answer that writes nothing). Expected duration
/// (estimate): 15 to 30 seconds and the two waits, usually seconds each. Leaves nothing behind:
/// the cleanup removes exactly the two values it added, also when the body failed.
///
/// Not applicable: none. Not covered: none.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_cloud_ru_add_and_remove() {
    const TEST: &str = "add_and_remove";
    let (client, zone) = common::live::client(ID);
    let name = label(&zone, &common::live::env(LIVE_PREFIX));
    let tag = common::live::random_u64();
    let values = [
        txt(&format!("zw-live-{tag:016x}-a")),
        txt(&format!("zw-live-{tag:016x}-b")),
    ];
    let ttl = Some(RrsetTtl::from_secs(LIVE_TTL).unwrap());
    common::live::announce(TEST, &[&name]);

    let body = {
        let (client, zone, name, values) =
            (client.clone(), zone.clone(), name.clone(), values.clone());
        tokio::spawn(async move {
            let report = client.check([&zone]).await.unwrap();
            assert!(report.credentials_verified, "{report:?}");
            assert!(report.zones[0].found, "{report:?}");
            let [a, b] = &values;
            for (value, expected) in [
                (a, AddOutcome::Created),
                (b, AddOutcome::Appended),
                (b, AddOutcome::AlreadyPresent),
            ] {
                let mark = common::live::log().mark();
                let outcome = common::live::settle_value(
                    TEST,
                    "add",
                    &client,
                    &zone,
                    &name,
                    value,
                    true,
                    expected,
                    || client.add_txt_value(&zone, &name, value, ttl),
                )
                .await;
                eprintln!("live: {TEST}: add {value:?}: {outcome:?}");
                assert_eq!(outcome.unwrap(), expected);
                if expected == AddOutcome::AlreadyPresent {
                    assert!(!live_wrote(mark), "an add of a present value wrote");
                }
            }
            common::live::dns(
                ID,
                &zone,
                &name,
                RecordType::TXT,
                Dns::Exact(values.iter().map(|v| v.to_data().unwrap()).collect()),
            )
            .await;
            for (value, expected) in [
                (a, RemoveOutcome::Removed),
                (a, RemoveOutcome::NotPresent),
                (b, RemoveOutcome::RrsetDeleted),
            ] {
                let outcome = common::live::settle_value(
                    TEST,
                    "removal",
                    &client,
                    &zone,
                    &name,
                    value,
                    false,
                    expected,
                    || client.remove_txt_value(&zone, &name, value),
                )
                .await;
                eprintln!("live: {TEST}: remove {value:?}: {outcome:?}");
                assert_eq!(outcome.unwrap(), expected);
            }
            assert_eq!(
                client
                    .get_rrset(&zone, &name, RecordType::TXT)
                    .await
                    .unwrap(),
                None
            );
            common::live::dns(ID, &zone, &name, RecordType::TXT, Dns::Exact(Vec::new())).await;
        })
        .await
    };

    let body = common::live::body_ended(TEST, &[&name], body);

    // Cleanup: exactly the values this test added, with the value operations.
    let mut left = Vec::new();
    for value in &values {
        if !common::live::cleanup_may_send(&mut left, &format!("{name} TXT {value:?}")) {
            continue;
        }
        if let Err(e) = client.remove_txt_value(&zone, &name, value).await {
            common::live::note(&e);
            left.push(format!("{name} TXT {value:?}: {e}"));
        }
    }
    common::live::report_cleanup(TEST, &left);
    if let Err(e) = body {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// A record-level round trip on an A rrset at one generated name `<prefix>-<16 hex digits>`:
///
/// 1. create with TTL 60 (the smallest the client accepts) and two records, read back equal,
///    found in the listing, then the name servers;
/// 2. a replacement without a TTL that keeps one record and loses one (`Expect::Matches`), read
///    back with the TTL kept; a repeat of it answered `Unchanged` without a write request; then
///    the name servers;
/// 3. a change of the TTL alone to 120, read back with the records as they were, then the name
///    servers;
/// 4. delete with `Expect::Matches`, a read at once finds nothing, then the name servers no
///    longer serve the set.
///
/// Requests (estimate): about 25. Name-server waits: four, up to five minutes each, usually
/// seconds. Expected duration (estimate): 20 to 40 seconds and the waits. Leaves nothing behind:
/// the cleanup deletes that A rrset, the only one the test writes, also when the body failed.
///
/// Not applicable: none. Not covered: none.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_cloud_ru_record_round_trip() {
    const TEST: &str = "record_round_trip";
    let (client, zone) = common::live::client(ID);
    let name = label(&zone, &common::live::env(LIVE_PREFIX));
    let first = live_set(
        &name,
        RecordType::A,
        Some(LIVE_TTL),
        &["192.0.2.10".to_owned(), "192.0.2.11".to_owned()],
    );
    let second = live_set(
        &name,
        RecordType::A,
        None,
        &["192.0.2.11".to_owned(), "192.0.2.12".to_owned()],
    );
    let third = second
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(LIVE_RAISED_TTL).unwrap()));
    common::live::announce(TEST, &[&name]);
    let body = {
        let (client, zone, name) = (client.clone(), zone.clone(), name.clone());
        tokio::spawn(async move {
            let served = |records: &[RecordData]| {
                common::live::dns(
                    ID,
                    &zone,
                    &name,
                    RecordType::A,
                    Dns::Exact(records.to_vec()),
                )
            };
            let created = common::live::settle_set(
                TEST,
                "create",
                &client,
                &zone,
                &first,
                SetOutcome::Created,
                || client.set_rrset(&zone, &first, Expect::Absent),
            )
            .await;
            eprintln!("live: {TEST}: create: {created:?}");
            assert_eq!(created.unwrap(), SetOutcome::Created);
            let read = client.get_rrset(&zone, &name, RecordType::A).await.unwrap();
            eprintln!("live: {TEST}: read: {read:?}");
            assert_eq!(read.as_ref(), Some(&first));
            let listing = client.list_rrsets(&zone).await.unwrap();
            assert!(listing.rrsets.contains(&first), "{listing:?}");
            served(first.records()).await;
            // A replacement without a TTL keeps the set's.
            let replaced = common::live::settle_set(
                TEST,
                "replacement",
                &client,
                &zone,
                &second,
                SetOutcome::Replaced,
                || client.set_rrset(&zone, &second, Expect::Matches(&first)),
            )
            .await;
            eprintln!("live: {TEST}: replacement: {replaced:?}");
            assert_eq!(replaced.unwrap(), SetOutcome::Replaced);
            let read = client
                .get_rrset(&zone, &name, RecordType::A)
                .await
                .unwrap()
                .unwrap();
            eprintln!("live: {TEST}: read: {read:?}");
            assert!(read.same_records(&second), "{read:?}");
            assert_eq!(read.ttl(), first.ttl(), "{read:?}");
            let mark = common::live::log().mark();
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
            assert!(!live_wrote(mark), "an unchanged repeat wrote");
            served(second.records()).await;
            // The TTL alone.
            let retuned = common::live::settle_ttl(
                TEST,
                "TTL change",
                &client,
                &zone,
                &third,
                SetOutcome::Replaced,
                || client.set_rrset(&zone, &third, Expect::Matches(&read)),
            )
            .await;
            eprintln!("live: {TEST}: TTL change: {retuned:?}");
            assert_eq!(retuned.unwrap(), SetOutcome::Replaced);
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                Some(third.clone())
            );
            served(third.records()).await;
            let deleted = common::live::settle_delete(
                TEST,
                "delete",
                &client,
                &zone,
                &name,
                RecordType::A,
                DeleteOutcome::Deleted,
                || client.delete_rrset(&zone, &name, RecordType::A, Expect::Matches(&third)),
            )
            .await;
            eprintln!("live: {TEST}: delete: {deleted:?}");
            assert_eq!(deleted.unwrap(), DeleteOutcome::Deleted);
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                None
            );
            served(&[]).await;
        })
        .await
    };
    let body = common::live::body_ended(TEST, &[&name], body);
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
    if let Err(e) = body {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// The probes of the standard (`common::live::probes`): `check` of a zone the account does not
/// hold reports it as not found and a read in it finds nothing; an AAAA set and an NS set (a
/// delegation to a name outside the zone) are created and read back equal; A sets with TTL 60 and
/// 86400, the bounds the client accepts, are created or refused as `InvalidInput` or `Rejected`.
/// Asks no name server (TESTING_PROVIDERS.md, section 4, rule 7).
///
/// Requests (estimate): about 30. Expected duration (estimate): 15 to 30 seconds. Leaves nothing
/// behind: everything it created is deleted by name and type, also when a step failed.
///
/// Not applicable: none. Not covered: none.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_cloud_ru_probes() {
    common::live::probes(ID).await;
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

    /// Method, path and status of every request since `mark`.
    fn since(&self, mark: usize) -> Vec<(String, String, Option<u16>)> {
        match self {
            Requests::Live => common::live::log()
                .since(mark)
                .into_iter()
                .map(|s| (s.method, s.path, s.status))
                .collect(),
            Requests::Mock(log) => log
                .entries()
                .into_iter()
                .skip(mark)
                .map(|r| (r.method.to_string(), r.path, r.status))
                .collect(),
        }
    }

    /// Method and status of every request since `mark`, as one line of the run's record.
    fn sent(&self, mark: usize) -> String {
        let sent: Vec<String> = self
            .since(mark)
            .into_iter()
            .map(|(method, _, status)| match status {
                Some(status) => format!("{method} {status}"),
                None => format!("{method} no answer"),
            })
            .collect();
        format!("[{}]", sent.join(", "))
    }

    /// True when a request since `mark` was a write: anything but a `GET`, except the token
    /// exchange (a `POST` that changes nothing in the zone).
    fn wrote(&self, mark: usize) -> bool {
        self.since(mark)
            .iter()
            .any(|(method, path, _)| method != "GET" && !path.ends_with(TOKENS))
    }
}

/// [`live_served`] when `dns` is on; otherwise the question is printed as not asked and holds.
async fn served(
    dns: bool,
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    expected: Vec<RecordData>,
) -> bool {
    if !dns {
        eprintln!("live: dns: NOT ASKED for {name} {rtype} (a run against the mock)");
        return true;
    }
    live_served(zone, name, rtype, expected).await
}

/// [`live_observe`] when `dns` is on; otherwise nothing is asked.
async fn observe(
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
        eprintln!("live: observe: NOT ASKED for {name} {rtype} (a run against the mock)");
    }
}

/// What a run of the assumptions writes, built once for the run and for its cleanup.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    base: DomainName,
    host: DomainName,
    /// The sets item 2 creates, in order.
    sets: Vec<RrSet>,
    /// The sets of `sets` whose acceptance by the API no source establishes: in a live run a
    /// refusal of one (`Rejected`) is printed as an observation, not recorded as a failure;
    /// under the mock it is FAILED.
    unknown: Vec<(DomainName, RecordType)>,
    /// The TTL a set written without one gets: the configured `ttl`.
    default_ttl: u32,
    txt_name: DomainName,
    /// The TXT values of the set at `txt_name`.
    txt_values: Vec<Txt>,
    /// The plain values the value operations add at `value_name`.
    plain_values: Vec<Txt>,
    value_name: DomainName,
    race_value_name: DomainName,
    refused_name: DomainName,
    outside: DomainName,
    raced: DomainName,
    experiment: [RrSet; 2],
}

impl Plan {
    /// The plan of a run in `zone` under labels that begin with `prefix`, where a set written
    /// without a TTL gets `default_ttl`. Checks that every type the capabilities call writable
    /// has a set and that nothing is written at the zone itself.
    fn new(zone: &DomainName, prefix: &str, default_ttl: u32) -> Plan {
        let capabilities = ID.meta().capabilities;
        let base = label(zone, prefix);
        assert_ne!(&base, zone);
        // `prepend` takes one label, and some of the names below have two.
        let owner = |labels: &str| {
            labels
                .rsplit('.')
                .fold(base.clone(), |name, label| name.prepend(label).unwrap())
        };
        let ttl = Some(LIVE_TTL);
        let host = owner("host");
        let experiment_base = label(zone, prefix);
        assert_ne!(experiment_base, base);
        let experiment = [
            live_set(
                &experiment_base.prepend("asked-first").unwrap(),
                RecordType::A,
                ttl,
                &["192.0.2.30".to_owned()],
            ),
            live_set(
                &experiment_base.prepend("*").unwrap(),
                RecordType::A,
                ttl,
                &["192.0.2.31".to_owned()],
            ),
        ];
        // The TXT classes the client writes (`content.rs`): printable ASCII and the space, without
        // `"` and `\`, without spaces at either end, 1 to 65 000 characters.
        let txt_values = vec![
            txt("zw-live-plain"),
            txt("v=DKIM1;k=rsa;p=zw-live"),
            txt("zw-live two words"),
            txt("zw-live  two  spaces"),
            txt(&"x".repeat(255)),
            txt(&"y".repeat(300)),
        ];
        // The plain values, the only ones the value operations take (`txt_plain_only`).
        let plain_values = vec![
            txt("zw-live-plain"),
            txt("v=DKIM1;k=rsa;p=zw-live"),
            txt(&"x".repeat(255)),
        ];
        let txt_name = owner("txt");
        let sets: Vec<RrSet> = vec![
            // The address of the name the targets inside the zone point at; written first.
            live_set(
                &host,
                RecordType::A,
                ttl,
                &["192.0.2.1".to_owned(), "192.0.2.2".to_owned()],
            ),
            live_set(&owner("*"), RecordType::A, ttl, &["192.0.2.20".to_owned()]),
            live_set(
                &owner("v6"),
                RecordType::AAAA,
                ttl,
                &["2001:db8::10".to_owned(), "2001:db8::11".to_owned()],
            ),
            live_set(
                &base,
                RecordType::CAA,
                ttl,
                &[
                    "0 issue \"letsencrypt.org\"".to_owned(),
                    "0 issuewild \"ca.example.net\"".to_owned(),
                ],
            ),
            live_set(
                &owner("caa-iodef"),
                RecordType::CAA,
                ttl,
                &["0 iodef \"mailto:security@example.net\"".to_owned()],
            ),
            // The one set written without a TTL: the configured one.
            live_set(
                &owner("caa-critical"),
                RecordType::CAA,
                None,
                &["128 issue \"ca.example.net\"".to_owned()],
            ),
            live_set(
                &owner("alias"),
                RecordType::CNAME,
                ttl,
                &["target.example.net.".to_owned()],
            ),
            live_set(
                &owner("alias-in"),
                RecordType::CNAME,
                ttl,
                &[host.to_string()],
            ),
            live_set(
                &owner("alias-apex"),
                RecordType::CNAME,
                ttl,
                &[zone.to_string()],
            ),
            live_set(
                &owner("mx"),
                RecordType::MX,
                ttl,
                &[format!("10 {host}"), "20 mx.example.net.".to_owned()],
            ),
            live_set(
                &owner("mx-apex"),
                RecordType::MX,
                ttl,
                &[format!("10 {zone}")],
            ),
            // The null MX of the record types page (`0 .`).
            live_set(&owner("mx-null"), RecordType::MX, ttl, &["0 .".to_owned()]),
            live_set(
                &owner("sub"),
                RecordType::NS,
                ttl,
                &[
                    "ns1.zw-live.example.net.".to_owned(),
                    "ns2.zw-live.example.net.".to_owned(),
                ],
            ),
            live_set(&owner("sub-in"), RecordType::NS, ttl, &[host.to_string()]),
            live_set(&owner("sub-apex"), RecordType::NS, ttl, &[zone.to_string()]),
            live_set(
                &owner("_svc._tcp"),
                RecordType::SRV,
                ttl,
                &[
                    format!("10 20 5060 {host}"),
                    "20 0 5061 sip.example.net.".to_owned(),
                ],
            ),
            live_set(
                &owner("_apex._tcp"),
                RecordType::SRV,
                ttl,
                &[format!("10 20 5060 {zone}")],
            ),
            live_spf_set(
                &owner("spf"),
                ttl,
                &["v=spf1 ip4:192.0.2.0/24 -all", "v=spf1 a -all"],
            ),
            live_txt_set(&txt_name, ttl, &txt_values),
        ];
        // Targets equal to the zone, and a delegation to a name inside the zone: the client sends
        // them as it sends any name, and no source says whether the API takes them.
        let unknown = vec![
            (owner("alias-apex"), RecordType::CNAME),
            (owner("mx-apex"), RecordType::MX),
            (owner("sub-in"), RecordType::NS),
            (owner("sub-apex"), RecordType::NS),
            (owner("_apex._tcp"), RecordType::SRV),
        ];
        // Every type the capabilities call writable has a set.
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
            assert!(s.name() != zone, "a set at the zone itself");
        }
        Plan {
            zone: zone.clone(),
            host,
            sets,
            unknown,
            default_ttl,
            txt_name,
            txt_values,
            plain_values,
            value_name: owner("txt-values"),
            race_value_name: owner("txt-race"),
            refused_name: owner("refused"),
            outside: dn(&format!(
                "zw-live-{:016x}.invalid",
                common::live::random_u64()
            )),
            raced: owner("race"),
            experiment,
            base,
        }
    }

    /// Every name and type a run may write at, for the announcement and the cleanup. The inputs
    /// of the refusals (item 7) are not among them: the client writes none of them.
    fn created(&self) -> Vec<(DomainName, RecordType)> {
        let mut created: Vec<(DomainName, RecordType)> = self
            .sets
            .iter()
            .map(|s| (s.name().clone(), s.rtype()))
            .collect();
        created.push((self.raced.clone(), RecordType::A));
        created.push((self.value_name.clone(), RecordType::TXT));
        created.push((self.race_value_name.clone(), RecordType::TXT));
        created.extend(
            self.experiment
                .iter()
                .map(|s| (s.name().clone(), s.rtype())),
        );
        created
    }
}

/// The items of the assumptions (`TESTING_PROVIDERS.md`, section 6), run by
/// `live_cloud_ru_assumptions` against the live API and by
/// `cloud_ru_assumptions_steps_hold_against_the_mock` against the mock. Returns what did not
/// hold. `dns` asks the zone's name servers; without it every question is printed as not asked.
/// The documentation of the live test says what each item does.
// The output of a run is its record.
#[allow(clippy::too_many_lines)]
async fn assumptions_steps(
    plan: Plan,
    client: Arc<AnyProvider>,
    other: Arc<AnyProvider>,
    requests: Requests,
    dns: bool,
) -> Vec<String> {
    const TEST: &str = "assumptions";

    let capabilities = ID.meta().capabilities;
    let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
        panic!("the client's record types are not a list");
    };
    let Plan {
        zone,
        base,
        host,
        sets,
        unknown,
        default_ttl,
        txt_name,
        txt_values,
        plain_values,
        value_name,
        race_value_name,
        refused_name,
        outside,
        raced,
        experiment,
    } = plan;
    let ttl = Some(LIVE_TTL);
    let owner = |labels: &str| {
        labels
            .rsplit('.')
            .fold(base.clone(), |name, label| name.prepend(label).unwrap())
    };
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
    let below = |name: &DomainName| name.is_within(&base);
    eprintln!("live: {TEST}: works below {base}");

    // 1. The zone itself, read only.
    let report = client.check([&zone]).await.unwrap();
    eprintln!("live: {TEST}: check of the zone: {report:?}");
    assert!(
        report.credentials_verified && report.zones[0].found,
        "{report:?}"
    );
    let mark = requests.mark();
    let soa = client.get_rrset(&zone, &zone, RecordType::SOA).await;
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: the zone's SOA: the API's types have no SOA, and the \
         client offers none (it answers {:?}, sent {})",
        soa.as_ref().map_err(Error::kind),
        requests.sent(mark)
    );
    note(
        matches!(&soa, Err(e) if e.kind() == ErrorKind::UnsupportedRecordType)
            && requests.since(mark).is_empty(),
        format!("a read of the zone's SOA is not refused before any request: {soa:?}"),
    );
    let apex_ns = client.get_rrset(&zone, &zone, RecordType::NS).await;
    eprintln!("live: {TEST}: the zone's NS rrset reads as {apex_ns:?}");
    match &apex_ns {
        Ok(Some(apex_ns)) => {
            note(
                apex_ns.records().iter().all(RecordData::is_canonical),
                "the zone's NS rrset holds non-canonical data".to_owned(),
            );
            // An observation (TESTING_PROVIDERS.md, section 5, item 5): one round of questions.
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
            "live: {TEST}: NOTE: the API lists no NS rrset at the zone itself; the edit-record \
             page says one is created with the zone"
        ),
        Err(e) => {
            note(false, format!("the zone's NS rrset cannot be read: {e:?}"));
        }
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
        // Only the live API's refusal is an observation: under the mock it is FAILED.
        let observed =
            common::live::is_live() && unknown.iter().any(|(n, t)| n == name && *t == rtype);
        if observed && matches!(&outcome, Err(e) if e.kind() == ErrorKind::Rejected) {
            eprintln!(
                "live: {TEST}: OBSERVED: the API refused {name} {rtype} {:?}, which no source \
                 says it takes: {outcome:?}",
                set.records()
            );
            continue;
        }
        if !note(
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
        // The set as it stands, with the TTL the API states for a set written without.
        let stands = match &read {
            Ok(Some(read)) => set.clone().with_ttl(read.ttl()),
            _ => set.clone(),
        };
        written.push(stands);
        let equal = matches!(&read, Ok(Some(read)) if read.same_records(set)
                    && read.records().iter().all(RecordData::is_canonical));
        note(
            equal,
            format!("{name} {rtype} does not read back as written: {read:?}"),
        );
        if let Ok(Some(read)) = &read {
            let expected = set.ttl().or(secs(default_ttl));
            note(
                read.ttl() == expected,
                format!(
                    "{name} {rtype} written with TTL {:?} reads {:?}, expected {expected:?}",
                    set.ttl(),
                    read.ttl()
                ),
            );
        }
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
        note(
            matches!(repeat, Ok(SetOutcome::Unchanged)) && !requests.wrote(mark),
            format!("a repeat of {name} {rtype} is not unchanged without a write: {repeat:?}"),
        );
    }
    // Two creates of one name and type by clients that do not share a lock. What the API answers
    // to a create of a name and type that exists is not documented (`rrset.rs`): the client
    // reads again after any refusal, so each must give `Created`, `Replaced` or `Conflict`, and
    // the name must then hold one record (two would make the read fail with `Protocol`).
    let first = live_set(&raced, RecordType::A, ttl, &["192.0.2.21".to_owned()]);
    let second = live_set(&raced, RecordType::A, ttl, &["192.0.2.22".to_owned()]);
    let mark = requests.mark();
    let (a, b) = tokio::join!(
        common::live::settle_set(
            TEST,
            "racing create",
            &client,
            &zone,
            &first,
            SetOutcome::Created,
            || client.set_rrset(&zone, &first, Expect::Any)
        ),
        common::live::settle_set(
            TEST,
            "racing create",
            &other,
            &zone,
            &second,
            SetOutcome::Created,
            || other.set_rrset(&zone, &second, Expect::Any)
        ),
    );
    eprintln!(
        "live: {TEST}: two creates of {raced} A at once gave {a:?} and {b:?}, sent {}",
        requests.sent(mark)
    );
    for outcome in [&a, &b] {
        note(
            matches!(outcome, Ok(SetOutcome::Created | SetOutcome::Replaced))
                || matches!(outcome, Err(e) if e.kind() == ErrorKind::Conflict),
            format!("a racing create of {raced} A: {outcome:?}"),
        );
    }
    let raced_read = client.get_rrset(&zone, &raced, RecordType::A).await;
    eprintln!("live: {TEST}: after the race {raced} A reads {raced_read:?}");
    match raced_read {
        Ok(Some(raced_set)) => {
            note(
                raced_set.same_records(&first) || raced_set.same_records(&second),
                format!("after the race {raced} A holds neither set: {raced_set:?}"),
            );
            written.push(raced_set);
        }
        other => {
            note(
                false,
                format!("after the race {raced} A does not read as one set: {other:?}"),
            );
        }
    }

    // 3. The listing of the zone.
    let mark = requests.mark();
    let listing = client.list_rrsets(&zone).await;
    eprintln!(
        "live: {TEST}: the listing: {:?}, sent {} ({} requests)",
        listing
            .as_ref()
            .map(|l| (l.rrsets.len(), l.skipped.len()))
            .map_err(ToString::to_string),
        requests.sent(mark),
        requests.since(mark).len()
    );
    match &listing {
        Ok(listing) => {
            for skipped in &listing.skipped {
                eprintln!(
                    "live: {TEST}: the listing skipped {} {}: {:?}",
                    skipped.name, skipped.type_name, skipped.reason
                );
                // The owner names under the label are the client's own, in the relative form it
                // assumes the API keeps (`rrset.rs`, "Owner names"): none may be skipped.
                note(
                    !below(&skipped.name),
                    format!(
                        "the listing skipped {} {} under the label: {:?}",
                        skipped.name, skipped.type_name, skipped.reason
                    ),
                );
            }
            let soa_listed = listing.rrsets.iter().any(|l| l.rtype() == RecordType::SOA);
            eprintln!("live: {TEST}: the listing holds an SOA rrset: {soa_listed}");
            let listed: Vec<&RrSet> = listing.rrsets.iter().filter(|l| below(l.name())).collect();
            for set in &listed {
                eprintln!(
                    "live: {TEST}: listed {} {} TTL {:?}: {:?}",
                    set.name(),
                    set.rtype(),
                    set.ttl(),
                    set.records()
                );
            }
            for set in &written {
                note(
                    listed.contains(&set),
                    format!(
                        "{} {} is not in the listing as written, with its TTL",
                        set.name(),
                        set.rtype()
                    ),
                );
            }
            note(
                listed.len() == written.len(),
                format!(
                    "the listing holds {} rrsets under the label, {} were written",
                    listed.len(),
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
            live_delegation_skipped(TEST, name);
            continue;
        }
        if dns_failures >= LIVE_DNS_FAILURES {
            note(
                false,
                format!("{name} {rtype} NOT ASKED at the name servers after two failed waits"),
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

    // 5. Replacements without a TTL, which keep the set's, each read back and asked at the name
    // servers. A replacement that held takes the place of its set in `written`.
    let txt_changed: Vec<Txt> = txt_values
        .iter()
        .skip(1)
        .cloned()
        .chain([txt("zw-live-changed")])
        .collect();
    let replacements = [
        live_set(
            &host,
            RecordType::A,
            None,
            &["192.0.2.2".to_owned(), "192.0.2.3".to_owned()],
        ),
        live_set(
            &owner("alias"),
            RecordType::CNAME,
            None,
            &["other.example.net.".to_owned()],
        ),
        live_set(
            &owner("mx"),
            RecordType::MX,
            None,
            &[format!("30 {host}"), "20 mx.example.net.".to_owned()],
        ),
        live_set(
            &owner("_svc._tcp"),
            RecordType::SRV,
            None,
            &[
                format!("10 20 5070 {host}"),
                "20 0 5061 sip.example.net.".to_owned(),
            ],
        ),
        live_txt_set(&txt_name, None, &txt_changed),
    ];
    for after in &replacements {
        let (name, rtype) = (after.name(), after.rtype());
        let Some(position) = written
            .iter()
            .position(|w| w.name() == name && w.rtype() == rtype)
        else {
            note(
                false,
                format!("the replacement of {name} {rtype} has no set to replace"),
            );
            continue;
        };
        let kept = written.get(position).and_then(RrSet::ttl);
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
                read.ttl() == kept,
                format!(
                    "{name} {rtype} replaced without a TTL reads {:?}, the set had {kept:?}",
                    read.ttl()
                ),
            );
        }
        if !ok {
            common::live::not_asked(TEST, name, rtype, "its replacement failed");
            continue;
        }
        let now = after.clone().with_ttl(kept);
        if let Some(slot) = written.get_mut(position) {
            *slot = now.clone();
        }
        if dns_failures < LIVE_DNS_FAILURES
            && !served(dns, &zone, name, rtype, now.records().to_vec()).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve {name} {rtype} as replaced"),
            );
        }
    }

    // 6. A change of the TTL alone, on one set of every writable type.
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a change from the provider's default TTL to a number and \
         back: the provider has no default TTL of its own (`ProviderDefaultTtl::Absent`)"
    );
    let mut retuned_types = Vec::new();
    for (name, rtype) in [
        (host.clone(), RecordType::A),
        (owner("v6"), RecordType::AAAA),
        (base.clone(), RecordType::CAA),
        (owner("alias-in"), RecordType::CNAME),
        (owner("mx-null"), RecordType::MX),
        (owner("sub"), RecordType::NS),
        (owner("_svc._tcp"), RecordType::SRV),
        (owner("spf"), SPF),
        (txt_name.clone(), RecordType::TXT),
    ] {
        let Some(position) = written
            .iter()
            .position(|w| w.name() == &name && w.rtype() == rtype)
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
        let outcome = common::live::settle_ttl(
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
            "live: {TEST}: TTL alone on {name} {rtype}: {outcome:?}, sent {}",
            requests.sent(mark)
        );
        let read = client.get_rrset(&zone, &name, rtype).await;
        eprintln!("live: {TEST}: after the TTL change {name} {rtype} reads {read:?}");
        let ok = matches!(outcome, Ok(SetOutcome::Replaced))
            && matches!(&read, Ok(Some(read)) if read == &retuned);
        note(
            ok,
            format!("a TTL change of {name} {rtype} did not leave the set with the new TTL"),
        );
        if !ok {
            common::live::not_asked(TEST, &name, rtype, "a change of its TTL failed");
            continue;
        }
        retuned_types.push(rtype);
        if let Some(slot) = written.get_mut(position) {
            *slot = retuned.clone();
        }
        if rtype == RecordType::NS {
            live_delegation_skipped(TEST, &name);
        } else if dns_failures < LIVE_DNS_FAILURES
            && !served(dns, &zone, &name, rtype, retuned.records().to_vec()).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve {name} {rtype} after the TTL change"),
            );
        }
    }
    for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
        note(
            retuned_types.contains(rtype),
            format!("no TTL change of a set of type {rtype} held"),
        );
    }

    // 7. What the client refuses before any write. Reads are allowed: some rules need the set
    // as it stands (a CNAME next to other data, a wildcard NS set).
    let refused_kind = |e: &Error| {
        matches!(
            e.kind(),
            ErrorKind::InvalidInput | ErrorKind::UnsupportedRecordType | ErrorKind::NameOutsideZone
        )
    };
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a write of the zone's NS rrset: a test never writes at the \
         zone itself (the mock test `cloud_ru_protected_sets_send_nothing` covers the refusal)"
    );
    let refused_value = |bytes: Vec<u8>| Txt::new(bytes).unwrap();
    // TXT values the client does not send, through both operations.
    let txt_refusals = [
        (
            "a TXT value with a double quote inside",
            txt("zw-live say \"hi\""),
        ),
        ("a TXT value wrapped in double quotes", txt("\"zw-live\"")),
        ("a TXT value with a backslash", txt("zw-live back\\slash")),
        ("a TXT value outside ASCII", txt("zw-live-café")),
        ("a TXT value with a tab", txt("zw-live\ttab")),
        (
            "a TXT value with a space at its ends",
            txt(" zw-live edge "),
        ),
        ("an empty TXT value", refused_value(Vec::new())),
        (
            "a TXT value of more than 65 000 characters",
            refused_value("z".repeat(65_001).into_bytes()),
        ),
    ];
    // TXT values `set_rrset` writes and the value operations, which take plain values only
    // (`txt_plain_only`), refuse.
    let value_refusals = [
        ("a TXT value with a space inside", txt("zw-live two words")),
        (
            "a TXT value of more than 255 octets",
            refused_value("x".repeat(256).into_bytes()),
        ),
    ];
    for (what, value) in &txt_refusals {
        let set = live_txt_set(&refused_name, ttl, std::slice::from_ref(value));
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(&zone, &set, Expect::Any).await;
        eprintln!(
            "live: {TEST}: {what} through set_rrset: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        note(
            matches!(&outcome, Err(e) if refused_kind(e)) && !requests.wrote(mark),
            format!("{what} was not refused by set_rrset before a write: {outcome:?}"),
        );
    }
    for (what, value) in txt_refusals.iter().chain(&value_refusals) {
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client
            .add_txt_value(&zone, &refused_name, value, secs(LIVE_TTL))
            .await;
        eprintln!(
            "live: {TEST}: {what} through add_txt_value: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        note(
            matches!(&outcome, Err(e) if refused_kind(e)) && !requests.wrote(mark),
            format!("{what} was not refused by add_txt_value before a write: {outcome:?}"),
        );
    }
    let value_operation_refusals = [
        (
            "a TXT value at a wildcard name through add_txt_value",
            refused_name.prepend("*").unwrap(),
            secs(LIVE_TTL),
        ),
        (
            "a TXT value outside the zone through add_txt_value",
            outside.clone(),
            secs(LIVE_TTL),
        ),
        (
            "a TXT value with TTL 59 through add_txt_value",
            refused_name.clone(),
            secs(59),
        ),
        (
            "a TXT value with the provider's default TTL through add_txt_value",
            refused_name.clone(),
            Some(RrsetTtl::ProviderDefault),
        ),
    ];
    for (what, name, value_ttl) in &value_operation_refusals {
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client
            .add_txt_value(&zone, name, &txt("zw-live-refused"), *value_ttl)
            .await;
        eprintln!(
            "live: {TEST}: {what}: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        note(
            matches!(&outcome, Err(e) if refused_kind(e)) && !requests.wrote(mark),
            format!("{what} was not refused before a write: {outcome:?}"),
        );
    }
    let refusals = [
        (
            "an A set outside the zone",
            live_set(&outside, RecordType::A, ttl, &["192.0.2.40".to_owned()]),
        ),
        (
            "an A set with TTL 59",
            live_set(
                &refused_name,
                RecordType::A,
                Some(59),
                &["192.0.2.40".to_owned()],
            ),
        ),
        (
            "an A set with TTL 86401",
            live_set(
                &refused_name,
                RecordType::A,
                Some(86_401),
                &["192.0.2.40".to_owned()],
            ),
        ),
        (
            "an A set with the provider's default TTL",
            RrSet::new(
                refused_name.clone(),
                RecordType::A,
                Some(RrsetTtl::ProviderDefault),
                [rd(RecordType::A, "192.0.2.40")],
            )
            .unwrap(),
        ),
        (
            "a CAA set with flags 1",
            live_set(
                &refused_name,
                RecordType::CAA,
                ttl,
                &["1 issue \"ca.example.net\"".to_owned()],
            ),
        ),
        (
            "a CAA set with the tag tbs",
            live_set(
                &refused_name,
                RecordType::CAA,
                ttl,
                &["0 tbs \"zw-live\"".to_owned()],
            ),
        ),
        (
            "a CAA value with a space",
            live_set(
                &refused_name,
                RecordType::CAA,
                ttl,
                &["0 issue \"ca.example.net; account=a b\"".to_owned()],
            ),
        ),
        (
            "a CAA value with a backslash",
            live_set(
                &refused_name,
                RecordType::CAA,
                ttl,
                &["0 issue \"ca\\\\example.net\"".to_owned()],
            ),
        ),
        (
            "a CNAME to the root",
            live_set(&refused_name, RecordType::CNAME, ttl, &[".".to_owned()]),
        ),
        (
            "an SRV set with the root as its target",
            live_set(&refused_name, RecordType::SRV, ttl, &["0 0 0 .".to_owned()]),
        ),
        (
            "an SPF value of two character-strings",
            RrSet::new(
                refused_name.clone(),
                SPF,
                secs(LIVE_TTL),
                [RecordData::from_wire(SPF, b"\x06v=spf1\x04-all").unwrap()],
            )
            .unwrap(),
        ),
        (
            "a wildcard NS set",
            live_set(
                &refused_name.prepend("*").unwrap(),
                RecordType::NS,
                ttl,
                &["ns1.zw-live.example.net.".to_owned()],
            ),
        ),
        (
            "a CNAME at a name that holds an A set",
            live_set(
                &host,
                RecordType::CNAME,
                ttl,
                &["target.example.net.".to_owned()],
            ),
        ),
        (
            "an A set at a name that holds a CNAME",
            live_set(
                &owner("alias"),
                RecordType::A,
                ttl,
                &["192.0.2.40".to_owned()],
            ),
        ),
        (
            "a TLSA set, a type the API does not have",
            live_set(
                &refused_name,
                RecordType::TLSA,
                ttl,
                &["3 1 1 0a1b".to_owned()],
            ),
        ),
    ];
    for (what, set) in &refusals {
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(&zone, set, Expect::Any).await;
        eprintln!(
            "live: {TEST}: {what} through set_rrset: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        note(
            matches!(&outcome, Err(e) if refused_kind(e)) && !requests.wrote(mark),
            format!("{what} was not refused before a write: {outcome:?}"),
        );
    }

    // 8. TXT value operations. A value joins the set the record level wrote and leaves.
    let txt_now = written
        .iter()
        .find(|w| w.name() == &txt_name && w.rtype() == RecordType::TXT)
        .cloned();
    if let Some(txt_now) = txt_now {
        let joined = txt("zw-live-joined");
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
        let added_ok = note(
            matches!(added, Ok(AddOutcome::Appended)),
            format!("a value added to the TXT set: {added:?}"),
        );
        let mut with: Vec<RecordData> = txt_now.records().to_vec();
        with.push(joined.to_data().unwrap());
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: with the value {txt_name} TXT reads {read:?}");
        note(
            matches!(&read, Ok(Some(read)) if read.records().len() == with.len()
                        && with.iter().all(|r| read.contains(r))
                        && read.ttl() == txt_now.ttl()),
            "the TXT set does not hold its values and the added one, with its TTL".to_owned(),
        );
        if !added_ok {
            common::live::not_asked(TEST, &txt_name, RecordType::TXT, "the add failed");
        } else if dns_failures < LIVE_DNS_FAILURES
            && !served(dns, &zone, &txt_name, RecordType::TXT, with).await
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
        let removed_ok = note(
            matches!(removed, Ok(RemoveOutcome::Removed)),
            format!("the value removed from the TXT set: {removed:?}"),
        );
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        note(
            matches!(&read, Ok(Some(read)) if read == &txt_now),
            format!("after the removal the TXT set reads {read:?}"),
        );
        if !removed_ok {
            common::live::not_asked(TEST, &txt_name, RecordType::TXT, "the removal failed");
        } else if dns_failures < LIVE_DNS_FAILURES
            && !served(
                dns,
                &zone,
                &txt_name,
                RecordType::TXT,
                txt_now.records().to_vec(),
            )
            .await
        {
            dns_failures += 1;
            note(
                false,
                "the name servers do not serve the TXT set after the removal".to_owned(),
            );
        }
    } else {
        note(
            false,
            format!("{txt_name} TXT was not written: no value joins it"),
        );
    }
    // The plain values through the value operations, at a name of their own.
    {
        let mut added_all = true;
        for (index, value) in plain_values.iter().enumerate() {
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
                || client.add_txt_value(&zone, &value_name, value, secs(LIVE_TTL)),
            )
            .await;
            eprintln!("live: {TEST}: add value {index} at {value_name}: {added:?}");
            added_all &= note(
                matches!(&added, Ok(outcome) if *outcome == expected),
                format!("add value {index} at {value_name}: {added:?}"),
            );
        }
        let data: Vec<RecordData> = plain_values.iter().map(|v| v.to_data().unwrap()).collect();
        let read = client.get_rrset(&zone, &value_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: the values at {value_name} read {read:?}");
        note(
            matches!(&read, Ok(Some(read)) if read.records().len() == data.len()
                        && data.iter().all(|d| read.contains(d))
                        && read.ttl() == secs(LIVE_TTL)),
            format!("the values at {value_name} do not read back as added"),
        );
        if !added_all {
            common::live::not_asked(TEST, &value_name, RecordType::TXT, "an add failed");
        } else if dns_failures < LIVE_DNS_FAILURES
            && !served(dns, &zone, &value_name, RecordType::TXT, data).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve the values at {value_name}"),
            );
        }
        let mut removed_all = true;
        for (index, value) in plain_values.iter().enumerate() {
            let expected = if index + 1 == plain_values.len() {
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
            removed_all &= note(
                !added_all || matches!(&removed, Ok(outcome) if *outcome == expected),
                format!("remove value {index} at {value_name}: {removed:?}"),
            );
        }
        let read = client.get_rrset(&zone, &value_name, RecordType::TXT).await;
        note(
            matches!(read, Ok(None)),
            format!("after the removals {value_name} TXT reads {read:?}"),
        );
        if !(added_all && removed_all) {
            common::live::not_asked(TEST, &value_name, RecordType::TXT, "a write failed");
        } else if dns_failures < LIVE_DNS_FAILURES
            && !served(dns, &zone, &value_name, RecordType::TXT, Vec::new()).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers still serve values at {value_name}"),
            );
        }
    }
    // Two clients of different contexts add one value at once. The client reads again before it
    // writes and after a refused create, so each is answered `Created`, `AlreadyPresent` or
    // `Conflict`.
    {
        let value = txt("zw-live-raced");
        let mark = requests.mark();
        let (a, b) = tokio::join!(
            common::live::settle_value(
                TEST,
                "racing add",
                &client,
                &zone,
                &race_value_name,
                &value,
                true,
                AddOutcome::Created,
                || client.add_txt_value(&zone, &race_value_name, &value, secs(LIVE_TTL))
            ),
            common::live::settle_value(
                TEST,
                "racing add",
                &other,
                &zone,
                &race_value_name,
                &value,
                true,
                AddOutcome::Created,
                || other.add_txt_value(&zone, &race_value_name, &value, secs(LIVE_TTL))
            ),
        );
        eprintln!(
            "live: {TEST}: two adds of one value at {race_value_name} at once gave {a:?} and \
             {b:?}, sent {}",
            requests.sent(mark)
        );
        for outcome in [&a, &b] {
            note(
                matches!(
                    outcome,
                    Ok(AddOutcome::Created | AddOutcome::AlreadyPresent)
                ) || matches!(outcome, Err(e) if e.kind() == ErrorKind::Conflict),
                format!("a racing add at {race_value_name}: {outcome:?}"),
            );
        }
        let data = value.to_data().unwrap();
        let read = client
            .get_rrset(&zone, &race_value_name, RecordType::TXT)
            .await;
        eprintln!("live: {TEST}: after the race {race_value_name} TXT reads {read:?}");
        let once = note(
            matches!(&read, Ok(Some(read)) if read.records() == [data.clone()]),
            format!("after the race {race_value_name} does not hold the value once: {read:?}"),
        );
        if !once {
            common::live::not_asked(TEST, &race_value_name, RecordType::TXT, "the race failed");
        } else if dns_failures < LIVE_DNS_FAILURES
            && !served(dns, &zone, &race_value_name, RecordType::TXT, vec![data]).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve the value at {race_value_name}"),
            );
        }
        let removed = common::live::settle_value(
            TEST,
            "removal",
            &client,
            &zone,
            &race_value_name,
            &value,
            false,
            RemoveOutcome::RrsetDeleted,
            || client.remove_txt_value(&zone, &race_value_name, &value),
        )
        .await;
        let gone = note(
            matches!(removed, Ok(RemoveOutcome::RrsetDeleted)),
            format!("the raced value removed: {removed:?}"),
        );
        if !gone {
            common::live::not_asked(
                TEST,
                &race_value_name,
                RecordType::TXT,
                "its removal failed",
            );
        } else if dns_failures < LIVE_DNS_FAILURES
            && !served(dns, &zone, &race_value_name, RecordType::TXT, Vec::new()).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers still serve the value at {race_value_name}"),
            );
        }
    }

    // 9. Deletes, and a read at once after each.
    let mut deleted: Vec<RrSet> = Vec::new();
    for set in &written {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        let done = if name == &txt_name && rtype == RecordType::TXT {
            // Two clients that do not share a lock: both read the set, and the slower one meets
            // it gone, at its read again before the write (`Conflict`) or at the delete itself
            // ("not found", which its read confirms: `Deleted`).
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
            let accepted = |o: &Result<DeleteOutcome, Error>| {
                matches!(o, Ok(DeleteOutcome::Deleted | DeleteOutcome::NotPresent))
                    || matches!(o, Err(e) if e.kind() == ErrorKind::Conflict)
            };
            note(
                accepted(&a)
                    && accepted(&b)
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
            note(
                matches!(outcome, Ok(DeleteOutcome::Deleted)),
                format!("delete {name} {rtype}: {outcome:?}"),
            )
        };
        let read = client.get_rrset(&zone, name, rtype).await;
        note(
            matches!(read, Ok(None)),
            format!("a read at once after the delete of {name} {rtype}: {read:?}"),
        );
        if done {
            deleted.push(set.clone());
        } else {
            common::live::not_asked(TEST, name, rtype, "its delete failed");
        }
    }
    eprintln!("live: {TEST}: a read at once after each delete found nothing, unless noted above");
    // 11. The experiment, under its own label, during the wait for the absences: only what the
    // API answers can fail the test here.
    let [asked_first, wildcard] = &experiment;
    let experiment_name = asked_first.name();
    eprintln!("live: {TEST}: experiment: {experiment_name} A asked for before it exists");
    observe(
        dns,
        &zone,
        experiment_name,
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
    let absences = async {
        let mut failures = Vec::new();
        let mut waits_failed = dns_failures;
        for set in &deleted {
            let (name, rtype) = (set.name(), set.rtype());
            if rtype == RecordType::NS {
                live_delegation_skipped(TEST, name);
                continue;
            }
            if waits_failed >= LIVE_DNS_FAILURES {
                failures.push(format!(
                    "the absence of {name} {rtype} NOT ASKED at the name servers after two \
                     failed waits"
                ));
                continue;
            }
            if !served(dns, &zone, name, rtype, Vec::new()).await {
                waits_failed += 1;
                failures.push(format!(
                    "the name servers still serve {name} {rtype} after its delete"
                ));
            }
        }
        failures
    };
    let experiment_waits = async {
        eprintln!("live: {TEST}: experiment: {experiment_name} A, asked for before it existed");
        observe(
            dns,
            &zone,
            experiment_name,
            RecordType::A,
            asked_first.records().to_vec(),
            wait,
        )
        .await;
        eprintln!(
            "live: {TEST}: experiment: {} A, never asked for, next to the name that was",
            wildcard.name()
        );
        observe(
            dns,
            &zone,
            wildcard.name(),
            RecordType::A,
            wildcard.records().to_vec(),
            wait,
        )
        .await;
    };
    let (absence_failures, ()) = tokio::join!(absences, experiment_waits);
    for failure in absence_failures {
        note(false, failure);
    }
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
    failed
}

/// Exercises everything the client assumes (TESTING_PROVIDERS.md, section 6) in the zone
/// `ZONEWRIGHT_LIVE_CLOUD_RU_ZONE` under one generated label
/// `<ZONEWRIGHT_LIVE_CLOUD_RU_PREFIX>-<16 hex digits>` (the experiment under a second one); it
/// writes nothing at the zone itself. Every item prints what it met (`live: assumptions: ...`);
/// a check that does not hold is printed `live: assumptions: FAILED: ...` and the run goes on,
/// and the test fails at its end with the list. Its items are `assumptions_steps`, which
/// `cloud_ru_assumptions_steps_hold_against_the_mock` runs against the mock in the default test
/// run; a write that ends in an error of unknown outcome is settled by a read
/// (`common::live::settle`).
///
/// Every set that changes is written with TTL 60, the smallest the client accepts; one CAA set is
/// written without a TTL and must read back with the configured `ttl` of the settings (60 when
/// they have none).
///
/// 1. The zone itself, read only: `check`; the SOA, which is not among the API's types, refused
///    by the client before any request (printed as NOT APPLICABLE); the NS rrset as the client
///    reads it (a NOTE when the API lists none), and at the name servers as an observation (one
///    round, up to 10 s).
/// 2. One rrset or more of every type the capabilities call writable (A, AAAA, CAA, CNAME, MX,
///    NS, SPF, SRV, TXT), each created with `Expect::Absent`, read back equal and canonical with
///    `get_rrset` (with the TTL asked for, or the configured one), and `Unchanged` without a write
///    request when set again:
///    - names: the label itself (CAA), names below it, a wildcard below it (the wildcard flag of
///      the API), `_svc._tcp` below it;
///    - two members in the A, AAAA, CAA, MX, NS, SPF and SRV sets, six in the TXT set;
///    - CNAME, MX, NS and SRV targets outside the zone, inside it (a name given an A set first)
///      and the zone itself; the null MX `0 .` of the record types page;
///    - CAA with the tags `issue`, `issuewild` and `iodef`, the flags 0 and 128;
///    - TXT in every class the client writes: plain; `;` and `=`; a space inside; two spaces in a
///      row; exactly 255 octets; 300 octets (one value of the API);
///    - SPF as one character-string per value, compared through wire data;
///    - two creates of one A set at once by two clients of different contexts: each must give
///      `Created`, `Replaced` or `Conflict`, and the name must then read as one of the two sets.
///
///    A target equal to the zone (CNAME, MX, NS, SRV) and a delegation to a name inside the zone
///    are sent by the client like any name, and no source says whether the API takes them: a
///    refusal (`Rejected`) of one of these five sets is printed as `OBSERVED` and the set is left
///    out of the later items (in the live run only: the twin records it as FAILED); an
///    acceptance is checked like every other set.
/// 3. `list_rrsets` holds every one of those sets under the same name and type with the same
///    records and TTL, and nothing else under the label; nothing under the label is skipped; the
///    requests and what it skipped are printed, and whether it holds an SOA rrset.
/// 4. Every authoritative name server serves exactly each set (`common::live::dns`), the wildcard
///    asked by its own name. NS sets are delegations, answered with a referral: they are read
///    through the API only, with a printed NOT APPLICABLE line.
/// 5. Replacements without a TTL, which keep the set's: an A set that keeps one member and loses
///    one, a CNAME target, an MX priority alone, an SRV port alone, a TXT set in which one value
///    changes. Each is read back, its TTL checked, and asked at the name servers.
/// 6. A change of the TTL alone, to 120, on a set of every writable type: read back with the
///    records as they were, and served as they were.
/// 7. What the client refuses before any write (`InvalidInput`, `UnsupportedRecordType` or
///    `NameOutsideZone`, and no write in the request log; reads are allowed): TXT values with a
///    double quote, wrapped in double quotes, with a backslash, outside ASCII, with a tab, with a
///    space at either end, empty, or of more than 65 000 characters, through `set_rrset` and
///    `add_txt_value`; through `add_txt_value` only, values with a space inside or of more than
///    255 octets (`txt_plain_only`), a wildcard name, a name outside the zone, TTL 59 and the
///    provider's default TTL; through `set_rrset`, an A set outside the zone, TTL 59 and 86401
///    and the provider's default TTL, CAA flags 1, the CAA tag `tbs`, CAA values with a space or a
///    backslash, a CNAME and an SRV target equal to the root, an SPF value of two
///    character-strings, a wildcard NS set, a CNAME at a name with an A set and an A set at a name
///    with a CNAME, and a TLSA set (not a type of the API).
/// 8. TXT value operations: a value joins the TXT set the record level wrote and leaves it, the
///    other values and the TTL staying (asked at the name servers each time); the plain values
///    added one by one at a name of their own, read back, served, removed one by one, and no
///    longer served; two clients of different contexts adding one value at once (`Created`,
///    `AlreadyPresent` or `Conflict`), after which the name holds the value once.
/// 9. Deletes: the TXT set by two clients of different contexts at once (one `Deleted`; the other
///    `Deleted`, `NotPresent` or `Conflict`), every other set by one client with
///    `Expect::Matches`; a read at once afterwards finds nothing; then one wait for the absence
///    of every set whose delete succeeded, NS sets excepted.
/// 10. The client's assumptions (the hits of the grep of TESTING_PROVIDERS.md, section 2.1, item
///     4, in `src/providers/cloud_ru/`):
///     - `rrset.rs`, owner names: the API takes and returns the name relative to the zone, as
///       the console does. Checked by every create and read of items 2 to 9 and by item 3 (no
///       name under the label skipped);
///     - `api.rs`, an access key the service does not accept is answered `400` or `401`: NOT
///       COVERED (the tests send no wrong key);
///     - `api.rs`, an unknown zone identifier is answered `404` or `NOT_FOUND`: NOT COVERED (it
///       needs a zone deleted after the client cached its identifier: probe P4).
///
///     And two that the grep does not match: the answer to a create of a name and type that
///     exists (`rrset.rs`), checked by the racing creates of items 2 and 8; and the encoding of
///     values the sources do not establish (`content.rs`), refused in item 7 and the subject of
///     probe P1.
/// 11. Last, an experiment that only prints and cannot fail the test (only the API's answers can),
///     under the second label: the name servers are asked for an A set at `asked-first` before it
///     exists; then it and a wildcard next to it are created and each is observed for up to 300 s
///     during the wait of item 9, with the time every server took printed
///     (`live: observe: ...`); both are deleted, and their removal is not waited for.
///
/// Not applicable: the zone's SOA (the API's types have no SOA; the client offers none); a set
/// with the provider's default TTL and a change from it (the provider has no default TTL of its
/// own: a request for it is refused in item 7); the name-server checks of NS sets below the zone
/// (delegations); a write of the zone's NS rrset (a test never writes at the zone itself; the
/// mock test `cloud_ru_protected_sets_send_nothing` covers the refusal).
///
/// Not covered, because the account cannot show it or the client never sends it: records with
/// GSLB links (the client never writes them; the account would need GSLB set up), read-only
/// records other than the zone's own and read-only zones (the client cannot make them), a zone
/// name held by several zones of the project (`Error::Config`), an operation that fails or does
/// not finish (cannot be triggered), the two `api.rs` assumptions of item 10, the raw text of
/// names and values in the API's answers (bodies are never printed: probe P2), the listing of
/// several pages (probe P5), a rate-limit answer (probe P6).
///
/// Requests (estimate): about 450, most of them listings of the whole zone (two per write).
/// Name-server waits: about 50, each usually answered within seconds and waited for at most
/// 300 s; the experiment adds none of its own. Expected duration (estimate): 5 to 10 minutes,
/// longer in a zone of more than 100 records (each listing reads every page). Leaves nothing
/// behind: everything it may have written is deleted afterwards by name and type, also when an
/// item failed; it touches nothing else.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_cloud_ru_assumptions() {
    const TEST: &str = "assumptions";
    let (client, zone) = common::live::client(ID);
    // A second client with a context, and so with name locks, of its own.
    let (other, _) = common::live::client(ID);
    let plan = Plan::new(
        &zone,
        &common::live::env(LIVE_PREFIX),
        configured_ttl(&common::live::env(LIVE_SETTINGS)),
    );
    let created = plan.created();
    common::live::announce(
        TEST,
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
    );
    let body = tokio::spawn(assumptions_steps(
        plan,
        client.clone(),
        other,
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

/// The twin of `live_cloud_ru_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2): the
/// same items against the mock, without the name servers. Every item holds, and after the cleanup
/// no record is left under the labels.
#[tokio::test]
async fn cloud_ru_assumptions_steps_hold_against_the_mock() {
    let mock = CloudRuMock::start(Seed::standard()).await;
    let control = mock.control();
    // Operations done in the write's answer, so that the run does not wait for polls.
    control.set_operation_polls(0);
    // The zone's own NS record, which the provider creates with the zone and which cannot be
    // edited ("кроме автоматически созданных SOA и NS-записей", the edit-record page).
    control.insert_record(
        ZONE,
        ZONE,
        "ns",
        3600,
        &["ns1.example.net", "ns2.example.net"],
    );
    control.set_read_only(ZONE, "ns", true);
    let settings = json!({
        "project_id": PROJECT,
        "key_id": KEY_ID,
        "operation_poll_ms": 250,
        "dns_url": mock.dns_url(),
        "iam_url": mock.iam_url(),
    })
    .to_string();
    // Two clients of different contexts, so that their name locks are not shared.
    let build = || {
        Arc::new(
            AnyProvider::from_json(
                ID,
                &settings,
                &SecretString::from(json!({ "secret": SECRET }).to_string()),
                &context(),
            )
            .unwrap(),
        )
    };
    let client = build();
    let plan = Plan::new(&zone(), "zwlive", configured_ttl(&settings));
    let failed = assumptions_steps(
        plan.clone(),
        client.clone(),
        build(),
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
    let left: Vec<String> = control
        .records()
        .into_iter()
        .map(|r| r.owner)
        .filter(|owner| labels.iter().any(|label| dn(owner).is_within(label)))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    // The zone's own NS record is untouched.
    assert_eq!(
        stored(&mock, ZONE, "ns"),
        ["ns1.example.net", "ns2.example.net"]
    );
}

/// Under the mock, an API refusal of a set the live run takes as an observation (here the MX
/// whose target is the zone itself) is FAILED: the observation path is the live run's alone.
#[tokio::test]
async fn cloud_ru_assumptions_twin_fails_on_a_refusal_the_live_run_observes() {
    let mock = CloudRuMock::start(Seed::standard()).await;
    let control = mock.control();
    control.set_operation_polls(0);
    control.insert_record(
        ZONE,
        ZONE,
        "ns",
        3600,
        &["ns1.example.net", "ns2.example.net"],
    );
    control.set_read_only(ZONE, "ns", true);
    mock.faults().push(
        Fault::on("POST", RECORDS)
            .when(|r| r.body.windows(7).any(|w| w == b"mx-apex"))
            .always()
            .respond(
                400,
                r#"{"code":3,"message":"values are invalid","details":[]}"#,
            ),
    );
    let settings = json!({
        "project_id": PROJECT,
        "key_id": KEY_ID,
        "operation_poll_ms": 250,
        "dns_url": mock.dns_url(),
        "iam_url": mock.iam_url(),
    })
    .to_string();
    let build = || {
        Arc::new(
            AnyProvider::from_json(
                ID,
                &settings,
                &SecretString::from(json!({ "secret": SECRET }).to_string()),
                &context(),
            )
            .unwrap(),
        )
    };
    let client = build();
    let plan = Plan::new(&zone(), "zwlive", configured_ttl(&settings));
    let failed = assumptions_steps(
        plan.clone(),
        client.clone(),
        build(),
        Requests::Mock(mock.log().clone()),
        false,
    )
    .await;
    mock.faults().clear();
    assert!(
        failed.iter().any(|f| f.contains("mx-apex")),
        "the refusal is not FAILED: {failed:#?}"
    );
    for (name, rtype) in plan.created() {
        client
            .delete_rrset(&zone(), &name, rtype, Expect::Any)
            .await
            .unwrap();
    }
}

// ---- Link to the DNS mock ----------------------------------------------------------------------

#[cfg(feature = "inspector")]
mod dns_link {
    use serde_json::json;
    use zonewright::{Expect, Provider, RecordType};
    use zonewright_mock::changes::ChangeSource;
    use zonewright_mock::dns::{DnsMock, Role};
    use zonewright_mock::link::{LinkOptions, link};

    use super::{NAME, REC, ZONE, add, rrset, setup, setup_records, zone};
    use crate::common::link::{ask, is_absent, rd, txt, txt_round_trip, values};

    /// A value written through the client is served over DNS; a record with GSLB links is not
    /// published, a read-only record is.
    #[tokio::test]
    async fn cloud_ru_txt_value_is_served_over_dns() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = txt_round_trip(&mock, &client, &dns).await;

        let control = mock.control();
        control.insert_record(ZONE, "gslb.example.org", "a", 300, &["192.0.2.1"]);
        control.insert_record(ZONE, "fixed.example.org", "a", 300, &["192.0.2.2"]);
        control.set_read_only("fixed.example.org", "a", true);
        link.settled().await;
        assert_eq!(
            values(ask(dns.addr(), "gslb.example.org", RecordType::A).await),
            [rd(RecordType::A, "192.0.2.1")]
        );
        control.set_gslb(
            "gslb.example.org",
            "a",
            Some(json!({
                "links": [{"fqdn": "server1.example.org", "isEnabled": true}],
                "balancingPolicy": "BALANCING_POLICY_ROUND_ROBIN"
            })),
        );
        link.settled().await;
        let answer = ask(dns.addr(), "gslb.example.org", RecordType::A).await;
        assert!(is_absent(&answer), "{answer:?}");
        assert_eq!(
            values(ask(dns.addr(), "fixed.example.org", RecordType::A).await),
            [rd(RecordType::A, "192.0.2.2")]
        );
        // GSLB data without links leaves the record plain.
        control.set_gslb("gslb.example.org", "a", Some(json!({"links": []})));
        link.settled().await;
        assert_eq!(
            values(ask(dns.addr(), "gslb.example.org", RecordType::A).await),
            [rd(RecordType::A, "192.0.2.1")]
        );
        assert_eq!(link.skipped(), 0);
    }

    /// Names inside values, which the API holds without the trailing dot, are served fully
    /// qualified; a wildcard record is published below its name.
    #[tokio::test]
    async fn cloud_ru_names_in_values_are_served_fully_qualified() {
        let (mock, client) = setup_records().await;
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
        mock.control()
            .insert_record(ZONE, "*.wild.example.org", "a", 300, &["192.0.2.3"]);
        link.settled().await;
        assert_eq!(link.skipped(), 0);
        assert_eq!(
            mock.control().record(REC, "cname").unwrap().values,
            ["target.example.net"]
        );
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
        assert!(
            mock.published()
                .rrsets
                .iter()
                .any(|c| c.name == "*.wild.example.org" && c.rtype == "A")
        );
    }

    /// `reset` returns the mock to its seed: the record is gone from the mock and from DNS, the
    /// request log is empty, and the client works again.
    #[tokio::test]
    async fn cloud_ru_reset_returns_the_mock_to_its_seed() {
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

// ---- What is not offered ------------------------------------------------------------------------

/// What Cloud.ru does not offer is `Unsupported` before any request (the kept reading was never
/// observed there, and the SOA and the apex NS records "cannot be edited"): the kept reading of TXT
/// (with the part `TxtBoundariesKept` where the operation itself is offered), `get_soa`,
/// `update_soa`, and a write of the NS rrset at the zone apex (with the part `ApexNs` where NS can
/// be written, `UnsupportedRecordType` where it cannot).
#[tokio::test]
async fn cloud_ru_extras_not_offered_send_nothing() {
    use zonewright::{Operation, OperationPart, TxtBoundaries};
    let (mock, client) = setup().await;
    let caps = &zonewright::ProviderId::CloudRu.meta().capabilities;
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
