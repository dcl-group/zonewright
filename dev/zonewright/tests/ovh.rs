//! Tests of the OVHcloud client (`ovh`) against its mock.
#![cfg(feature = "ovh")]
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use secrecy::SecretString;
use zonewright::providers::ovh::{Ovh, OvhConfig, OvhCredentials};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome,
    SkipReason, SoaField, SoaFields, TargetName, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::axum;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::changes::ChangeSource as _;
use zonewright_mock::echo::{EchoServer, Echoed, Render};
use zonewright_mock::ovh::{Hold, OvhMock, Seed};

use common::echo::{LogCapture, REDACTED, assert_clean, dialects};
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The keys of the standard seed.
const AK: &str = "test-only-ak";
const AS: &str = "test-only-as";
const CK: &str = "test-only-ck";

/// Canary credentials for the secret tests: the shared canaries' characters without
/// whitespace, which neither key may contain (a header value loses surrounding whitespace in
/// transit while the signature covers it).
const CANARY_AS: &str = "cAnaryAQ7x\"Za\'&Yb<Xc>Wd\\Ve~Uf*Tg=Sh+z/w@v";
const CANARY_CK: &str = "cAnaryCQ9w\"Qa\'&Rb<Sc>Td\\Ue~Vf*Wg=Xh@p/q+r";

/// The owner name most tests write to.
const NAME: &str = "_acme-challenge.example.org";

/// Fault patterns of the mock's paths.
const TIME: &str = "/1.0/auth/time";
const ZONES: &str = "/1.0/domain/zone";
const RECORDS: &str = "/1.0/domain/zone/*/record";
const RECORD: &str = "/1.0/domain/zone/*/record/*";
const REFRESH: &str = "/1.0/domain/zone/*/refresh";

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
fn settings(base_url: String) -> OvhConfig {
    let mut config = OvhConfig::new(AK.to_owned());
    config.base_url = Some(base_url);
    // Reads of a record that is not readable yet are repeated without a noticeable wait.
    config.read_retry_ms = 1;
    config
}

fn credentials(secret: &str, consumer: &str) -> OvhCredentials {
    OvhCredentials::new(
        SecretString::from(secret.to_owned()),
        SecretString::from(consumer.to_owned()),
    )
}

fn client_with(mock: &OvhMock, ctx: &Context) -> Ovh {
    Ovh::new(settings(mock.base_url()), credentials(AS, CK), ctx).unwrap()
}

async fn setup() -> (OvhMock, Ovh) {
    let mock = OvhMock::start(Seed::standard()).await;
    let client = client_with(&mock, &context());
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

/// Number of record write requests the mock received (the refresh is not one).
fn writes(mock: &OvhMock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), RECORDS)
        + log.count(Some("PUT"), RECORD)
        + log.count(Some("DELETE"), RECORD)
}

/// Number of refreshes the mock received.
fn refreshes(mock: &OvhMock) -> usize {
    mock.log().count(Some("POST"), REFRESH)
}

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

/// The `target` of the staged records of `rtype` at `owner`, sorted.
fn stored(mock: &OvhMock, owner: &str, rtype: &str) -> Vec<String> {
    let mut values: Vec<String> = mock
        .control()
        .records_at(owner, rtype)
        .into_iter()
        .map(|r| r.target)
        .collect();
    values.sort();
    values
}

/// The values of the published TXT rrset at [`NAME`], sorted, as a DNS server would serve them.
fn published_txt(mock: &OvhMock) -> Vec<String> {
    let mut values = mock.control().published_txt_values(NAME);
    values.sort();
    values
}

/// The zone has no staged change that is not published.
fn settled(mock: &OvhMock) -> bool {
    !mock.control().pending("example.org")
}

/// Waits until `hold` holds `count` requests. The deadline only fails a test whose request never
/// arrives; it bounds nothing the test relies on.
async fn held(hold: &Hold, count: usize) {
    tokio::time::timeout(Duration::from_secs(10), hold.arrival(count))
        .await
        .expect("the request did not reach the mock");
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

assert_not_impl!(Ovh: std::fmt::Display, serde::Serialize);
assert_not_impl!(OvhCredentials: std::fmt::Display, serde::Serialize);

/// What the echo's record listings answer: one record with identifier 1001, or none.
#[derive(Clone, Copy, Debug)]
enum Existing {
    Nothing,
    Foreign,
    Ours,
    /// An A record, for the update of the record level.
    Address,
}

/// A renderer that answers `/auth/time` like the API.
fn time() -> Render {
    Arc::new(|_: &Echoed| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        (StatusCode::OK, axum::Json(serde_json::json!(now))).into_response()
    })
}

fn json_ok(value: serde_json::Value) -> axum::response::Response {
    (StatusCode::OK, axum::Json(value)).into_response()
}

/// A renderer that answers the zone listing, the record listing and the record reads like the
/// API, the refresh too unless `refresh` (the refresh is the echo), and every other request with
/// `errors`.
fn reads_then(errors: Render, existing: Existing, refresh: bool) -> Render {
    Arc::new(move |e: &Echoed| {
        if e.method == Method::POST && e.path.ends_with("/refresh") && !refresh {
            return json_ok(serde_json::Value::Null);
        }
        if e.method != Method::GET {
            return errors(e);
        }
        if e.path == ZONES {
            return json_ok(serde_json::json!(["example.org"]));
        }
        let record = match existing {
            Existing::Nothing => None,
            Existing::Foreign => Some(("TXT", "_acme-challenge", "\"foreign\"")),
            Existing::Ours => Some(("TXT", "_acme-challenge", "\"v1\"")),
            Existing::Address => Some(("A", "_acme-challenge", "192.0.2.1")),
        };
        if e.path.ends_with("/record") {
            return json_ok(serde_json::json!(record.map_or(vec![], |_| vec![1001])));
        }
        match record {
            Some((field_type, sub, target)) if e.path.ends_with("/record/1001") => {
                json_ok(serde_json::json!({
                    "id": 1001, "zone": "example.org", "subDomain": sub,
                    "fieldType": field_type, "target": target, "ttl": 600
                }))
            }
            _ => errors(e),
        }
    })
}

/// A renderer that answers the zone listing like the API and every other request with
/// `errors`.
fn zones_then(errors: Render) -> Render {
    Arc::new(move |e: &Echoed| {
        if e.method == Method::GET && e.path == ZONES {
            return json_ok(serde_json::json!(["example.org"]));
        }
        errors(e)
    })
}

/// A client of the echo with the canaries as its secrets.
fn echo_client(echo: &EchoServer, ctx: &Context) -> Ovh {
    Ovh::new(
        settings(echo.url("/1.0")),
        credentials(CANARY_AS, CANARY_CK),
        ctx,
    )
    .unwrap()
}

/// What a case of the secret test drives.
#[derive(Clone, Copy, Debug)]
enum Drive {
    Add,
    Remove,
    SetA,
    RetuneA,
    DeleteTxt,
    List,
    Check,
}

async fn drive(client: &Ovh, what: Drive) -> Result<String, Error> {
    match what {
        Drive::Add => add(client, "v1").await.map(|o| format!("{o:?}")),
        Drive::Remove => remove(client, "v1").await.map(|o| format!("{o:?}")),
        Drive::SetA => client
            .set_rrset(
                &zone(),
                &rr(NAME, RecordType::A, None, &["192.0.2.9"]),
                Expect::Any,
            )
            .await
            .map(|o| format!("{o:?}")),
        Drive::RetuneA => client
            .set_rrset(
                &zone(),
                &rr(NAME, RecordType::A, Some(3600), &["192.0.2.1"]),
                Expect::Any,
            )
            .await
            .map(|o| format!("{o:?}")),
        Drive::DeleteTxt => client
            .delete_rrset(&zone(), &name(), RecordType::TXT, Expect::Any)
            .await
            .map(|o| format!("{o:?}")),
        Drive::List => client
            .list_rrsets(&zone())
            .await
            .map(|l| format!("{} rrsets", l.rrsets.len())),
        Drive::Check => client.check(&[zone()]).await.map(|r| format!("{r:?}")),
    }
}

/// Every kind of signed request against an echo that quotes it back, headers included (the
/// consumer key travels in `X-Ovh-Consumer`), for every dialect: the zone listing, the record
/// listing, a create, an update, a delete, and the refresh after an operation that changed
/// nothing. No canary in any error or `Debug`, the error shows the redaction, and the request
/// reached the echo the number of times the retry rule allows.
#[tokio::test]
async fn ovh_secret_echo() {
    let ctx = context();
    let echo = EchoServer::start(200).await;
    for dialect in dialects() {
        let cases: [(Drive, Existing, &str, &str, &[u16]); 9] = [
            (
                Drive::Check,
                Existing::Nothing,
                "GET",
                ZONES,
                &[400, 401, 403, 404],
            ),
            (
                Drive::List,
                Existing::Nothing,
                "GET",
                RECORDS,
                &[400, 401, 403],
            ),
            (
                Drive::Add,
                Existing::Nothing,
                "POST",
                RECORDS,
                &[400, 401, 403, 404, 500],
            ),
            (
                Drive::Add,
                Existing::Foreign,
                "POST",
                RECORDS,
                &[400, 401, 403, 500],
            ),
            (
                Drive::Remove,
                Existing::Ours,
                "DELETE",
                RECORD,
                &[400, 401, 403],
            ),
            (
                Drive::SetA,
                Existing::Nothing,
                "POST",
                RECORDS,
                &[400, 401, 403],
            ),
            (
                Drive::RetuneA,
                Existing::Address,
                "PUT",
                RECORD,
                &[400, 401, 403, 500],
            ),
            (
                Drive::DeleteTxt,
                Existing::Ours,
                "DELETE",
                RECORD,
                &[400, 401, 403],
            ),
            // `AlreadyPresent`: only the refresh reaches the echo.
            (
                Drive::Add,
                Existing::Ours,
                "POST",
                REFRESH,
                &[400, 401, 403, 404],
            ),
        ];
        for (what, existing, method, path, statuses) in cases {
            for &status in statuses {
                let label = format!(
                    "{} {:?} {status} {what:?} {existing:?}",
                    dialect.name, dialect.spelling
                );
                let config = dialect.echo(status).render_under(TIME, time());
                let config = match what {
                    Drive::Check => config,
                    Drive::List => config.render_under(ZONES, zones_then(dialect.render.clone())),
                    _ => config.render_under(
                        ZONES,
                        reads_then(dialect.render.clone(), existing, path == REFRESH),
                    ),
                };
                echo.reset(config);
                let client = echo_client(&echo, &ctx);
                let text = match drive(&client, what).await {
                    Ok(outcome) => panic!("{label}: the echo accepted the request: {outcome}"),
                    Err(e) => format!("{e} | {e:?} | {client:?}"),
                };
                assert!(
                    text.contains(REDACTED),
                    "{label}: the echo did not reach the error: {text}"
                );
                assert_clean(&label, &text, &[CANARY_CK, CANARY_AS]);
                assert_eq!(
                    echo.log().count(Some(method), path),
                    1,
                    "{label}: the request did not reach the echo exactly once"
                );
                // The consumer key reached the echo; the application secret never did.
                assert!(echo.log().contains(CANARY_CK), "{label}");
                assert!(!echo.log().contains(CANARY_AS), "{label}");
            }
        }
    }
}

/// A `TRACE` capture over successes, repeated 403s, a 500 and a wrong consumer key: the
/// transport's events are there, and no canary is.
#[tokio::test(flavor = "current_thread")]
async fn ovh_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.application_secret = CANARY_AS.into();
    seed.consumer_key = CANARY_CK.into();
    let mock = OvhMock::start(seed).await;
    let ctx = context();
    let client = Ovh::new(
        settings(mock.base_url()),
        credentials(CANARY_AS, CANARY_CK),
        &ctx,
    )
    .unwrap();
    let mut texts = vec![format!("{client:?}")];

    add(&client, "v1").await.unwrap();
    remove(&client, "v1").await.unwrap();
    client
        .set_rrset(
            &zone(),
            &rr("www.example.org", RecordType::A, None, &["192.0.2.1"]),
            Expect::Any,
        )
        .await
        .unwrap();
    client.list_rrsets(&zone()).await.unwrap();

    mock.faults()
        .push(Fault::on("GET", RECORDS).always().status(403));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    texts.push(format!("{e} | {e:?}"));
    mock.faults().clear();

    mock.faults().push(Fault::on("POST", RECORDS).status(500));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    let wrong = Ovh::new(
        settings(mock.base_url()),
        credentials(CANARY_AS, "wrong-consumer-key"),
        &ctx,
    )
    .unwrap();
    let e = wrong.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    texts.push(format!("{e} | {e:?} | {wrong:?}"));

    let entries = capture.entries();
    assert!(
        entries.iter().any(|e| e.target == "zonewright::http"),
        "the capture holds no transport event"
    );
    texts.push(capture.text());
    for text in &texts {
        assert_clean("ovh logs and errors", text, &[CANARY_CK, CANARY_AS]);
    }
}

/// A refusal carries the `class` of the error body as the provider code.
#[tokio::test]
async fn ovh_refusal_carries_the_provider_code() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", RECORDS).respond(
        400,
        r#"{"class":"Client::BadRequest","message":"Invalid target"}"#,
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(
        e.provider_code().map(|c| c.as_str()),
        Some("Client::BadRequest")
    );
    assert!(e.to_string().contains("Invalid target"), "{e}");
    mock.faults()
        .push(Fault::on("POST", RECORDS).respond(400, r#"{"message":"refused"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code(), None);
}

/// A `class` that echoes a secret is not carried, and the secret appears nowhere in the error.
/// Both test secrets fit the code's alphabet, so only the scrubber keeps them out.
#[tokio::test]
async fn ovh_provider_code_never_carries_a_credential() {
    let (mock, client) = setup().await;
    for secret in [AS, CK] {
        let body = serde_json::json!({"class": secret, "message": "refused"});
        mock.faults()
            .push(Fault::on("POST", RECORDS).respond(400, body.to_string()));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
        assert_eq!(e.provider_code(), None);
        let text = format!("{e} | {e:?}");
        assert!(!text.contains(secret), "{text}");
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request: another zone, a name that merely ends
/// with the zone's text, the zone's text inside another name, and a sibling zone.
#[tokio::test]
async fn ovh_name_outside_zone_sends_nothing() {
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
            [rdata(RecordType::A, "192.0.2.1")],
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

/// A value the capabilities do not accept and a TTL outside the range are refused before any
/// request, the refresh included.
#[tokio::test]
async fn ovh_invalid_input_sends_nothing() {
    let (mock, client) = setup().await;
    for value in ["two words", "quo\"te", "back\\slash"] {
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

/// `Created`, `Appended` for a second value, then `AlreadyPresent` without a record write; every
/// operation ends with a refresh, so what the mock publishes is what was added.
#[tokio::test]
async fn ovh_add_is_idempotent() {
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
    assert_eq!(refreshes(&mock), 4);
    assert_eq!(mock.control().txt_values(NAME), ["\"AAA\"", "\"BBB\""]);
    assert_eq!(published_txt(&mock), ["\"AAA\"", "\"BBB\""]);
}

/// Removing an absent value next to foreign ones writes nothing; adding and removing our value
/// leaves the foreign records and their TTLs as they were. A single foreign value is never a
/// reason to delete anything.
#[tokio::test]
async fn ovh_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "TXT", "\"foreign-1\"", Some(600));
    control.insert_record("example.org", NAME, "TXT", "\"foreign-2\"", Some(900));
    let original = control.records();

    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 0);
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    assert_eq!(
        control.txt_values(NAME),
        ["\"foreign-1\"", "\"foreign-2\"", "\"ours\""]
    );
    // The value joined the set with the set's TTL as read (the smallest).
    assert_eq!(control.records_at(NAME, "TXT")[2].ttl, Some(600));
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.records(), original);
    assert_eq!(control.published_records(), original);
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1);

    // A single foreign value: nothing is deleted.
    let other = "_acme-challenge.www.example.org";
    control.insert_record("example.org", other, "TXT", "\"foreign\"", Some(60));
    let before = writes(&mock);
    assert_eq!(
        client
            .remove_txt_value(&zone(), &dn(other), &txt("ours"))
            .await
            .unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), before);
    assert_eq!(control.txt_values(other), ["\"foreign\""]);
}

/// Records of other types at the same name and TXT records at names the filter's pattern also
/// matches are not touched and not mistaken for ours.
#[tokio::test]
async fn ovh_other_types_and_names_are_untouched() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "A", "192.0.2.1", Some(300));
    // `_` is a pattern character: `_acme-challenge` also matches `xacme-challenge`.
    control.insert_record(
        "example.org",
        "xacme-challenge.example.org",
        "TXT",
        "\"AAA\"",
        Some(300),
    );
    let original = control.records();
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(control.records(), original);
}

#[tokio::test]
async fn ovh_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().records().is_empty());
    assert!(mock.control().published_records().is_empty());
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1);
}

#[tokio::test]
async fn ovh_remove_is_idempotent() {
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
    assert!(settled(&mock));
}

/// Two clients sharing a `Context` add to one name at once, the first write delayed: the second
/// waits for the lock and sees the first one's record.
#[tokio::test]
async fn ovh_concurrent_adds_are_serialized() {
    let mock = OvhMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, &ctx);
    let b = client_with(&mock, &ctx);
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
    assert_eq!(published_txt(&mock), ["\"AAA\"", "\"BBB\""]);
}

/// A foreign value added between the read and the write is not lost: the create names only our
/// value.
#[tokio::test]
async fn ovh_foreign_value_added_between_read_and_write_survives() {
    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", RECORDS).run(move || {
        hook.insert_record("example.org", NAME, "TXT", "\"foreign\"", Some(600));
    }));
    add(&client, "ours").await.unwrap();
    assert_eq!(published_txt(&mock), ["\"foreign\"", "\"ours\""]);
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(published_txt(&mock), ["\"foreign\""]);
}

/// The zone is deleted and created again between the read and the delete: the delete is
/// answered 404, and the removal never reports success for a value that is still there. A
/// record that is gone for another reason is a success.
#[tokio::test]
async fn ovh_delete_not_found_reads_again() {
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
        hook.recreate_zone("example.org");
    }));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(control.txt_values(NAME), ["\"AAA\""]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.records().is_empty());
}

/// Retry behavior: a create is sent once whatever happens (a 502, a 429, a 401, a 403 and a 400
/// are the operation's error, and the repeat starts with a read); the delete by identifier is
/// repeated after a 502 only. After each failed write the zone is refreshed.
#[tokio::test]
async fn ovh_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let posts = || mock.log().count(Some("POST"), RECORDS);
    for (fault, kind) in [
        (Fault::on("POST", RECORDS).status(502), ErrorKind::Transient),
        (
            Fault::on("POST", RECORDS).rate_limited("1"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("POST", RECORDS).status(401), ErrorKind::Auth),
        (Fault::on("POST", RECORDS).status(403), ErrorKind::Forbidden),
        (
            Fault::on("POST", RECORDS)
                .respond(400, r#"{"class":"Client::BadRequest","message":"Invalid"}"#),
            ErrorKind::Rejected,
        ),
    ] {
        let (before, refreshed) = (posts(), refreshes(&mock));
        mock.faults().push(fault);
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(posts(), before + 1, "{e:?}");
        assert_eq!(refreshes(&mock), refreshed + 1, "{e:?}");
        assert!(mock.control().records().is_empty());
    }

    // The create is answered 502 but was applied: the repeat finds the value instead of adding
    // a second copy, and its refresh publishes it.
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("POST", RECORDS)
            .run(move || {
                hook.stage_record("example.org", NAME, "TXT", "\"AAA\"", Some(120));
            })
            .status(502),
    );
    let before = posts();
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(posts(), before + 1);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(posts(), before + 1);
    assert_eq!(published_txt(&mock), ["\"AAA\""]);

    // The delete: a 502 is retried; a rate limit with a long wait, a rejected key and a refusal
    // are not.
    let deletes = || mock.log().count(Some("DELETE"), RECORD);
    for (fault, kind) in [
        (
            Fault::on("DELETE", RECORD).rate_limited("120"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("DELETE", RECORD).status(401), ErrorKind::Auth),
        (Fault::on("DELETE", RECORD).status(400), ErrorKind::Rejected),
    ] {
        let before = deletes();
        mock.faults().push(fault);
        let e = remove(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(deletes(), before + 1, "{e:?}");
        assert_eq!(mock.control().txt_values(NAME), ["\"AAA\""]);
    }
    mock.faults().push(Fault::on("DELETE", RECORD).status(502));
    let before = deletes();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(deletes(), before + 2);
    assert!(settled(&mock));
}

// ---- Staged changes and the refresh ------------------------------------------------------------

/// A record write is staged, and only the refresh at the end of the operation publishes it: the
/// mock reports one change per operation, with the API as its origin.
#[tokio::test]
async fn ovh_changes_are_published_by_the_refresh() {
    let (mock, client) = setup().await;
    let mut changes = mock.changes().subscribe();
    let hook = mock.control().clone();
    // When the create arrives nothing is published yet; after the operation everything is.
    mock.faults().push(Fault::on("POST", REFRESH).run(move || {
        assert!(hook.pending("example.org"));
        assert!(hook.published_txt_values(NAME).is_empty());
    }));
    add(&client, "AAA").await.unwrap();
    assert!(settled(&mock));
    assert_eq!(published_txt(&mock), ["\"AAA\""]);
    let change = changes.try_next().unwrap();
    assert_eq!(change.name, NAME);
    assert_eq!(change.origin, zonewright_mock::changes::Origin::Api);
    assert!(changes.try_next().is_none());
    let order: Vec<String> = mock
        .log()
        .entries()
        .iter()
        .filter(|r| r.method != Method::GET)
        .map(|r| format!("{} {}", r.method, r.path.rsplit('/').next().unwrap_or("")))
        .collect();
    assert_eq!(order, ["POST record", "POST refresh"]);
}

/// A refresh that fails after the record write succeeded: the operation fails, says that the
/// change is stored but not published, and nothing is undone. The repeat finds the value, writes
/// nothing, and publishes it with its refresh.
#[tokio::test]
async fn ovh_failed_refresh_is_reported_and_repeated() {
    let (mock, client) = setup().await;
    for (fault, kind) in [
        (
            Fault::on("POST", REFRESH).respond(
                403,
                r#"{"class":"Client::Forbidden","message":"User not granted for this request"}"#,
            ),
            ErrorKind::Forbidden,
        ),
        (
            Fault::on("POST", REFRESH).respond(
                400,
                r#"{"class":"Client::BadRequest","message":"Zone is locked"}"#,
            ),
            ErrorKind::Rejected,
        ),
    ] {
        mock.control().reset();
        mock.faults().push(fault);
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert!(e.to_string().contains("not published"), "{e}");
        mock.faults().clear();
        assert_eq!(mock.control().txt_values(NAME), ["\"AAA\""]);
        assert!(published_txt(&mock).is_empty());
        assert!(!settled(&mock));
        let before = writes(&mock);
        assert_eq!(
            add(&client, "AAA").await.unwrap(),
            AddOutcome::AlreadyPresent
        );
        assert_eq!(writes(&mock), before);
        assert_eq!(published_txt(&mock), ["\"AAA\""]);
        assert!(settled(&mock));
    }
    // A refresh refused with a long wait: the kind has no text of its own, so no notice; the
    // repeat converges all the same.
    mock.control().reset();
    mock.faults()
        .push(Fault::on("POST", REFRESH).rate_limited("120"));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert!(!settled(&mock));
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert!(settled(&mock));
    // The refresh is idempotent: a 503 is repeated by the transport.
    mock.faults().push(Fault::on("POST", REFRESH).status(503));
    let before = refreshes(&mock);
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    assert_eq!(refreshes(&mock), before + 2);
    assert_eq!(published_txt(&mock), ["\"AAA\"", "\"BBB\""]);
}

/// A read sends the refresh an earlier write owes, and that refresh is the only request of the
/// read that changes anything. When the provider refuses it, the read's error says that the
/// call changed nothing (`Error::maybe_applied`); when its outcome is unknown, the error says
/// so. The write whose own record change is stored says that it may have changed the state
/// whatever became of its refresh.
#[tokio::test]
async fn ovh_read_with_a_refused_refresh_says_it_changed_nothing() {
    let (mock, client) = setup().await;
    let refused = || {
        Fault::on("POST", REFRESH).respond(
            403,
            r#"{"class":"Client::Forbidden","message":"User not granted for this request"}"#,
        )
    };
    mock.faults().push(refused());
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    mock.faults().clear();

    // The reads refresh first; the refresh is refused again.
    for list in [false, true] {
        mock.faults().push(refused());
        let before = refreshes(&mock);
        let e = if list {
            client.list_rrsets(&zone()).await.unwrap_err()
        } else {
            client
                .get_rrset(&zone(), &name(), RecordType::TXT)
                .await
                .unwrap_err()
        };
        mock.faults().clear();
        assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
        assert!(e.to_string().contains("not published"), "{e}");
        assert_eq!(refreshes(&mock), before + 1);
        assert!(!e.maybe_applied(), "{e:?}");
        assert!(!settled(&mock));
    }

    // A refresh whose outcome is unknown: every attempt is answered 503.
    for _ in 0..3 {
        mock.faults().push(Fault::on("POST", REFRESH).status(503));
    }
    let e = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap_err();
    mock.faults().clear();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.to_string().contains("not published"), "{e}");
    assert!(e.maybe_applied(), "{e:?}");

    // Without the fault the read publishes and answers.
    let found = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap();
    assert!(found.is_some());
    assert!(settled(&mock));
}

/// A changed value staged by another writer that did not refresh is published by the next
/// operation in the zone, even one that writes nothing: a refresh covers the whole zone. An
/// operation that fails after it reached the provider refreshes; one that fails before any
/// request does not, and reads refresh only while this client owes the zone a refresh.
#[tokio::test]
async fn ovh_refresh_covers_the_zone() {
    let (mock, client) = setup().await;
    mock.control().stage_record(
        "example.org",
        "other.example.org",
        "A",
        "192.0.2.1",
        Some(300),
    );
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert!(settled(&mock));
    assert_eq!(mock.control().published_records().len(), 1);

    mock.log().clear();
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(400, r#"{"message":"no"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(refreshes(&mock), 1);
    mock.log().clear();
    let e = add(&client, "two words").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty());
    // Reads without a refresh owed do not refresh.
    client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap();
    client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(refreshes(&mock), 0);
}

/// A replacement that fails part-way is refreshed too, so that what the listing shows is what is
/// published; its error is the operation's.
#[tokio::test]
async fn ovh_failure_after_a_write_refreshes() {
    let (mock, client) = setup().await;
    let www = "www.example.org";
    mock.control()
        .insert_record("example.org", www, "A", "192.0.2.1", Some(600));
    mock.faults().push(Fault::on("DELETE", RECORD).status(400));
    let e = client
        .set_rrset(
            &zone(),
            &rr(www, RecordType::A, None, &["192.0.2.2"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(refreshes(&mock), 1);
    assert!(settled(&mock));
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.1", "192.0.2.2"]);
    // The repeat completes the replacement.
    assert_eq!(
        client
            .set_rrset(
                &zone(),
                &rr(www, RecordType::A, None, &["192.0.2.2"]),
                Expect::Any
            )
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.2"]);
    assert!(settled(&mock));
}

/// A replacement under `Expect::Absent` whose refresh failed is stored but not published; its
/// repeat, by this client or by a new one that knows nothing of it, reads the stored set and
/// fails with `PreconditionFailed`, and refreshes first, so that the refusal describes what is
/// served.
#[tokio::test]
async fn ovh_failed_refresh_then_failed_expectation_publishes() {
    let (mock, client) = setup().await;
    let www = "www.example.org";
    let set = rr(www, RecordType::A, None, &["192.0.2.7"]);
    mock.faults().push(Fault::on("POST", REFRESH).respond(
        403,
        r#"{"class":"Client::Forbidden","message":"User not granted"}"#,
    ));
    let e = client
        .set_rrset(&zone(), &set, Expect::Absent)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    assert!(e.to_string().contains("not published"), "{e}");
    assert!(!settled(&mock));
    for repeat in [&client, &client_with(&mock, &context())] {
        let e = repeat
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
        assert!(settled(&mock));
    }
    assert_eq!(
        mock.control()
            .published_records()
            .iter()
            .map(|r| r.target.as_str())
            .collect::<Vec<_>>(),
        ["192.0.2.7"]
    );
}

/// The same for a delete under `Expect::Matches`: the record is gone from the listing but still
/// served until the repeat's refusal refreshes the zone.
#[tokio::test]
async fn ovh_failed_refresh_then_failed_delete_expectation_publishes() {
    let (mock, client) = setup().await;
    let www = "www.example.org";
    mock.control()
        .insert_record("example.org", www, "A", "192.0.2.1", Some(600));
    let current = rr(www, RecordType::A, Some(600), &["192.0.2.1"]);
    mock.faults().push(
        Fault::on("POST", REFRESH).respond(400, r#"{"class":"Client::BadRequest","message":"x"}"#),
    );
    let e = client
        .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Matches(&current))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(mock.control().records().is_empty());
    assert_eq!(mock.control().published_records().len(), 1);
    let e = client
        .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Matches(&current))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    assert!(settled(&mock));
    assert!(mock.control().published_records().is_empty());
}

/// An operation dropped after its record write and before its refresh answered: the client
/// owes the zone a refresh, and its next operation there sends it, a read before reading and a
/// write on any exit, also one refused before any request.
#[tokio::test]
async fn ovh_dropped_operation_is_published_by_the_next_one() {
    let (mock, client) = setup().await;
    // The operation's refresh is held, and not applied while the test looks; the operation is
    // dropped once the refresh has reached the mock. Both holds live to the end of the test.
    let first = mock.control().hold_refreshes(1);
    tokio::select! {
        _ = add(&client, "AAA") => panic!("the operation was not dropped"),
        () = held(&first, 1) => {}
    }
    assert_eq!(mock.control().txt_values(NAME), ["\"AAA\""]);
    assert!(!settled(&mock));
    let before = refreshes(&mock);
    assert!(
        client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(refreshes(&mock), before + 1);
    assert!(settled(&mock));
    // Nothing owed any more: a read does not refresh.
    client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(refreshes(&mock), before + 1);

    let second = mock.control().hold_refreshes(1);
    tokio::select! {
        _ = add(&client, "BBB") => panic!("the operation was not dropped"),
        () = held(&second, 1) => {}
    }
    assert!(!settled(&mock));
    let e = add(&client, "two words").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(settled(&mock));
    assert_eq!(published_txt(&mock), ["\"AAA\"", "\"BBB\""]);
}

/// A refresh sent by one operation while a record write of another is in flight does not cover
/// that write, whichever request reaches the provider first. When the write's own refresh then
/// fails, the client still owes the zone a refresh, as the write's error says, and the next
/// operation in the zone sends it.
#[tokio::test]
async fn ovh_refresh_does_not_cover_a_write_in_flight() {
    let (mock, client) = setup().await;
    // B's record write is held before the mock stores it; the first refresh (A's) passes, the
    // second (B's own) is refused.
    let write = mock.control().hold_writes(1);
    mock.faults().push(
        Fault::on("POST", REFRESH)
            .skip(1)
            .respond(400, r#"{"class":"Client::BadRequest","message":"x"}"#),
    );
    let (written, read) = tokio::join!(add(&client, "AAA"), async {
        held(&write, 1).await;
        // A refresh is owed (B's write started), so A's read sends one, answered while B's
        // write is still held.
        let read = client.get_rrset(&zone(), &name(), RecordType::TXT).await;
        assert_eq!(refreshes(&mock), 1);
        write.release();
        read
    });
    assert!(read.unwrap().is_none());
    let e = written.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.to_string().contains("not published"), "{e}");
    assert_eq!(refreshes(&mock), 2);
    assert!(!settled(&mock));
    let before = refreshes(&mock);
    assert!(
        client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(refreshes(&mock), before + 1);
    assert!(settled(&mock));
    assert_eq!(published_txt(&mock), ["\"AAA\""]);
}

/// An operation dropped while its record write is in flight, after another operation's refresh
/// succeeded meanwhile: the write stays owed, and the next operation in the zone refreshes. A
/// write ended by a dropped future may still be applied later, so it is owed once more, and the
/// operation after that refreshes again; then nothing is owed: the dropped write no longer counts
/// as in flight.
#[tokio::test]
async fn ovh_write_dropped_in_flight_stays_owed() {
    let (mock, client) = setup().await;
    let write = mock.control().hold_writes(1);
    tokio::select! {
        _ = add(&client, "AAA") => panic!("the operation was not dropped"),
        read = async {
            held(&write, 1).await;
            client.get_rrset(&zone(), &name(), RecordType::TXT).await
        } => {
            read.unwrap();
        }
    }
    assert_eq!(refreshes(&mock), 1);
    // The held write is not released; whether the mock still stores it once the hold ends is
    // up to its HTTP server and not asserted.
    let before = refreshes(&mock);
    client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap();
    assert_eq!(refreshes(&mock), before + 1);
    client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(refreshes(&mock), before + 2);
    client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(refreshes(&mock), before + 2);
}

/// Three operations in one zone. B's record write is held; meanwhile C writes at another name and
/// refreshes, and A reads. C's refresh covers C's write, not B's, so A's read refreshes again.
/// B is then dropped: the next two operations refresh (a write ended by a dropped future is owed
/// once more), and after them nothing is owed.
#[tokio::test]
async fn ovh_refresh_of_a_finished_write_does_not_cover_one_in_flight() {
    let (mock, client) = setup().await;
    let other = dn("_acme-challenge.www.example.org");
    let write = mock.control().hold_writes(1);
    tokio::select! {
        _ = add(&client, "AAA") => panic!("the operation was not dropped"),
        () = async {
            held(&write, 1).await;
            assert_eq!(
                client
                    .add_txt_value(&zone(), &other, &txt("CCC"), None)
                    .await
                    .unwrap(),
                AddOutcome::Created
            );
            assert_eq!(refreshes(&mock), 1);
            client
                .get_rrset(&zone(), &name(), RecordType::TXT)
                .await
                .unwrap();
            assert_eq!(refreshes(&mock), 2);
        } => {}
    }
    assert_eq!(
        mock.control()
            .published_txt_values("_acme-challenge.www.example.org"),
        ["\"CCC\""]
    );
    let before = refreshes(&mock);
    client
        .get_rrset(&zone(), &other, RecordType::TXT)
        .await
        .unwrap();
    assert_eq!(refreshes(&mock), before + 1);
    client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(refreshes(&mock), before + 2);
    client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(refreshes(&mock), before + 2);
}

/// Adds `value` at `_acme-challenge.www.example.org`, a name other than [`NAME`].
async fn add_other(client: &impl Provider, value: &str) -> Result<AddOutcome, Error> {
    client
        .add_txt_value(
            &zone(),
            &dn("_acme-challenge.www.example.org"),
            &txt(value),
            None,
        )
        .await
}

/// The conservative direction: X's refresh is taken (and held) before Y's record write starts;
/// Y's write is answered and Y is dropped while its own refresh is in flight. X's refresh then
/// succeeds after Y's write was stored, so the zone is in fact published, but it does not cover
/// Y's write: it costs exactly one more refresh, then none.
#[tokio::test]
async fn ovh_write_after_a_refresh_was_sent_stays_owed() {
    let (mock, client) = setup().await;
    let first = mock.control().hold_refreshes(1);
    let x = add(&client, "AAA");
    tokio::pin!(x);
    tokio::select! {
        _ = &mut x => panic!("X ended while its refresh was held"),
        () = held(&first, 1) => {}
    }
    let second = mock.control().hold_refreshes(1);
    tokio::select! {
        _ = add_other(&client, "CCC") => panic!("the operation was not dropped"),
        () = held(&second, 1) => {}
    }
    assert_eq!(writes(&mock), 2);
    first.release();
    assert_eq!(x.await.unwrap(), AddOutcome::Created);
    assert!(settled(&mock));
    let before = refreshes(&mock);
    client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap();
    assert_eq!(refreshes(&mock), before + 1);
    client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(refreshes(&mock), before + 1);
    drop(second);
}

/// A record write that ends by a transport failure (the connection closed without an answer)
/// while another operation's refresh is in flight: that refresh, which succeeds afterwards, does
/// not cover the write, and the write's own refresh, sent right after the failure, does not
/// settle it either, since the provider may still apply it later. The next operation in the
/// zone refreshes once more; then nothing is owed.
#[tokio::test]
async fn ovh_write_with_an_unknown_outcome_is_owed_once_more() {
    let (mock, client) = setup().await;
    // A's refresh is held; it was sent after A's write was answered and before B's write.
    let refresh = mock.control().hold_refreshes(1);
    let a = add_other(&client, "CCC");
    tokio::pin!(a);
    tokio::select! {
        _ = &mut a => panic!("A ended while its refresh was held"),
        () = held(&refresh, 1) => {}
    }
    mock.faults()
        .push(Fault::on("POST", RECORDS).drop_connection());
    let before = refreshes(&mock);
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    // B refreshed on its way out, and that refresh succeeded.
    assert_eq!(refreshes(&mock), before + 1);
    refresh.release();
    assert_eq!(a.await.unwrap(), AddOutcome::Created);
    assert!(settled(&mock));
    let before = refreshes(&mock);
    client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap();
    assert_eq!(refreshes(&mock), before + 1);
    client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(refreshes(&mock), before + 1);
}

/// One operation alone: a create the provider refused (`400`, `401`, `403`, `429`) is certain
/// and costs no further refresh after the operation's own; a create that failed without an
/// answer, or with a `5xx`, costs one more, sent by the next operation in the zone, and then
/// none; its error says that the call may have changed the state. A create answered with a
/// redirect is such a create too: the redirect can be the one to its result. (A failure the
/// transport is certain never left cannot be produced against the mock: the transport's
/// judgment that such a request was not applied is tested in
/// `http::tests::a_write_that_was_certainly_not_sent_was_not_applied`, and the unit test
/// `unknown_outcomes` shows that a write not reported as applied is known whatever it ended
/// with.)
#[tokio::test]
async fn ovh_only_writes_with_an_unknown_outcome_are_owed_once_more() {
    let (mock, client) = setup().await;
    let read = || async {
        client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap()
    };
    for (fault, kind) in [
        (
            Fault::on("POST", RECORDS)
                .respond(400, r#"{"class":"Client::BadRequest","message":"x"}"#),
            ErrorKind::Rejected,
        ),
        (Fault::on("POST", RECORDS).status(401), ErrorKind::Auth),
        (Fault::on("POST", RECORDS).status(403), ErrorKind::Forbidden),
        (
            Fault::on("POST", RECORDS).rate_limited("120"),
            ErrorKind::RateLimited,
        ),
    ] {
        mock.faults().push(fault);
        let before = refreshes(&mock);
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(refreshes(&mock), before + 1);
        read().await;
        assert_eq!(refreshes(&mock), before + 1);
    }

    for (fault, kind) in [
        (
            Fault::on("POST", RECORDS).drop_connection(),
            ErrorKind::Transient,
        ),
        (Fault::on("POST", RECORDS).status(503), ErrorKind::Transient),
        (
            Fault::on("POST", RECORDS).redirect(302, "https://elsewhere.test/"),
            ErrorKind::Rejected,
        ),
    ] {
        mock.faults().push(fault);
        let before = refreshes(&mock);
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert!(e.maybe_applied(), "{e:?}");
        assert_eq!(refreshes(&mock), before + 1);
        read().await;
        assert_eq!(refreshes(&mock), before + 2);
        read().await;
        assert_eq!(refreshes(&mock), before + 2);
    }
}

/// The delete of a record is repeated by the transport. When its first attempt was answered
/// `503` (it may have reached the provider) and a later one ended in a known way that is not a
/// success or a `404` (a `429` with a long wait, a refusal), the first attempt may still be
/// applied after the operation's refresh: the zone is owed once more, the next read refreshes
/// and the one after does not, and the error says that the call may have changed the state. A
/// delete refused on its only attempt, and one that ends in a success after a `503`, cost
/// nothing extra.
#[tokio::test]
async fn ovh_repeated_delete_that_did_not_succeed_is_owed_once_more() {
    let (mock, client) = setup().await;
    let read = || async {
        client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap()
    };
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    for (last, kind) in [
        (
            Fault::on("DELETE", RECORD).rate_limited("120"),
            ErrorKind::RateLimited,
        ),
        (
            Fault::on("DELETE", RECORD)
                .respond(400, r#"{"class":"Client::BadRequest","message":"x"}"#),
            ErrorKind::Rejected,
        ),
        (
            Fault::on("DELETE", RECORD).status(403),
            ErrorKind::Forbidden,
        ),
    ] {
        mock.faults().push(Fault::on("DELETE", RECORD).status(503));
        mock.faults().push(last);
        let deletes = mock.log().count(Some("DELETE"), RECORD);
        let before = refreshes(&mock);
        let e = remove(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert!(e.maybe_applied(), "{e:?}");
        assert_eq!(mock.log().count(Some("DELETE"), RECORD), deletes + 2);
        assert_eq!(refreshes(&mock), before + 1);
        read().await;
        assert_eq!(refreshes(&mock), before + 2);
        read().await;
        assert_eq!(refreshes(&mock), before + 2);
    }
    // Refused on its only attempt: nothing reached the provider before the refusal, so the
    // outcome is known and costs nothing beyond the operation's own refresh.
    for refusal in [
        Fault::on("DELETE", RECORD).respond(400, r#"{"class":"Client::BadRequest","message":"x"}"#),
        Fault::on("DELETE", RECORD).status(403),
    ] {
        mock.faults().push(refusal);
        let deletes = mock.log().count(Some("DELETE"), RECORD);
        let before = refreshes(&mock);
        remove(&client, "AAA").await.unwrap_err();
        assert_eq!(mock.log().count(Some("DELETE"), RECORD), deletes + 1);
        assert_eq!(refreshes(&mock), before + 1);
        read().await;
        assert_eq!(refreshes(&mock), before + 1);
    }
    mock.faults().push(Fault::on("DELETE", RECORD).status(503));
    let before = refreshes(&mock);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(refreshes(&mock), before + 1);
    read().await;
    assert_eq!(refreshes(&mock), before + 1);
}

/// Two refreshes holding different snapshots of the marks of unsure writes complete in the
/// reverse order of their sending. B's create fails without an answer while R1 (sent before it,
/// by an operation at another name) is held. R2, a read's refresh sent after B's own refresh
/// succeeded, settles B and succeeds first; R1, whose snapshot predates B, succeeds last and must
/// not take back what R2 settled: nothing is owed afterwards.
#[tokio::test]
async fn ovh_late_refresh_does_not_unsettle_an_unsure_write() {
    let (mock, client) = setup().await;
    let first = mock.control().hold_refreshes(1);
    let e_op = add_other(&client, "CCC");
    tokio::pin!(e_op);
    tokio::select! {
        _ = &mut e_op => panic!("the operation ended while its refresh was held"),
        () = held(&first, 1) => {}
    }
    // B: its create is answered by a closed connection; its own refresh passes.
    mock.faults()
        .push(Fault::on("POST", RECORDS).drop_connection());
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    // R2: B is owed once more; the read's refresh is held, then released first.
    let second = mock.control().hold_refreshes(1);
    let (z, n) = (zone(), name());
    let read = client.get_rrset(&z, &n, RecordType::TXT);
    tokio::pin!(read);
    tokio::select! {
        _ = &mut read => panic!("the read ended while its refresh was held"),
        () = held(&second, 1) => {}
    }
    second.release();
    read.await.unwrap();
    first.release();
    assert_eq!(e_op.await.unwrap(), AddOutcome::Created);
    let before = refreshes(&mock);
    client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(refreshes(&mock), before);
}

/// The same for the first stage of an unsure write. R1, held, was sent before B's create failed
/// without an answer; B's own refresh succeeds and counts B once. R1 then succeeds with its older
/// snapshot and must not take that back: the next read's refresh settles B, and the read after it
/// sends none.
#[tokio::test]
async fn ovh_late_refresh_does_not_undo_the_first_refresh_of_an_unsure_write() {
    let (mock, client) = setup().await;
    let first = mock.control().hold_refreshes(1);
    let e_op = add_other(&client, "CCC");
    tokio::pin!(e_op);
    tokio::select! {
        _ = &mut e_op => panic!("the operation ended while its refresh was held"),
        () = held(&first, 1) => {}
    }
    mock.faults()
        .push(Fault::on("POST", RECORDS).drop_connection());
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    first.release();
    assert_eq!(e_op.await.unwrap(), AddOutcome::Created);
    let before = refreshes(&mock);
    client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap();
    assert_eq!(refreshes(&mock), before + 1);
    client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(refreshes(&mock), before + 1);
}

/// Two refreshes in flight complete in the reverse order of their sending: the later one, which
/// covers both writes, succeeds first; the earlier one, which covers only the first write,
/// succeeds last and does not take back what the later one covered. Nothing is owed.
#[tokio::test]
async fn ovh_refreshes_completing_out_of_order_keep_the_larger_cover() {
    let (mock, client) = setup().await;
    let first = mock.control().hold_refreshes(1);
    let x = add(&client, "AAA");
    tokio::pin!(x);
    tokio::select! {
        _ = &mut x => panic!("X ended while its refresh was held"),
        () = held(&first, 1) => {}
    }
    let second = mock.control().hold_refreshes(1);
    let y = add_other(&client, "CCC");
    tokio::pin!(y);
    tokio::select! {
        _ = &mut y => panic!("Y ended while its refresh was held"),
        () = held(&second, 1) => {}
    }
    second.release();
    assert_eq!(y.await.unwrap(), AddOutcome::Created);
    first.release();
    assert_eq!(x.await.unwrap(), AddOutcome::Created);
    assert!(settled(&mock));
    let before = refreshes(&mock);
    client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(refreshes(&mock), before);
}

/// The application secret, which is never sent, is still withheld when an answer states it, in
/// `message` or in a `details` value.
#[tokio::test]
async fn ovh_application_secret_in_an_answer_is_redacted() {
    let mut seed = Seed::standard();
    seed.application_secret = CANARY_AS.into();
    seed.consumer_key = CANARY_CK.into();
    let mock = OvhMock::start(seed).await;
    let client = Ovh::new(
        settings(mock.base_url()),
        credentials(CANARY_AS, CANARY_CK),
        &context(),
    )
    .unwrap();
    for body in [
        serde_json::json!({"class": "Client::BadRequest", "message": CANARY_AS}),
        serde_json::json!({
            "class": "Client::BadRequest", "message": "refused",
            "details": {"secret": CANARY_AS, "key": CANARY_CK}
        }),
    ] {
        mock.faults()
            .push(Fault::on("POST", RECORDS).respond(400, body.to_string()));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
        let text = format!("{e} | {e:?}");
        assert!(text.contains(REDACTED), "{text}");
        assert_clean("ovh secret in an answer", &text, &[CANARY_AS, CANARY_CK]);
    }
}

// ---- Authentication ----------------------------------------------------------------------------

/// Every API request carries the application key, the consumer key, a timestamp and a
/// signature the mock checks; `/auth/time` is read once per client, unsigned, and the
/// timestamp follows the provider's clock even when the local clock is far off.
#[tokio::test]
async fn ovh_requests_are_signed_with_the_server_clock() {
    let (mock, client) = setup().await;
    mock.control().set_clock_offset(-7200);
    add(&client, "AAA").await.unwrap();
    remove(&client, "AAA").await.unwrap();
    client.list_zones().await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), TIME), 1);
    let entries = mock.log().entries();
    let time = entries.iter().find(|r| r.path == TIME).unwrap();
    for header in [
        "x-ovh-application",
        "x-ovh-consumer",
        "x-ovh-signature",
        "x-ovh-timestamp",
    ] {
        assert!(time.header(header).is_none(), "{header}");
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for request in entries.iter().filter(|r| r.path != TIME) {
        assert_eq!(request.status, Some(200), "{}", request.path);
        assert_eq!(request.header("x-ovh-application"), Some(AK));
        assert_eq!(request.header("x-ovh-consumer"), Some(CK));
        assert!(
            request
                .header("x-ovh-signature")
                .unwrap()
                .starts_with("$1$")
        );
        let stamp: u64 = request.header("x-ovh-timestamp").unwrap().parse().unwrap();
        assert!(
            now - 7200 - 5 <= stamp && stamp <= now - 7200 + 5,
            "{stamp}"
        );
        assert!(request.header("authorization").is_none());
    }
    assert!(!mock.log().contains(AS));

    // A second client reads the clock again; a failed read is not remembered.
    let other = client_with(&mock, &context());
    mock.faults().push(Fault::on("GET", TIME).status(400));
    let e = other.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    other.list_zones().await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), TIME), 3);
    assert_eq!(mock.log().count(Some("GET"), ZONES), 2);
}

/// A wrong application secret makes every signature wrong, and a wrong consumer key is refused:
/// both are the mock's 403 (`Forbidden`), and nothing is written.
#[tokio::test]
async fn ovh_wrong_keys_are_refused() {
    let mock = OvhMock::start(Seed::standard()).await;
    let ctx = context();
    for (secret, consumer) in [("wrong-secret", CK), (AS, "wrong-consumer")] {
        let client = Ovh::new(
            settings(mock.base_url()),
            credentials(secret, consumer),
            &ctx,
        )
        .unwrap();
        let e = client.check(&[zone()]).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    }
    let mut config = settings(mock.base_url());
    config.application_key = "other-ak".into();
    let client = Ovh::new(config, credentials(AS, CK), &ctx).unwrap();
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    assert!(mock.control().records().is_empty());
}

// ---- Requests and answers ----------------------------------------------------------------------

/// The requests as the sources describe them: the listing filtered by type and relative name
/// (by type only at the apex), one read per identifier, the create with the relative name and
/// without `subDomain` at the apex, the delete by identifier, the refresh without a body.
#[tokio::test]
async fn ovh_request_shapes() {
    let (mock, client) = setup().await;
    add(&client, "v1").await.unwrap();
    let log = mock.log();
    let list = log.matching(Some("GET"), RECORDS).pop().unwrap();
    assert_eq!(list.path, "/1.0/domain/zone/example.org/record");
    assert_eq!(
        list.query.as_deref(),
        Some("fieldType=TXT&subDomain=_acme-challenge")
    );
    let post = log.matching(Some("POST"), RECORDS).pop().unwrap();
    assert_eq!(
        post.body_json().unwrap(),
        serde_json::json!({"fieldType": "TXT", "subDomain": "_acme-challenge", "target": "v1", "ttl": 120})
    );
    assert_eq!(post.header("content-type"), Some("application/json"));
    let refresh = log.matching(Some("POST"), REFRESH).pop().unwrap();
    assert_eq!(refresh.path, "/1.0/domain/zone/example.org/refresh");
    assert!(refresh.body.is_empty());

    client
        .add_txt_value(&zone(), &zone(), &txt("apex"), None)
        .await
        .unwrap();
    let list = mock.log().matching(Some("GET"), RECORDS).pop().unwrap();
    assert_eq!(list.query.as_deref(), Some("fieldType=TXT"));
    let post = mock.log().matching(Some("POST"), RECORDS).pop().unwrap();
    assert_eq!(
        post.body_json().unwrap(),
        serde_json::json!({"fieldType": "TXT", "target": "apex", "ttl": 120})
    );
    assert_eq!(mock.control().txt_values("example.org"), ["\"apex\""]);

    remove(&client, "v1").await.unwrap();
    let delete = mock.log().matching(Some("DELETE"), RECORD).pop().unwrap();
    let id = delete
        .path
        .rsplit('/')
        .next()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert!(
        mock.log()
            .matching(Some("GET"), RECORD)
            .iter()
            .any(|r| r.path.ends_with(&format!("/{id}")))
    );
}

/// An answer may state TXT content quoted or not, the apex as `null` or `""`, and a create
/// answer may lack the identifier: the values read the same, and a repeat neither writes nor
/// removes the wrong record.
#[tokio::test]
async fn ovh_answer_forms_read_the_same() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_create_without_id(true);
    control.set_apex_null(true);
    for quoting in [true, false] {
        control.set_txt_quoting(quoting);
        for owner in [zone(), name()] {
            assert_eq!(
                client
                    .add_txt_value(&zone(), &owner, &txt("AAA"), None)
                    .await
                    .unwrap(),
                AddOutcome::Created
            );
            assert_eq!(
                client
                    .add_txt_value(&zone(), &owner, &txt("AAA"), None)
                    .await
                    .unwrap(),
                AddOutcome::AlreadyPresent
            );
            assert_eq!(
                client
                    .get_rrset(&zone(), &owner, RecordType::TXT)
                    .await
                    .unwrap(),
                Some(
                    RrSet::new(
                        owner.clone(),
                        RecordType::TXT,
                        Some(RrsetTtl::from_secs(120).unwrap()),
                        [rdata(RecordType::TXT, "\"AAA\"")]
                    )
                    .unwrap()
                )
            );
            assert_eq!(
                client
                    .remove_txt_value(&zone(), &owner, &txt("AAA"))
                    .await
                    .unwrap(),
                RemoveOutcome::RrsetDeleted
            );
        }
    }
    assert!(control.records().is_empty());
}

/// A record whose read answers `404` while the listing still holds it is read again after a
/// pause (the provider makes a new record readable after a delay); a record the listing no
/// longer holds is left out of the read.
#[tokio::test]
async fn ovh_listed_record_not_yet_readable_is_read_again() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_read_lag(1);
    add(&client, "AAA").await.unwrap();
    let reads = mock.log().count(Some("GET"), RECORD);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(mock.log().count(Some("GET"), RECORD), reads + 2);

    // Deleted between the listing and the read: left out after one new listing, without a
    // second read.
    control.set_read_lag(0);
    let id = control.records()[0].id;
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("GET", RECORD).run(move || hook.delete_record(id)));
    mock.log().clear();
    assert_eq!(
        client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap(),
        None
    );
    assert_eq!(mock.log().count(Some("GET"), RECORD), 1);
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 2);
}

/// A read of several records is the listing and one request per record, and the requests for
/// the records overlap: at most four are under way at a time, never more. Every record read is
/// held by the mock for a while and counts the record reads that are under way when it is let
/// go. The values come back complete.
#[tokio::test]
async fn ovh_records_of_a_read_are_fetched_four_at_a_time() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let values: Vec<String> = (0..10).map(|i| format!("value-{i:02}")).collect();
    for value in &values {
        control.insert_record(
            "example.org",
            NAME,
            "TXT",
            &format!("\"{value}\""),
            Some(120),
        );
    }
    let most = Arc::new(AtomicUsize::new(0));
    let (log, seen) = (mock.log().clone(), most.clone());
    mock.faults().push(
        Fault::on("GET", RECORD)
            .always()
            .pass()
            .delay(Duration::from_millis(100))
            .run(move || {
                let under_way = log
                    .matching(Some("GET"), RECORD)
                    .iter()
                    .filter(|entry| entry.status.is_none())
                    .count();
                seen.fetch_max(under_way, Ordering::SeqCst);
            }),
    );
    let set = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    let mut read: Vec<String> = set
        .records()
        .iter()
        .map(|data| String::from_utf8(Txt::from_data(data).unwrap().as_bytes().to_vec()).unwrap())
        .collect();
    read.sort();
    assert_eq!(read, values);
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 1);
    assert_eq!(mock.log().count(Some("GET"), RECORD), values.len());
    let at_once = most.swap(0, Ordering::SeqCst);
    assert!(
        at_once <= 4,
        "{at_once} record reads were under way at once"
    );
    assert!(at_once >= 2, "the record reads did not overlap");

    // The whole-zone listing reads its records the same way.
    mock.log().clear();
    let listing = client.list_rrsets(&zone()).await.unwrap();
    let txt_set = listing
        .rrsets
        .iter()
        .find(|set| set.name() == &name() && set.rtype() == RecordType::TXT)
        .unwrap();
    assert_eq!(txt_set.records().len(), values.len());
    let at_once = most.load(Ordering::SeqCst);
    assert!(
        at_once <= 4,
        "{at_once} record reads were under way at once"
    );
    assert!(at_once >= 2, "the record reads did not overlap");
}

/// The read of one record that fails ends the whole read with that error, as when the records
/// were read one after another, and nothing is written.
#[tokio::test]
async fn ovh_a_failed_record_read_fails_the_read() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let ids: Vec<u64> = (0..9)
        .map(|i| {
            control.insert_record(
                "example.org",
                NAME,
                "TXT",
                &format!("\"value-{i}\""),
                Some(120),
            )
        })
        .collect();
    // The seventh record of the listing is refused.
    let refused = format!("/1.0/domain/zone/example.org/record/{}", ids[6]);
    mock.faults()
        .push(Fault::on("GET", &refused).always().respond(
            403,
            r#"{"class":"Client::Forbidden","message":"not granted"}"#,
        ));
    for result in [
        add(&client, "new").await.map(|_| ()),
        remove(&client, "value-0").await.map(|_| ()),
        client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .map(|_| ()),
        client.list_rrsets(&zone()).await.map(|_| ()),
    ] {
        let e = result.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    }
    assert_eq!(writes(&mock), 0);
    assert_eq!(control.records().len(), ids.len());
}

/// Records of one read that answer `404` at the same time share the new listing that tells
/// whether they are still there: four records answered `404` once cost one listing between
/// them, not one each.
#[tokio::test]
async fn ovh_records_answered_404_together_share_one_new_listing() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for value in ["AAA", "BBB", "CCC", "DDD"] {
        control.insert_record(
            "example.org",
            NAME,
            "TXT",
            &format!("\"{value}\""),
            Some(60),
        );
    }
    mock.faults().push(
        Fault::on("GET", RECORD)
            .respond(404, r#"{"message":"not yet"}"#)
            .times(4),
    );
    let read = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records().len(), 4);
    assert_eq!(mock.log().count(Some("GET"), RECORD), 8);
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 2);
}

/// A listed record that stays unreadable ends the read with `Transient` after the bounded
/// attempts, and nothing is written.
#[tokio::test]
async fn ovh_listed_record_that_stays_unreadable_is_transient() {
    let (mock, client) = setup().await;
    mock.control().set_read_lag(10);
    add(&client, "AAA").await.unwrap();
    mock.log().clear();
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    // Four reads, each 404 followed by a listing that still holds the record.
    assert_eq!(mock.log().count(Some("GET"), RECORD), 4);
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 5);
    assert_eq!(writes(&mock), 0);
}

/// Odd listings: a repeated identifier, more records than the client reads one by one, and a
/// record of the filtered read that does not state its name are `Error::Protocol`, and nothing
/// is written after them.
#[tokio::test]
async fn ovh_odd_listings_are_protocol_errors() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let id = control.insert_record("example.org", NAME, "TXT", "\"x\"", Some(120));
    for body in [
        format!("[{id},{id}]"),
        serde_json::json!((1..=1001).collect::<Vec<u64>>()).to_string(),
    ] {
        mock.faults()
            .push(Fault::on("GET", RECORDS).respond(200, body.clone()));
        let e = add(&client, "new").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
    }
    mock.faults().push(Fault::on("GET", RECORD).respond(
        200,
        format!(r#"{{"id":{id},"zone":"example.org","fieldType":"TXT","target":"x","ttl":120}}"#),
    ));
    let e = add(&client, "new").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults().push(Fault::on("GET", RECORD).respond(
        200,
        format!(
            r#"{{"id":{},"subDomain":"_acme-challenge","fieldType":"TXT","target":"x"}}"#,
            id + 1
        ),
    ));
    let e = add(&client, "new").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// The TTL a value is written with: the configured one for a new set, the caller's when given,
/// the set's own when the name has TXT records.
#[tokio::test]
async fn ovh_ttl_policy() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.control().records()[0].ttl, Some(120));
    client
        .add_txt_value(
            &zone(),
            &dn("_acme-challenge.www.example.org"),
            &txt("v"),
            Some(RrsetTtl::from_secs(300).unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(
        mock.control()
            .records_at("_acme-challenge.www.example.org", "TXT")[0]
            .ttl,
        Some(300)
    );
    let mut config = settings(mock.base_url());
    config.ttl = RrsetTtl::from_secs(3600).unwrap();
    let configured = Ovh::new(config, credentials(AS, CK), &context()).unwrap();
    configured
        .add_txt_value(&zone(), &dn("_x.example.org"), &txt("v"), None)
        .await
        .unwrap();
    assert_eq!(
        mock.control().records_at("_x.example.org", "TXT")[0].ttl,
        Some(3600)
    );
    // Joining a set takes the set's TTL.
    configured
        .add_txt_value(&zone(), &name(), &txt("BBB"), None)
        .await
        .unwrap();
    assert_eq!(mock.control().records_at(NAME, "TXT")[1].ttl, Some(120));
    // A record with a TTL of 0 or none is read without a TTL; a value joining it, or a record
    // created by a replacement next to it, takes the same form (`0`, or no `ttl` member), never
    // the configured TTL, so that the rrset does not get two TTLs.
    let control = mock.control();
    for (owner, form) in [
        ("_z.example.org", Some(0)),
        ("_n.example.org", None),
        ("z.example.org", Some(0)),
        ("n.example.org", None),
    ] {
        let rtype = if owner.starts_with('_') { "TXT" } else { "A" };
        let first = if rtype == "TXT" { "\"a\"" } else { "192.0.2.1" };
        control.insert_record("example.org", owner, rtype, first, form);
        let set = client
            .get_rrset(&zone(), &dn(owner), rtype.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(set.ttl(), None, "{owner}");
        mock.log().clear();
        if rtype == "TXT" {
            configured
                .add_txt_value(&zone(), &dn(owner), &txt("b"), None)
                .await
                .unwrap();
        } else {
            configured
                .set_rrset(
                    &zone(),
                    &rr(owner, RecordType::A, None, &["192.0.2.1", "192.0.2.2"]),
                    Expect::Any,
                )
                .await
                .unwrap();
        }
        let post = mock.log().matching(Some("POST"), RECORDS).pop().unwrap();
        assert_eq!(
            post.body_json().unwrap().get("ttl").cloned(),
            form.map(serde_json::Value::from),
            "{owner}"
        );
        assert_eq!(control.records_at(owner, rtype)[1].ttl, form, "{owner}");
    }
}

/// `check` lists the zones with signed requests and reports each as found or not; `list_zones`
/// returns them all.
#[tokio::test]
async fn ovh_check_and_list_zones() {
    let (mock, client) = setup().await;
    mock.control().insert_zone("b.example");
    let report = client
        .check(&[zone(), dn("missing.example"), dn("b.example")])
        .await
        .unwrap();
    assert!(report.credentials_verified);
    let found: Vec<bool> = report.zones.iter().map(|z| z.found).collect();
    assert_eq!(found, [true, false, true]);
    let zones: Vec<String> = client
        .list_zones()
        .await
        .unwrap()
        .into_iter()
        .map(|z| z.name.to_string())
        .collect();
    assert_eq!(zones, ["b.example.", "example.org."]);
    assert_eq!(mock.log().count(Some("GET"), ZONES), 2);
}

/// A `404` is `ZoneNotFound` only when the zone listing confirms it; with the zone listed, the
/// refusal is returned as it is. Nothing is written.
#[tokio::test]
async fn ovh_zone_not_found() {
    let (mock, client) = setup().await;
    let missing = dn("missing.example");
    let e = client
        .add_txt_value(
            &missing,
            &dn("_acme-challenge.missing.example"),
            &txt("v"),
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    let e = client.list_rrsets(&missing).await.unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    // A 404 for a zone that is listed: the refusal as it is.
    mock.faults().push(
        Fault::on("POST", RECORDS)
            .respond(404, r#"{"class":"Client::NotFound","message":"Unknown"}"#),
    );
    let e = add(&client, "v").await.unwrap_err();
    assert!(
        matches!(
            e,
            Error::Rejected {
                status: Some(404),
                ..
            }
        ),
        "{e:?}"
    );
    assert!(mock.control().records().is_empty());
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn ovh_from_json_builds_the_client() {
    let mock = OvhMock::start(Seed::standard()).await;
    let settings = serde_json::json!({
        "application_key": AK, "base_url": mock.base_url(), "ttl": 60
    })
    .to_string();
    let client = AnyProvider::from_json(
        ProviderId::Ovh,
        &settings,
        &SecretString::from(
            serde_json::json!({"application_secret": AS, "consumer_key": CK, "other": 1})
                .to_string(),
        ),
        &context(),
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::Ovh);
    assert_eq!(add(&client, "v").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.control().records()[0].ttl, Some(60));
}

/// The application key and the two secrets are required; the defaults are the EU endpoint and
/// a TTL of 120. Each named endpoint builds a client without a request.
#[test]
fn ovh_minimal_configuration_builds() {
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let credentials = r#"{"application_secret":"s","consumer_key":"c"}"#;
    for endpoint in [None, Some("ovh-eu"), Some("ovh-ca"), Some("ovh-us")] {
        let mut settings = serde_json::json!({"application_key": "k"});
        if let Some(endpoint) = endpoint {
            settings["endpoint"] = endpoint.into();
        }
        let client = Ovh::new(
            serde_json::from_value(settings).unwrap(),
            serde_json::from_str(credentials).unwrap(),
            &ctx,
        )
        .unwrap();
        let text = format!("{client:?}");
        assert!(!text.contains("\"s\"") && !text.contains("\"c\""), "{text}");
    }
    let client = AnyProvider::from_json(
        ProviderId::Ovh,
        r#"{"application_key":"k"}"#,
        &SecretString::from(credentials.to_owned()),
        &ctx,
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::Ovh);
    let config = OvhConfig::new("k".to_owned());
    assert_eq!(config.endpoint, "ovh-eu");
    assert_eq!(config.base_url, None);
    assert_eq!(config.ttl, RrsetTtl::from_secs(120).unwrap());
}

/// Configuration errors name the key, never the value.
#[test]
fn ovh_config_errors_name_no_value() {
    // A context without `loopback_only`, so that the default endpoints are accepted.
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let build = |settings: &str, credentials: &str| {
        AnyProvider::from_json(
            ProviderId::Ovh,
            settings,
            &SecretString::from(credentials.to_owned()),
            &ctx,
        )
    };
    let keys = r#"{"application_secret":"s3cret-value","consumer_key":"c0nsumer-value"}"#;
    for (settings, credentials, key) in [
        (r#"{"application_key":"k","ttl":59}"#, keys, "ttl"),
        (r#"{"application_key":"k","ttl":86401}"#, keys, "ttl"),
        (
            r#"{"application_key":"k","ttl":"provider_default"}"#,
            keys,
            "ttl",
        ),
        (
            r#"{"application_key":"k","endpoint":"kimsufi-eu"}"#,
            keys,
            "endpoint",
        ),
        (
            r#"{"application_key":"k","base_url":"not a url"}"#,
            keys,
            "base_url",
        ),
        (r#"{"application_key":"  "}"#, keys, "application_key"),
        (
            r#"{"application_key":"k"}"#,
            r#"{"application_secret":"","consumer_key":"c0nsumer-value"}"#,
            "application_secret",
        ),
        (
            r#"{"application_key":"k"}"#,
            r#"{"application_secret":"s3cret-value","consumer_key":"c0nsumer\nvalue"}"#,
            "consumer_key",
        ),
        (
            r#"{"application_key":"k"}"#,
            r#"{"consumer_key":"c0nsumer-value"}"#,
            "application_secret",
        ),
        (
            r#"{"application_key":"k"}"#,
            r#"{"application_secret":"s3cret-value","consumer_key":" c0nsumer-value"}"#,
            "consumer_key",
        ),
        (
            r#"{"application_key":"k"}"#,
            r#"{"application_secret":"s3cret-value\t","consumer_key":"c0nsumer-value"}"#,
            "application_secret",
        ),
        (
            r#"{"application_key":"k","read_retry_ms":0}"#,
            keys,
            "read_retry_ms",
        ),
    ] {
        let e = build(settings, credentials).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config, "{settings} {e:?}");
        let text = format!("{e} | {e:?}");
        assert!(text.contains(key), "{settings}: {text}");
        assert!(
            !text.contains("s3cret-value") && !text.contains("c0nsumer"),
            "{text}"
        );
    }
    let e = build("{}", keys).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
}

// ---- Record level ------------------------------------------------------------------------------

/// Every supported type through set, get and list with canonical equality: the apex, an IDN
/// name, a wildcard, a delegation, multi-value sets and a TXT value of a full character-string.
/// What is published equals what is read.
#[tokio::test]
async fn ovh_record_round_trips() {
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
        rr(
            "_25._tcp.mail.example.org",
            RecordType::TLSA,
            None,
            &["3 1 1 0a1b2c3d"],
        ),
        rr("example.org", RecordType::TXT, None, &[&long, "\"v=1\""]),
    ];
    let default_ttl = Some(RrsetTtl::from_secs(120).unwrap());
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
    assert!(settled(&mock));
    assert_eq!(
        stored(&mock, "example.org", "MX"),
        ["10 mail.example.org.", "20 backup.example.net."]
    );
    assert_eq!(
        stored(&mock, "xn--bcher-kva.example.org", "A"),
        ["192.0.2.3"]
    );
    assert!(
        mock.control()
            .records()
            .iter()
            .any(|r| r.sub_domain == "*" && r.field_type == "AAAA")
    );
    // What is published is what was written.
    let published = mock.published();
    let apex_txt = published
        .rrsets
        .iter()
        .find(|c| c.name == "example.org" && c.rtype == "TXT")
        .and_then(|c| c.rrset.clone())
        .unwrap();
    let mut values = apex_txt.values.clone();
    values.sort();
    let mut expected = vec![long.clone(), "\"v=1\"".to_owned()];
    expected.sort();
    assert_eq!(values, expected);
}

/// `Expect::Absent` on an existing set and `Expect::Matches` on a different or missing one are
/// `PreconditionFailed` and write nothing; an expectation that holds lets the write through.
#[tokio::test]
async fn ovh_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record("example.org", www, "A", "192.0.2.1", Some(600));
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
    assert_eq!(writes(&mock), 0);
    assert_eq!(control.records(), original);
    // Each refused operation read the zone and then refreshed it, so that a refusal describes
    // a published state (nothing was staged here).
    assert!(settled(&mock));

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
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
    assert!(settled(&mock));
}

/// A replacement creates the missing values before it deletes the surplus; a TTL change updates
/// the records in place with the target and the name as read; a CNAME is replaced in place.
#[tokio::test]
async fn ovh_replacement_order_and_updates() {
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
    let methods: Vec<String> = mock
        .log()
        .entries()
        .iter()
        .filter(|r| r.method != Method::GET)
        .map(|r| format!("{} {}", r.method, r.path.rsplit('/').next().unwrap_or("")))
        .collect();
    assert_eq!(methods[0], "POST record");
    assert!(methods[1].starts_with("DELETE "));
    assert_eq!(methods[2], "POST refresh");
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.2", "192.0.2.3"]);

    mock.log().clear();
    let retuned = replaced
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(3600).unwrap()));
    client
        .set_rrset(&zone(), &retuned, Expect::Any)
        .await
        .unwrap();
    let puts = mock.log().matching(Some("PUT"), RECORD);
    assert_eq!(puts.len(), 2);
    let mut bodies: Vec<serde_json::Value> = puts.iter().map(|p| p.body_json().unwrap()).collect();
    bodies.sort_by_key(|b| b.to_string());
    assert_eq!(
        bodies,
        [
            serde_json::json!({"subDomain": "www", "target": "192.0.2.2", "ttl": 3600}),
            serde_json::json!({"subDomain": "www", "target": "192.0.2.3", "ttl": 3600}),
        ]
    );
    assert!(
        control
            .records_at(www, "A")
            .iter()
            .all(|r| r.ttl == Some(3600))
    );

    control.insert_record(
        "example.org",
        "example.org",
        "CNAME",
        "old.example.net.",
        None,
    );
    mock.log().clear();
    // An apex CNAME read without a TTL: the update leaves out the name and the TTL.
    let cname = rr(
        "example.org",
        RecordType::CNAME,
        None,
        &["new.example.net."],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &cname, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let puts = mock.log().matching(Some("PUT"), RECORD);
    assert_eq!(puts.len(), 1);
    assert_eq!(
        puts[0].body_json().unwrap(),
        serde_json::json!({"target": "new.example.net."})
    );
    assert_eq!(mock.log().count(Some("POST"), RECORDS), 0);
    assert_eq!(stored(&mock, "example.org", "CNAME"), ["new.example.net."]);
    assert!(settled(&mock));
}

/// The record-level create bodies with each type's `target`, and the listing request without
/// filters.
#[tokio::test]
async fn ovh_record_request_shapes() {
    let (mock, client) = setup().await;
    for (set, body) in [
        (
            rr(
                "example.org",
                RecordType::MX,
                None,
                &["10 mail.example.org."],
            ),
            serde_json::json!({"fieldType": "MX", "target": "10 mail.example.org.", "ttl": 120}),
        ),
        (
            rr(
                "_sip._udp.example.org",
                RecordType::SRV,
                Some(600),
                &["1 2 3 sip.example.org."],
            ),
            serde_json::json!({
                "fieldType": "SRV", "subDomain": "_sip._udp", "target": "1 2 3 sip.example.org.",
                "ttl": 600
            }),
        ),
        (
            rr(
                "example.org",
                RecordType::CAA,
                None,
                &["0 issue \"ca.example.net\""],
            ),
            serde_json::json!({"fieldType": "CAA", "target": "0 issue \"ca.example.net\"", "ttl": 120}),
        ),
    ] {
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap();
        let post = mock.log().matching(Some("POST"), RECORDS).pop().unwrap();
        assert_eq!(post.body_json().unwrap(), body);
    }
    mock.log().clear();
    client.list_rrsets(&zone()).await.unwrap();
    let list = mock.log().matching(Some("GET"), RECORDS).pop().unwrap();
    assert_eq!(list.query, None);
}

/// The listing carries a value it cannot parse as non-canonical data and types outside the
/// record-level list, and reports what the model cannot hold: an unknown type, a name in a form
/// the sources do not describe, two CNAME records at one name.
#[tokio::test]
async fn ovh_listing_reports_skipped_sets() {
    let (mock, client) = setup().await;
    let control = mock.control();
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
        Some(300),
    );
    control.insert_record(
        "example.org",
        "x.example.org",
        "DKIM",
        "v=DKIM1;k=rsa",
        Some(300),
    );
    control.insert_record(
        "example.org",
        "ptr.example.org",
        "PTR",
        "host.example.net.",
        Some(300),
    );
    control.insert_record(
        "example.org",
        "two.example.org",
        "CNAME",
        "a.example.net.",
        Some(300),
    );
    control.insert_record(
        "example.org",
        "two.example.org",
        "CNAME",
        "b.example.net.",
        Some(300),
    );
    control.insert_record("example.org", "bad name", "A", "192.0.2.9", Some(300));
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
    let ptr = get("ptr.example.org", RecordType::PTR).unwrap();
    assert_eq!(ptr.records()[0].as_str(), "host.example.net.");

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
            "DKIM".to_owned(),
            SkipReason::UnknownType,
        ),
    ];
    expected.sort_by_key(|s| format!("{s:?}"));
    assert_eq!(skipped, expected);
    assert_eq!(listing.rrsets.len(), 3);
    // One listing request and one read per record.
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 1);
    assert_eq!(mock.log().count(Some("GET"), RECORD), 8);
}

/// Values the client has no established encoding for are refused before any write.
#[tokio::test]
async fn ovh_values_without_an_encoding_are_refused() {
    let (mock, client) = setup().await;
    for set in [
        rr("example.org", RecordType::MX, None, &["0 ."]),
        rr("t.example.org", RecordType::TXT, None, &["\"two words\""]),
        rr(
            "example.org",
            RecordType::CAA,
            None,
            &["1 issue \"ca.example.net\""],
        ),
        rr(
            "example.org",
            RecordType::CAA,
            None,
            &["0 issue \"ca.example.net; a=1\""],
        ),
    ] {
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
    }
    let e = client
        .set_rrset(
            &zone(),
            &rr("p.example.org", RecordType::PTR, None, &["h.example.net."]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// Record writes that carry no condition are sent once for every failing status; an update
/// answered 404 is `Conflict` when the record is gone, the refusal otherwise.
#[tokio::test]
async fn ovh_record_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let set = rr(www, RecordType::A, None, &["192.0.2.1"]);
    let statuses = || {
        [
            (502, ErrorKind::Transient),
            (429, ErrorKind::RateLimited),
            (401, ErrorKind::Auth),
            (403, ErrorKind::Forbidden),
            (400, ErrorKind::Rejected),
        ]
    };
    for (status, kind) in statuses() {
        mock.log().clear();
        let fault = Fault::on("POST", RECORDS);
        mock.faults().push(if status == 429 {
            fault.rate_limited("1")
        } else {
            fault.status(status)
        });
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{status}: {e:?}");
        assert_eq!(mock.log().count(Some("POST"), RECORDS), 1, "{status}");
        assert!(control.records().is_empty());
    }
    client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
    let retuned = set
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(600).unwrap()));
    for (status, kind) in statuses() {
        mock.log().clear();
        let fault = Fault::on("PUT", RECORD);
        mock.faults().push(if status == 429 {
            fault.rate_limited("1")
        } else {
            fault.status(status)
        });
        let e = client
            .set_rrset(&zone(), &retuned, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{status}: {e:?}");
        assert_eq!(mock.log().count(Some("PUT"), RECORD), 1, "{status}");
    }
    // An update answered 404 for a record that is still there: the refusal.
    mock.faults()
        .push(Fault::on("PUT", RECORD).respond(404, r#"{"message":"nope"}"#));
    let e = client
        .set_rrset(&zone(), &retuned, Expect::Any)
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            Error::Rejected {
                status: Some(404),
                ..
            }
        ),
        "{e:?}"
    );
    // An update answered 404 because the record went away: `Conflict`.
    let id = control.records()[0].id;
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("PUT", RECORD).run(move || hook.delete_record(id)));
    let e = client
        .set_rrset(&zone(), &retuned, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
}

/// A record delete answered 404 reads again: gone is done, found again under a new identifier
/// is `Conflict`.
#[tokio::test]
async fn ovh_record_delete_not_found_reads_again() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record("example.org", www, "A", "192.0.2.1", Some(600));
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("DELETE", RECORD).run(move || hook.recreate_zone("example.org")));
    let e = client
        .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.1"]);
    let id = control.records()[0].id;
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
}

/// A read of more than 1000 records fails, so no write may make a name and type hold more: a
/// `set_rrset` of 1001 records is refused before any request, and so is an add of a TXT value to a
/// name that already holds 1000 TXT records, once its read has found them. Nothing is written,
/// and the set stays readable.
#[tokio::test]
async fn ovh_never_grows_a_set_past_what_it_reads_back() {
    let (mock, client) = setup().await;
    let addresses: Vec<String> = (0..1001)
        .map(|i| format!("10.0.{}.{}", i / 250, i % 250 + 1))
        .collect();
    let texts: Vec<&str> = addresses.iter().map(String::as_str).collect();
    let owner = "big.example.org";
    let err = client
        .set_rrset(
            &zone(),
            &rr(owner, RecordType::A, None, &texts),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    assert!(!err.maybe_applied());
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());

    let control = mock.control();
    for i in 0..1000 {
        control.insert_record("example.org", NAME, "TXT", &format!("\"v{i}\""), Some(60));
    }
    let err = add(&client, "new").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    assert_eq!(writes(&mock), 0);
    // A value the name holds already is found, and a removal still works.
    assert_eq!(
        add(&client, "v7").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(remove(&client, "v7").await.unwrap(), RemoveOutcome::Removed);
    assert_eq!(add(&client, "new").await.unwrap(), AddOutcome::Appended);
}

// ---- SOA (design section 3.10) ------------------------------------------------------------------

/// The fault pattern of the SOA endpoint.
const SOA: &str = "/1.0/domain/zone/*/soa";

/// Requests of the SOA endpoint the mock received: (reads, writes).
fn soa_requests(mock: &OvhMock) -> (usize, usize) {
    (
        mock.log().count(Some("GET"), SOA),
        mock.log().count(Some("PUT"), SOA),
    )
}

/// Sets the SOA of the standard seed's zone, staged and published: primary server
/// `dns1.example.net.`, serial 7, refresh 86400, retry 3600, expire 3600000, minimum 86400, TTL
/// 3600.
fn seed_soa(mock: &OvhMock) {
    mock.control().edit_soa("example.org", |soa| {
        soa.mname = "dns1.example.net.".into();
        soa.rname = "hostmaster.example.org.".into();
        soa.serial = 7;
        soa.refresh = 86_400;
        soa.retry = 3600;
        soa.expire = 3_600_000;
        soa.minimum = 86_400;
        soa.ttl = 3600;
    });
}

/// What `get_soa` reports for [`seed_soa`]: no RETRY, RNAME or TTL (`src/providers/ovh/soa.rs`).
fn seeded_soa() -> SoaFields {
    SoaFields {
        mname: Some(TargetName::parse("dns1.example.net.").unwrap()),
        serial: Some(7),
        refresh: Some(86_400),
        expire: Some(3_600_000),
        minimum: Some(86_400),
        ..SoaFields::default()
    }
}

/// An update naming `field` alone, with a value other than the one in `read`.
fn other_soa_value(field: SoaField, read: &SoaFields, zone: &DomainName, tag: u64) -> SoaFields {
    let plus = |n: Option<u32>| Some(n.unwrap_or(3600).wrapping_add(1));
    let mut update = SoaFields::default();
    match field {
        SoaField::Mname => {
            update.mname = Some(zone.prepend(&format!("ns-zw-{tag:016x}")).unwrap().into());
        }
        SoaField::Serial => update.serial = plus(read.serial),
        SoaField::Refresh => update.refresh = plus(read.refresh),
        SoaField::Expire => update.expire = plus(read.expire),
        SoaField::Minimum => update.minimum = plus(read.minimum),
        SoaField::Retry => update.retry = plus(read.retry),
        SoaField::Rname => update.rname = Some(zone.prepend("hostmaster").unwrap().into()),
        SoaField::Ttl => update.ttl = Some(RrsetTtl::from_secs(3600).unwrap()),
    }
    update
}

/// `read` with the fields `update` names set to its values.
fn with_named(read: &SoaFields, update: &SoaFields) -> SoaFields {
    let mut out = read.clone();
    for field in update.named() {
        match field {
            SoaField::Mname => out.mname = update.mname.clone(),
            SoaField::Rname => out.rname = update.rname.clone(),
            SoaField::Serial => out.serial = update.serial,
            SoaField::Refresh => out.refresh = update.refresh,
            SoaField::Retry => out.retry = update.retry,
            SoaField::Expire => out.expire = update.expire,
            SoaField::Minimum => out.minimum = update.minimum,
            SoaField::Ttl => out.ttl = update.ttl,
        }
    }
    out
}

/// `get_soa` reads the `soa` endpoint once: the primary server (answered without the trailing
/// dot, read as absolute), the serial, REFRESH, EXPIRE and MINIMUM; no RETRY (the API has none),
/// RNAME or TTL. A missing zone is `ZoneNotFound`; an answer without any SOA member is
/// `Protocol`.
#[tokio::test]
async fn ovh_get_soa() {
    let (mock, client) = setup().await;
    seed_soa(&mock);
    assert_eq!(client.get_soa(&zone()).await.unwrap(), seeded_soa());
    assert_eq!(soa_requests(&mock), (1, 0));
    assert_eq!(writes(&mock) + refreshes(&mock), 0);

    let e = client.get_soa(&dn("missing.example")).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");

    mock.faults()
        .push(Fault::on("GET", SOA).respond(200, r#"{"email":"admin@example.org","ttl":3600}"#));
    let e = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

/// Each offered field is changed alone and read back. The `PUT` carries every member as read
/// (`email` and `ttl` included, the server in the spelling read) with the field changed, and the
/// serial only where the update names it; the zone is refreshed before the read after the write
/// and once more at the end, so the change is published. A repeat is `Unchanged` without a
/// write.
#[tokio::test]
async fn ovh_update_soa_fields() {
    let (mock, client) = setup().await;
    seed_soa(&mock);
    let caps = ProviderId::Ovh.meta().capabilities;
    for &field in caps.soa_fields {
        let read = client.get_soa(&zone()).await.unwrap();
        let update = other_soa_value(field, &read, &zone(), 0x5eed);
        mock.log().clear();
        assert_eq!(
            client.update_soa(&zone(), &update).await.unwrap(),
            SetOutcome::Replaced,
            "{field}"
        );
        assert_eq!(soa_requests(&mock), (2, 1), "{field}");
        let order: Vec<String> = mock
            .log()
            .entries()
            .into_iter()
            .filter(|r| r.path != TIME)
            .map(|r| format!("{} {}", r.method, r.path.rsplit('/').next().unwrap()))
            .collect();
        assert_eq!(
            order,
            [
                "GET soa",
                "PUT soa",
                "POST refresh",
                "GET soa",
                "POST refresh"
            ],
            "{field}"
        );
        let body = mock
            .log()
            .matching(Some("PUT"), SOA)
            .remove(0)
            .body_json()
            .unwrap();
        assert_eq!(body["email"], serde_json::json!("hostmaster@example.org"));
        assert_eq!(body["ttl"], serde_json::json!(3600));
        assert_eq!(
            body.get("serial").is_some(),
            field == SoaField::Serial,
            "{field}: {body}"
        );
        // The server in the spelling read: without the trailing dot.
        let server = with_named(&read, &update).mname.unwrap();
        assert_eq!(
            body["server"],
            serde_json::json!(server.as_str().trim_end_matches('.')),
            "{field}"
        );
        let after = client.get_soa(&zone()).await.unwrap();
        assert_eq!(after, with_named(&read, &update), "{field}");
        assert_eq!(
            mock.control().published_soa("example.org"),
            mock.control().soa("example.org"),
            "{field}: published"
        );
        mock.log().clear();
        assert_eq!(
            client.update_soa(&zone(), &update).await.unwrap(),
            SetOutcome::Unchanged,
            "{field}"
        );
        assert_eq!(soa_requests(&mock), (1, 0), "{field}");
    }
    // The members the client does not change are as they were.
    let soa = mock.control().soa("example.org").unwrap();
    assert_eq!(
        (soa.rname.as_str(), soa.retry, soa.ttl),
        ("hostmaster.example.org.", 3600, 3600)
    );
}

/// The mock's `pending` sees an SOA that is stored and not published (so that a stop test that
/// asserts nothing is left unpublished is not blind to the SOA): when the refresh after the `PUT`
/// arrives, the zone is pending with no record changed; after the call it is not.
#[tokio::test]
async fn ovh_update_soa_left_staged_is_pending() {
    let (mock, client) = setup().await;
    seed_soa(&mock);
    assert!(!mock.control().pending("example.org"));
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", REFRESH).run(move || {
        assert!(hook.pending("example.org"));
        assert_ne!(hook.soa("example.org"), hook.published_soa("example.org"));
    }));
    let update = SoaFields {
        refresh: Some(7200),
        ..SoaFields::default()
    };
    assert_eq!(
        client.update_soa(&zone(), &update).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(mock.faults().pending(), 0, "the refresh came");
    assert!(!mock.control().pending("example.org"));
}

/// Refused before any request: RETRY, RNAME and the TTL (not offered), an empty update, the root
/// or a name with an escaped octet as the primary server. After the read and before any write: a
/// serial that does not follow the one read. A refusal of the write is `Rejected` with the
/// provider's class; a failed write is sent once and may have been applied.
#[tokio::test]
async fn ovh_update_soa_refusals() {
    let (mock, client) = setup().await;
    seed_soa(&mock);
    for field in [SoaField::Retry, SoaField::Rname, SoaField::Ttl] {
        let update = other_soa_value(field, &seeded_soa(), &zone(), 1);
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
            mname: Some(TargetName::root()),
            ..SoaFields::default()
        },
        SoaFields {
            mname: Some(TargetName::parse("we\\.ird.example.net.").unwrap()),
            ..SoaFields::default()
        },
    ] {
        let e = client.update_soa(&zone(), &update).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{update:?}: {e:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());

    for serial in [6, 7 + (1 << 31)] {
        mock.log().clear();
        let update = SoaFields {
            serial: Some(serial),
            ..SoaFields::default()
        };
        let e = client.update_soa(&zone(), &update).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{serial}: {e:?}");
        assert_eq!(soa_requests(&mock), (1, 0));
    }

    let update = SoaFields {
        refresh: Some(7200),
        ..SoaFields::default()
    };
    mock.faults().push(Fault::on("PUT", SOA).respond(
        400,
        r#"{"class":"Client::BadRequest","message":"Invalid value for refresh"}"#,
    ));
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(
        e.provider_code().map(|c| c.as_str()),
        Some("Client::BadRequest"),
        "{e:?}"
    );
    mock.log().clear();
    mock.faults()
        .push(Fault::on("PUT", SOA).respond(500, r#"{"class":"Server::InternalServerError"}"#));
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(soa_requests(&mock).1, 1, "a write is sent once");
    assert_eq!(mock.control().soa("example.org").unwrap().refresh, 86_400);
    let e = client
        .update_soa(&dn("missing.example"), &update)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");
}

/// A provider that answers the write with success and keeps another value is found by the read
/// after the write: `Rejected`, `maybe_applied`.
#[tokio::test]
async fn ovh_update_soa_read_back() {
    let (mock, client) = setup().await;
    seed_soa(&mock);
    mock.control().keep_soa_member(Some("refresh"));
    let update = SoaFields {
        refresh: Some(7200),
        ..SoaFields::default()
    };
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(soa_requests(&mock), (2, 1));
    assert_eq!(mock.control().soa("example.org").unwrap().refresh, 86_400);
}

/// The SOA steps of the apex test through `client` at `zone`: the fields
/// read; each field of `soa_fields` changed alone, read back, and repeated as `Unchanged` with
/// one read of the SOA and no write; the fields outside `soa_fields` and an apex NS write refused
/// without a request (`NOT APPLICABLE`). `soa_requests` counts the reads and writes of the SOA
/// endpoint so far, `requests` every request.
// The output of a live run is its record.
/// The steps of the apex test against the mock (`common::apex::twin`), and the restore of the
/// live test after a body that stopped half-way.
#[tokio::test]
async fn ovh_apex_steps_hold_against_the_mock() {
    let (mock, client) = setup().await;
    seed_soa(&mock);
    let log = mock.log().clone();
    common::apex::twin(&client, &zone(), move || log.len()).await;
}

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------
//
// The five live tests of `TESTING_PROVIDERS.md`, section 4. Every write operation of this client
// ends with a refresh of the zone, which publishes whatever else is staged in it: the zone of a
// run holds nothing staged by anyone else (section 10, rule 7: no other writer during a run).

/// The connection check, the zone listing and the record listing; writes nothing
/// (`common::live::read_only`). The record listing costs one request per record of the zone plus
/// one (the API lists identifiers, then each record is read on its own).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_ovh_read_only() {
    common::live::read_only(ProviderId::Ovh).await;
}

/// A zone the account does not hold, an AAAA and an NS set, and A sets with the bounds of the
/// client's TTL range, 60 and 86400 (`common::live::probes`). The upper bound is an assumption of
/// the client (`src/providers/ovh/config.rs`): a create with 86400 that the API refuses is
/// printed (`Rejected`) and does not fail the test; P3 records the API's answer to each TTL.
/// Asks no name server (section 4, rule 7). About 30 requests, under a minute (an estimate: no
/// run exists). Leaves nothing behind.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_ovh_probes() {
    common::live::probes(ProviderId::Ovh).await;
}

/// Adds and removes two plain TXT values at `_zw-live-<16 hex digits>` in the zone
/// `ZONEWRIGHT_LIVE_OVH_ZONE`: `add_txt_value` answers `Created`, `Appended` and
/// `AlreadyPresent`, `remove_txt_value` `Removed`, `NotPresent` and `RrsetDeleted`. The records
/// get the smallest TTL the client accepts, 60 (`TESTING_PROVIDERS.md`, section 5, item 8: the
/// set changes and is removed).
///
/// Requests: the check (the zone, about 2), then per value operation a read (the filtered
/// identifier listing and one request per record), the record `POST` or `DELETE`, and the
/// refresh of the zone; about 30 in all. Name servers: `Dns::Exact` with both values after the
/// adds and `Dns::Exact` with nothing after the removals, each for up to 60 s (the provider's
/// `default_propagation_timeout`). Expected duration: under two minutes (an estimate: no run
/// exists). Leaves nothing behind: the cleanup removes exactly the two values it added, with the
/// value operations, also when the body failed.
///
/// Not applicable: nothing. Not covered: nothing.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_ovh_add_and_remove() {
    const TEST: &str = "add_and_remove";
    let (client, zone) = common::live::client(ProviderId::Ovh);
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
            assert!(report.credentials_verified);
            assert!(report.zones[0].found, "{report:?}");
            // The smallest TTL the client accepts: the set changes and is removed
            // (`TESTING_PROVIDERS.md`, section 5, item 8).
            let ttl = common::live::smallest_ttl(ProviderId::Ovh);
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
                ProviderId::Ovh,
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
            assert_eq!(
                remove(0, RemoveOutcome::NotPresent).await.unwrap(),
                RemoveOutcome::NotPresent
            );
            assert_eq!(
                remove(1, RemoveOutcome::RrsetDeleted).await.unwrap(),
                RemoveOutcome::RrsetDeleted
            );
            common::live::dns(
                ProviderId::Ovh,
                &zone,
                &name,
                RecordType::TXT,
                common::live::Dns::Exact(Vec::new()),
            )
            .await;
        })
    };
    let outcome = common::live::body_ended(TEST, &[&name], body.await);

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
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// A record-level round trip on an A rrset at `zw-live-<16 hex digits>` in the zone
/// `ZONEWRIGHT_LIVE_OVH_ZONE`: a create of two records with TTL 60 (`Expect::Absent`), a read and
/// a listing that hold it equal; a replacement that keeps one record and loses one
/// (`Expect::Matches`, no TTL: the set keeps 60); the same set again, `Unchanged` with no record
/// write (only the read and the closing refresh are sent); a change of the TTL alone to 90 (one
/// `PUT` per record, `target` as read); a delete with `Expect::Matches` and a read that finds
/// nothing.
///
/// Requests: about 40 (each operation reads the identifiers and each record, writes, and
/// refreshes the zone; the listing reads every record of the zone, so its cost grows with the
/// zone). Name servers: `Dns::Exact` after the create, after the replacement and the change of
/// the TTL (one question for the final state of that phase), and `Dns::Exact` with nothing after
/// the delete, each for up to 60 s. TTL 60 is the smallest the client accepts, so that a changed
/// or deleted set is not kept long in a cache. Expected duration: under three minutes (an
/// estimate: no run exists). Leaves nothing behind: the cleanup deletes the A rrset at the
/// generated name, which only this test wrote, also when the body failed.
///
/// Not applicable: nothing. Not covered: nothing.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
// The output of a live run is its record.
#[allow(clippy::print_stderr)]
async fn live_ovh_record_round_trip() {
    const TEST: &str = "record_round_trip";
    let (client, zone) = common::live::client(ProviderId::Ovh);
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
    let first = set(Some(PLAN_TTL), &["192.0.2.1", "192.0.2.2"]);
    let second = set(None, &["192.0.2.2", "192.0.2.3"]);
    let third = set(Some(PLAN_RAISED_TTL), &["192.0.2.2", "192.0.2.3"]);
    common::live::announce(TEST, &[&name]);

    let body = {
        let (client, zone, name) = (client.clone(), zone.clone(), name.clone());
        tokio::spawn(async move {
            let requests = Requests::Live;
            let served = |records: &[RecordData]| {
                common::live::dns(
                    ProviderId::Ovh,
                    &zone,
                    &name,
                    RecordType::A,
                    common::live::Dns::Exact(records.to_vec()),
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
            assert_eq!(read.as_ref(), Some(&first));
            let listing = client.list_rrsets(&zone).await.unwrap();
            assert!(listing.rrsets.contains(&first), "{listing:?}");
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
            let read = client.get_rrset(&zone, &name, RecordType::A).await.unwrap();
            assert_eq!(
                read.as_ref(),
                Some(&second.clone().with_ttl(first.ttl())),
                "the replacement keeps the TTL of the set"
            );
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            assert_eq!(
                client.set_rrset(&zone, &second, Expect::Any).await.unwrap(),
                SetOutcome::Unchanged
            );
            eprintln!(
                "live: {TEST}: the unchanged repeat sent {}",
                requests.sent(mark)
            );
            assert!(
                !requests.wrote(mark),
                "the unchanged repeat wrote: {}",
                requests.sent(mark)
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
    let outcome = body.await;

    // Cleanup: the A rrset at the generated name, which nothing but this test wrote.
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
            ProviderId::Ovh,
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
            eprintln!("live: observe: {name} {rtype}: the name servers were not asked: {e:?}");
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
/// tests run with (120, the client's default, when they have none; `src/providers/ovh/config.rs`).
fn live_setting_ttl() -> RrsetTtl {
    let settings: serde_json::Value =
        serde_json::from_str(&common::live::env("ZONEWRIGHT_LIVE_OVH_SETTINGS")).unwrap();
    let secs = settings.get("ttl").map_or(120, |ttl| {
        u32::try_from(ttl.as_u64().expect("a numeric ttl")).unwrap()
    });
    RrsetTtl::from_secs(secs).unwrap()
}

/// Where the requests of a run are recorded: the live request record (`common::live::log`), or
/// the request log of the mock the twin runs against.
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

    /// Method and status of every request since `mark`, as one line of the run's record; the
    /// refresh of the zone is named as such.
    fn sent(&self, mark: usize) -> String {
        let sent: Vec<String> = self
            .since(mark)
            .into_iter()
            .map(|(method, path, status)| {
                let what = if is_refresh(&path) {
                    format!("{method} refresh")
                } else {
                    method
                };
                match status {
                    Some(status) => format!("{what} {status}"),
                    None => format!("{what} no answer"),
                }
            })
            .collect();
        format!("[{}]", sent.join(", "))
    }

    /// True when a request since `mark` wrote a record: anything but a `GET` and the refresh of
    /// the zone, which publishes what is staged and writes no record of its own.
    fn wrote(&self, mark: usize) -> bool {
        self.since(mark)
            .iter()
            .any(|(method, path, _)| method != "GET" && !is_refresh(path))
    }

    /// True when a refresh of the zone since `mark` was answered with a success.
    fn refreshed(&self, mark: usize) -> bool {
        self.since(mark).iter().any(|(method, path, status)| {
            method == "POST" && is_refresh(path) && status.is_some_and(|s| (200..300).contains(&s))
        })
    }
}

/// The path of `POST /domain/zone/{zone}/refresh` (`src/providers/ovh/api.rs`, `refresh`).
fn is_refresh(path: &str) -> bool {
    path.ends_with("/refresh")
}

/// The smallest TTL the client accepts (`src/providers/ovh/config.rs`, `TTL_MIN`): every set of
/// the live tests that will change is written with it.
const PLAN_TTL: u32 = 60;
/// The TTL the changes of the TTL alone ask for.
const PLAN_RAISED_TTL: u32 = 90;
/// Name-server questions of the assumptions that may fail before the rest are not asked: each
/// failed one waits for the whole propagation timeout (`TESTING_PROVIDERS.md`, section 5, item
/// 10).
const DNS_FAILURES: usize = 2;

/// What a run of the assumptions writes, built once for the run and for its cleanup.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    base: DomainName,
    tag: String,
    /// The name the targets inside the zone point at; it has an A set.
    host: DomainName,
    txt_name: DomainName,
    /// The name of the value operations of item 8, and their values.
    value_name: DomainName,
    txt_values: Vec<Txt>,
    sets: Vec<RrSet>,
    /// The experiment of item 11, under a label of its own.
    experiment: [RrSet; 2],
    /// The name every refusal of item 7 is tried at; never written, so not in the cleanup.
    refused_name: DomainName,
    race_name: DomainName,
    /// The set written without a TTL, and the TTL it must get (the `ttl` of the settings).
    ttl_setting: DomainName,
    setting_ttl: RrsetTtl,
}

impl Plan {
    fn new(zone: &DomainName, prefix: &str, setting_ttl: RrsetTtl) -> Plan {
        let tag = format!("{:016x}", common::live::random_u64());
        let base = zone.prepend(&format!("{prefix}-{tag}")).unwrap();
        assert_ne!(&base, zone);
        // `prepend` takes one label, and some of the names below have two.
        let owner = |labels: &str| {
            labels
                .rsplit('.')
                .fold(base.clone(), |name, label| name.prepend(label).unwrap())
        };
        let set = |name: DomainName, rtype: RecordType, texts: &[String]| {
            RrSet::new(
                name,
                rtype,
                Some(RrsetTtl::from_secs(PLAN_TTL).unwrap()),
                texts.iter().map(|t| rdata(rtype, t)),
            )
            .unwrap()
        };
        let host = owner("host");
        let experiment_base = zone
            .prepend(&format!("{prefix}-{:016x}", common::live::random_u64()))
            .unwrap();
        assert_ne!(experiment_base, base);
        let experiment = [
            set(
                experiment_base.prepend("asked-first").unwrap(),
                RecordType::A,
                &["192.0.2.30".to_owned()],
            ),
            set(
                experiment_base.prepend("*").unwrap(),
                RecordType::A,
                &["192.0.2.31".to_owned()],
            ),
        ];
        // The TXT classes the client writes: plain values only (`txt_plain_only`), so a plain
        // one, one with `;` and `=`, and one of exactly 255 octets. The others are refusals.
        let txt_values = [
            txt(&format!("zw-live-{tag}-a")),
            txt(&format!("v=DKIM1;k=rsa;p={tag}")),
            txt(&"z".repeat(255)),
        ];
        let txt_name = owner("txt");
        let tlsa = |usage: &str, digit: char| format!("{usage} {}", digit.to_string().repeat(64));
        let sets: Vec<RrSet> = vec![
            // The address of the name the targets inside the zone point at; written first.
            set(
                host.clone(),
                RecordType::A,
                &["192.0.2.1".to_owned(), "192.0.2.2".to_owned()],
            ),
            // A name of which `host` is a suffix: a read of either finds only its own set,
            // whatever the `subDomain` pattern matches.
            set(owner("in.host"), RecordType::A, &["192.0.2.5".to_owned()]),
            set(owner("*"), RecordType::A, &["192.0.2.20".to_owned()]),
            set(
                owner("v6"),
                RecordType::AAAA,
                &["2001:db8::10".to_owned(), "2001:db8::11".to_owned()],
            ),
            // The label itself.
            set(
                base.clone(),
                RecordType::CAA,
                &[
                    "0 issue \"letsencrypt.org\"".to_owned(),
                    "0 issuewild \"ca.example.net\"".to_owned(),
                ],
            ),
            set(
                owner("caa-iodef"),
                RecordType::CAA,
                &["0 iodef \"mailto:security@example.net\"".to_owned()],
            ),
            set(
                owner("caa-critical"),
                RecordType::CAA,
                &["128 issue \"ca.example.net\"".to_owned()],
            ),
            set(
                owner("alias"),
                RecordType::CNAME,
                &["target.example.net.".to_owned()],
            ),
            set(owner("alias-in"), RecordType::CNAME, &[host.to_string()]),
            set(owner("alias-apex"), RecordType::CNAME, &[zone.to_string()]),
            // `mx` is a prefix of `mx-apex`.
            set(
                owner("mx"),
                RecordType::MX,
                &[format!("10 {host}"), "20 mx.example.net.".to_owned()],
            ),
            set(owner("mx-apex"), RecordType::MX, &[format!("10 {zone}")]),
            set(
                owner("sub"),
                RecordType::NS,
                &[host.to_string(), "ns.zw-live.example.net.".to_owned()],
            ),
            set(owner("sub-apex"), RecordType::NS, &[zone.to_string()]),
            set(
                owner("_svc._tcp"),
                RecordType::SRV,
                &[
                    format!("10 20 5060 {host}"),
                    "20 0 5061 sip.example.net.".to_owned(),
                ],
            ),
            set(
                owner("_apex._tcp"),
                RecordType::SRV,
                &[format!("10 20 5060 {zone}")],
            ),
            set(
                owner("_25._tcp"),
                RecordType::TLSA,
                &[tlsa("3 1 1", 'a'), tlsa("2 0 1", 'b')],
            ),
            RrSet::new(
                txt_name.clone(),
                RecordType::TXT,
                Some(RrsetTtl::from_secs(PLAN_TTL).unwrap()),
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
            refused_name: owner("refused"),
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

    /// Every (name, type) the run may write: the cleanup list. The refusals of item 7 are not in
    /// it: the client writes none of them.
    fn created(&self) -> Vec<(DomainName, RecordType)> {
        let mut created: Vec<(DomainName, RecordType)> = self
            .sets
            .iter()
            .map(|s| (s.name().clone(), s.rtype()))
            .collect();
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

/// One question to the name servers for the exact set `expected` at `name` and `rtype`, as
/// section 5 of `TESTING_PROVIDERS.md` asks it: an NS set below the zone is a delegation and is
/// not asked (NOT APPLICABLE); after [`DNS_FAILURES`] failed waits nothing more is asked (NOT
/// ASKED); without the name servers (the twin) the question is printed as not asked. False only
/// when a wait was made and failed; `failures` counts those.
// The output of a run is its record.
#[allow(clippy::print_stderr)]
async fn ask(
    dns: bool,
    failures: &mut usize,
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    expected: Vec<RecordData>,
) -> bool {
    if rtype == RecordType::NS && name != zone {
        eprintln!(
            "live: dns: NOT APPLICABLE for {name} {rtype}: a delegation is answered with a \
             referral; it is read through the API only"
        );
        return true;
    }
    if !dns {
        eprintln!("live: dns: NOT ASKED for {name} {rtype} (run without the name servers)");
        return true;
    }
    if *failures >= DNS_FAILURES {
        eprintln!("live: dns: NOT ASKED for {name} {rtype}: two waits of this test failed");
        return true;
    }
    let ok = live_served(zone, name, rtype, expected).await;
    if !ok {
        *failures += 1;
    }
    ok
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
/// `live_ovh_assumptions` against the live API and by `ovh_assumptions_steps_hold_against_the_mock`
/// against the mock. Returns what did not hold. `dns` asks the zone's name servers; without it
/// every question is printed as not asked. The documentation of the live test says what each
/// item does.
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
        txt_values,
        sets,
        experiment,
        refused_name,
        race_name,
        ttl_setting,
        setting_ttl,
    } = plan;
    let capabilities = ProviderId::Ovh.meta().capabilities;
    let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
        panic!("the client's record types are not a list");
    };
    let timeout = ProviderId::Ovh
        .meta()
        .default_propagation_timeout
        .unwrap_or(Duration::from_secs(300));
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
    eprintln!(
        "live: {TEST}: the zone's SOA: {:?} (the record API lists no SOA, so the client offers \
         none)",
        soa.as_ref().map_err(Error::kind)
    );
    note(
        matches!(&soa, Err(e) if e.kind() == ErrorKind::UnsupportedRecordType),
        format!("a read of the zone's SOA is not refused as an unsupported type: {soa:?}"),
    );
    // The apex form of `subDomain` (`null` or `""`, an assumption of `api.rs`, `owner`): a
    // record the API states for the apex in another form is not read as the zone's.
    let mark = requests.mark();
    let apex_ns = client.get_rrset(&zone, &zone, RecordType::NS).await;
    eprintln!(
        "live: {TEST}: the zone's NS rrset reads as {apex_ns:?}, sent {}",
        requests.sent(mark)
    );
    match &apex_ns {
        Ok(Some(apex_ns)) => {
            note(
                apex_ns.records().iter().all(RecordData::is_canonical),
                "the zone's NS rrset holds non-canonical data".to_owned(),
            );
            // An observation (section 5, item 5): one round of questions.
            observe(
                dns,
                &zone,
                &zone,
                RecordType::NS,
                apex_ns.records().to_vec(),
                Duration::from_secs(5),
            )
            .await;
        }
        Ok(None) => eprintln!(
            "live: {TEST}: NOT COVERED: the apex form of subDomain through a read of the apex: \
             the API lists no NS record at the zone's apex (the listing of item 3 still shows \
             every owner name it could not read)"
        ),
        Err(e) => {
            note(false, format!("the zone's NS rrset cannot be read: {e:?}"));
        }
    }

    // 2. Every set: created, read back equal and canonical, unchanged on a repeat.
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a set with the provider's default TTL: the client offers \
         none (provider_default_ttl Absent; it writes a TTL on every record)"
    );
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
        // The repeat writes no record; its closing refresh finds nothing staged and must
        // succeed (an assumption of `api.rs`, `refresh`).
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let repeat = client.set_rrset(&zone, set, Expect::Any).await;
        eprintln!(
            "live: {TEST}: repeat {name} {rtype}: {repeat:?}, sent {}",
            requests.sent(mark)
        );
        note(
            matches!(repeat, Ok(SetOutcome::Unchanged))
                && !requests.wrote(mark)
                && requests.refreshed(mark),
            format!(
                "a repeat of {name} {rtype} is not unchanged with a successful refresh and no \
                 record write: {repeat:?}, sent {}",
                requests.sent(mark)
            ),
        );
    }

    // 3. The listing of the zone.
    let mark = requests.mark();
    let listing = client.list_rrsets(&zone).await;
    eprintln!(
        "live: {TEST}: the listing: {:?}, sent {} requests",
        listing
            .as_ref()
            .map(|l| (l.rrsets.len(), l.skipped.len()))
            .map_err(ToString::to_string),
        requests.since(mark).len()
    );
    match &listing {
        Ok(listing) => {
            for skipped in &listing.skipped {
                eprintln!(
                    "live: {TEST}: the listing skipped {} {}: {:?}",
                    skipped.name, skipped.type_name, skipped.reason
                );
            }
            // An owner name the client cannot read (an apex stated otherwise than `null` or
            // `""`, a name with a trailing dot or `@`) is skipped with `UnsupportedName`.
            note(
                !listing
                    .skipped
                    .iter()
                    .any(|s| s.reason == SkipReason::UnsupportedName),
                "the listing holds an owner name the client cannot read".to_owned(),
            );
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
                let found = below
                    .iter()
                    .find(|listed| listed.name() == set.name() && listed.rtype() == set.rtype());
                note(
                    found.is_some_and(|listed| {
                        listed.same_records(set)
                            && (set.ttl().is_none() || listed.ttl() == set.ttl())
                    }),
                    format!(
                        "{} {} is not in the listing as written: {found:?}",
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

    // 4. The name servers serve exactly each set: a refresh sent after the answer to a record
    // write publishes that write (an assumption of `client.rs`).
    for set in &written {
        let (name, rtype) = (set.name(), set.rtype());
        let ok = ask(
            dns,
            &mut dns_failures,
            &zone,
            name,
            rtype,
            set.records().to_vec(),
        )
        .await;
        note(
            ok,
            format!("the name servers do not serve {name} {rtype} as written"),
        );
    }

    // 5. Replacements that keep the TTL, each read back and asked at the name servers. The sets
    // as they are now are in `written`, and a replacement that held takes the place of its set.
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
        // One member kept, one lost.
        moved(
            "host",
            RecordType::A,
            &["192.0.2.2".to_owned(), "192.0.2.3".to_owned()],
        ),
        moved(
            "v6",
            RecordType::AAAA,
            &["2001:db8::11".to_owned(), "2001:db8::12".to_owned()],
        ),
        // One value changes.
        moved(
            "",
            RecordType::CAA,
            &[
                "0 issue \"letsencrypt.org\"".to_owned(),
                "0 issuewild \"ca2.example.net\"".to_owned(),
            ],
        ),
        // A target change: outside the zone to inside it.
        moved("alias", RecordType::CNAME, &[host.to_string()]),
        // A priority-only change.
        moved(
            "mx",
            RecordType::MX,
            &[format!("30 {host}"), "20 mx.example.net.".to_owned()],
        ),
        // A delegation: one name server kept, one lost (read through the API only).
        moved(
            "sub",
            RecordType::NS,
            &[host.to_string(), "ns2.zw-live.example.net.".to_owned()],
        ),
        // A port-only change.
        moved(
            "_svc._tcp",
            RecordType::SRV,
            &[
                format!("10 20 5062 {host}"),
                "20 0 5061 sip.example.net.".to_owned(),
            ],
        ),
        // One member kept, one changed.
        moved(
            "_25._tcp",
            RecordType::TLSA,
            &[
                format!("3 1 1 {}", "a".repeat(64)),
                format!("3 1 1 {}", "c".repeat(64)),
            ],
        ),
        // One TXT value changes, the others stay.
        RrSet::new(
            txt_name.clone(),
            RecordType::TXT,
            None,
            [txt(&format!("zw-live-{tag}-b"))]
                .iter()
                .chain(txt_values.iter().skip(1))
                .map(|v| v.to_data().unwrap()),
        )
        .unwrap(),
    ] {
        let (name, rtype) = (after.name(), after.rtype());
        let Some(position) = written
            .iter()
            .position(|w| w.name() == name && w.rtype() == rtype)
        else {
            eprintln!(
                "live: {TEST}: NOT ASKED: the replacement of {name} {rtype}: its create failed"
            );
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
            *slot = after.clone().with_ttl(secs(TTL));
        }
        let ok = ask(
            dns,
            &mut dns_failures,
            &zone,
            name,
            rtype,
            after.records().to_vec(),
        )
        .await;
        note(
            ok,
            format!("the name servers do not serve {name} {rtype} as replaced"),
        );
    }

    // 6. A change of the TTL alone, on one set of every writable type: one `PUT` per record
    // with `target` as read and the new `ttl`.
    let mut retuned_types = Vec::new();
    for (what, rtype) in [
        ("host", RecordType::A),
        ("v6", RecordType::AAAA),
        ("", RecordType::CAA),
        ("alias", RecordType::CNAME),
        ("mx", RecordType::MX),
        ("sub", RecordType::NS),
        ("_svc._tcp", RecordType::SRV),
        ("_25._tcp", RecordType::TLSA),
        ("txt", RecordType::TXT),
    ] {
        let wanted = find(what, rtype);
        let name = wanted.name();
        let Some(retuned) = written
            .iter()
            .find(|w| w.name() == name && w.rtype() == rtype)
            .map(|w| w.clone().with_ttl(secs(RAISED_TTL)))
        else {
            eprintln!(
                "live: {TEST}: NOT ASKED: the TTL change of {name} {rtype}: its create failed"
            );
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
        if !ok {
            continue;
        }
        retuned_types.push(rtype);
        if let Some(slot) = written
            .iter_mut()
            .find(|w| w.name() == name && w.rtype() == rtype)
        {
            *slot = retuned.clone();
        }
        let ok = ask(
            dns,
            &mut dns_failures,
            &zone,
            name,
            rtype,
            retuned.records().to_vec(),
        )
        .await;
        note(
            ok,
            format!("the name servers do not serve {name} {rtype} after the TTL change"),
        );
    }
    for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
        note(
            retuned_types.contains(rtype),
            format!("no TTL change of a set of type {rtype} held"),
        );
    }
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a change from the provider's default TTL to a number and \
         back: the client offers no provider default"
    );

    // 7. What the client refuses before any write. `set_rrset` reads the set first and closes
    // with a refresh, which writes no record; `add_txt_value` refuses before any request.
    {
        eprintln!(
            "live: {TEST}: NOT APPLICABLE: a type the client reads but does not write: there is \
             none (read_only_types is empty)"
        );
        let refused = |what: &str, outcome: &Result<SetOutcome, Error>| {
            matches!(outcome, Err(e) if matches!(
                e.kind(),
                ErrorKind::InvalidInput | ErrorKind::UnsupportedRecordType | ErrorKind::NameOutsideZone
            )) || {
                eprintln!("live: {TEST}: {what} was answered {outcome:?}");
                false
            }
        };
        let refused_add = |what: &str, outcome: &Result<AddOutcome, Error>| {
            matches!(outcome, Err(e) if matches!(
                e.kind(),
                ErrorKind::InvalidInput | ErrorKind::NameOutsideZone
            )) || {
                eprintln!("live: {TEST}: {what} was answered {outcome:?}");
                false
            }
        };
        // The TXT classes the client does not write (`txt_plain_only`).
        let odd_values = [
            ("a space", txt(&format!("zw-live {tag} two words"))),
            ("a double quote", txt(&format!("zw-live-{tag}-say-\"hi\""))),
            (
                "double quotes around it",
                txt(&format!("\"zw-live-{tag}-in-quotes\"")),
            ),
            ("a backslash", txt(&format!("zw-live-{tag}-back\\slash"))),
            ("text outside ASCII", txt(&format!("zw-live-{tag}-café"))),
            ("256 octets", txt(&"y".repeat(256))),
            ("no character", Txt::new(Vec::new()).unwrap()),
            (
                "a control character",
                txt(&format!("zw-live-{tag}-line\nfeed")),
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
            note(
                refused(what, &outcome) && !requests.wrote(mark),
                format!("a TXT value with {what} was not refused before a write"),
            );
            let mark = requests.mark();
            let outcome = client
                .add_txt_value(&zone, &refused_name, value, None)
                .await;
            eprintln!(
                "live: {TEST}: a TXT value with {what} through add_txt_value: {:?}, sent {}",
                outcome.as_ref().map_err(Error::kind),
                requests.sent(mark)
            );
            note(
                refused_add(what, &outcome) && requests.since(mark).is_empty(),
                format!("a TXT value with {what} was not refused by add_txt_value"),
            );
        }
        // Values the client has no established encoding for (`records.rs`, "Writing").
        let below = |label: &str| refused_name.prepend(label).unwrap();
        let mut cases: Vec<(String, RrSet)> = [
            (RecordType::MX, "0 ."),
            (RecordType::SRV, "0 0 0 ."),
            (RecordType::SRV, "1 0 5060 ."),
            (RecordType::CNAME, "a\\.b.example.net."),
            (RecordType::CAA, "1 issue \"ca.example.net\""),
            (RecordType::CAA, "0 issuemail \"ca.example.net\""),
            (RecordType::CAA, "0 issue \"\""),
            (RecordType::CAA, "0 issue \"ca.example.net; account=12345\""),
            // A type the client does not write.
            (RecordType::PTR, "host.example.net."),
        ]
        .into_iter()
        .map(|(rtype, text)| {
            (
                format!("{rtype} {text:?}"),
                RrSet::new(below("value"), rtype, None, [rdata(rtype, text)]).unwrap(),
            )
        })
        .collect();
        // The TTL bounds of the client (`config.rs`): 60 to 86400.
        for secs in [59, 86_401] {
            cases.push((
                format!("an A set with TTL {secs}"),
                RrSet::new(
                    below("ttl"),
                    RecordType::A,
                    Some(RrsetTtl::from_secs(secs).unwrap()),
                    [rdata(RecordType::A, "192.0.2.50")],
                )
                .unwrap(),
            ));
        }
        // More records than the client reads back (`api.rs`, `MAX_RECORDS`, 1000).
        cases.push((
            "an AAAA set of 1001 records".to_owned(),
            RrSet::new(
                below("many"),
                RecordType::AAAA,
                Some(RrsetTtl::from_secs(TTL).unwrap()),
                (1..=1001_u32).map(|i| rdata(RecordType::AAAA, &format!("2001:db8::{i:x}"))),
            )
            .unwrap(),
        ));
        // A name outside the zone.
        let outside = dn(&format!("zw-live-{tag}.example.net"));
        cases.push((
            format!("an A set at {outside}"),
            RrSet::new(
                outside.clone(),
                RecordType::A,
                None,
                [rdata(RecordType::A, "192.0.2.50")],
            )
            .unwrap(),
        ));
        for (what, set) in &cases {
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            let outcome = client.set_rrset(&zone, set, Expect::Any).await;
            eprintln!(
                "live: {TEST}: {what} through set_rrset: {:?}, sent {}",
                outcome.as_ref().map_err(Error::kind),
                requests.sent(mark)
            );
            note(
                refused(what, &outcome) && !requests.wrote(mark),
                format!("{what} was not refused before a write"),
            );
        }
        // The same rules through `add_txt_value`: a TTL out of bounds, a name outside the zone.
        let plain = txt(&format!("zw-live-{tag}-refused"));
        for (what, name, ttl) in [
            ("a TXT value with TTL 59", refused_name.clone(), secs(59)),
            (
                "a TXT value with TTL 86401",
                refused_name.clone(),
                secs(86_401),
            ),
            ("a TXT value outside the zone", outside, None),
        ] {
            let mark = requests.mark();
            let outcome = client.add_txt_value(&zone, &name, &plain, ttl).await;
            eprintln!(
                "live: {TEST}: {what} through add_txt_value: {:?}, sent {}",
                outcome.as_ref().map_err(Error::kind),
                requests.sent(mark)
            );
            note(
                refused_add(what, &outcome) && requests.since(mark).is_empty(),
                format!("{what} was not refused by add_txt_value"),
            );
        }
    }

    // 8. TXT value operations. First at a name of their own: the values added one by one, an add
    // repeated at once (no listing lag), read back, served, removed one by one.
    {
        let mut added_all = true;
        for (index, value) in txt_values.iter().enumerate() {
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
                || client.add_txt_value(&zone, &value_name, value, secs(TTL)),
            )
            .await;
            eprintln!("live: {TEST}: add value {index} at {value_name}: {added:?}");
            added_all &= note(
                matches!(&added, Ok(outcome) if *outcome == expected),
                format!("add value {index} at {value_name}: {added:?}"),
            );
        }
        if let Some(first) = txt_values.first() {
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            let again = client
                .add_txt_value(&zone, &value_name, first, secs(TTL))
                .await;
            eprintln!(
                "live: {TEST}: the first value added again at once: {again:?}, sent {}",
                requests.sent(mark)
            );
            note(
                matches!(again, Ok(AddOutcome::AlreadyPresent)) && !requests.wrote(mark),
                format!("an add repeated at once is not AlreadyPresent: {again:?}"),
            );
        }
        let data: Vec<RecordData> = txt_values.iter().map(|v| v.to_data().unwrap()).collect();
        let read = client.get_rrset(&zone, &value_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: the values at {value_name} read {read:?}");
        note(
            matches!(&read, Ok(Some(read)) if read.records().len() == data.len()
                && data.iter().all(|d| read.contains(d))
                && read.ttl() == secs(TTL)),
            format!("the values at {value_name} do not read back as added: {read:?}"),
        );
        if added_all {
            let ok = ask(
                dns,
                &mut dns_failures,
                &zone,
                &value_name,
                RecordType::TXT,
                data,
            )
            .await;
            note(
                ok,
                format!("the name servers do not serve the values at {value_name}"),
            );
        } else {
            eprintln!("live: dns: NOT ASKED for {value_name} TXT: an add failed");
        }
        let mut removed_all = true;
        for (index, value) in txt_values.iter().enumerate() {
            let expected = if index + 1 == txt_values.len() {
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
        let gone = note(
            matches!(read, Ok(None)),
            format!("after the removals {value_name} TXT reads {read:?}"),
        );
        if added_all && removed_all && gone {
            let ok = ask(
                dns,
                &mut dns_failures,
                &zone,
                &value_name,
                RecordType::TXT,
                Vec::new(),
            )
            .await;
            note(
                ok,
                format!("the name servers still serve values at {value_name}"),
            );
        }
    }

    // A value operation on the set the record level wrote, as item 5 left it.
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
        // The value takes the TTL of the set it joins.
        note(
            matches!(&read, Ok(Some(read)) if read.records().len() == txt_set.records().len() + 1
                && read.contains(&joined.to_data().unwrap())
                && txt_set.records().iter().all(|r| read.contains(r))
                && read.ttl() == txt_set.ttl()),
            "the TXT set does not hold its values and the added one with its TTL".to_owned(),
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
        let ok = note(
            matches!(&read, Ok(Some(read)) if read.same_records(&txt_set)),
            format!("after the removal the TXT set reads {read:?}"),
        );
        if ok {
            let ok = ask(
                dns,
                &mut dns_failures,
                &zone,
                &txt_name,
                RecordType::TXT,
                txt_set.records().to_vec(),
            )
            .await;
            note(
                ok,
                format!("the name servers do not serve {txt_name} TXT after the value operations"),
            );
        }
    }

    // One value added by two clients that share no lock: what does the API answer to a create
    // of a record that exists already, and what do the name servers serve?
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
        "live: {TEST}: one value added at {race_name} TXT by two clients at once: {a:?} and \
         {b:?}, sent {}",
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
    if raced {
        let ok = ask(
            dns,
            &mut dns_failures,
            &zone,
            &race_name,
            RecordType::TXT,
            vec![race_value.to_data().unwrap()],
        )
        .await;
        note(
            ok,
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
        .filter(|(method, _, _)| method == "DELETE")
        .count();
    eprintln!(
        "live: {TEST}: the value removed from {race_name} TXT: {removed:?}, sent {}; the API \
         held {deletes} record(s) with it",
        requests.sent(mark)
    );
    note(
        !raced || matches!(removed, Ok(RemoveOutcome::RrsetDeleted)),
        format!("the value added by two clients was not removed: {removed:?}"),
    );
    let read = client.get_rrset(&zone, &race_name, RecordType::TXT).await;
    let gone = note(
        matches!(read, Ok(None)),
        format!("after the removal {race_name} TXT reads {read:?}"),
    );
    if raced && gone {
        let ok = ask(
            dns,
            &mut dns_failures,
            &zone,
            &race_name,
            RecordType::TXT,
            Vec::new(),
        )
        .await;
        note(
            ok,
            format!("the name servers still serve the value at {race_name}"),
        );
    }

    // 11, first half. The experiment: `asked-first` is asked for before it exists, then it and a
    // wildcard next to it are created; they are observed after the waits of item 9.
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
    let mut experiment_created = true;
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
        experiment_created &= note(
            matches!(outcome, Ok(SetOutcome::Created)),
            format!("experiment: create {} A: {outcome:?}", set.name()),
        );
    }

    // 9. Deletes, and a read at once after each.
    let mut deleted: Vec<&RrSet> = Vec::new();
    for set in &written {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        let ok = if rtype == RecordType::TXT {
            // Two clients that do not share a lock: both read the records, both delete them,
            // and the slower one may be answered `404`, which its new read confirms.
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
                "live: {TEST}: two deletes of {name} {rtype} at once: {a:?} and {b:?}, sent {}",
                requests.sent(mark)
            );
            let done = |o: &Result<DeleteOutcome, Error>| {
                matches!(o, Ok(DeleteOutcome::Deleted | DeleteOutcome::NotPresent))
            };
            note(
                done(&a)
                    && done(&b)
                    && (matches!(a, Ok(DeleteOutcome::Deleted))
                        || matches!(b, Ok(DeleteOutcome::Deleted))),
                format!("two deletes of {name} {rtype} at once: {a:?} and {b:?}"),
            )
        } else {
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
            deleted.push(set);
        } else {
            eprintln!("live: dns: NOT ASKED for the absence of {name} {rtype}: its delete failed");
        }
    }
    // The set written without a TTL is asked for last: the TTL of the settings is longer than
    // the others'.
    let (slow, quick): (Vec<&RrSet>, Vec<&RrSet>) = deleted
        .into_iter()
        .partition(|set| set.name() == &ttl_setting);
    for set in quick.into_iter().chain(slow) {
        let (name, rtype) = (set.name(), set.rtype());
        let ok = ask(dns, &mut dns_failures, &zone, name, rtype, Vec::new()).await;
        note(
            ok,
            format!("the name servers still serve {name} {rtype} after its delete"),
        );
    }

    // 11, second half: only what the API answers can fail the test here.
    if experiment_created {
        eprintln!(
            "live: {TEST}: experiment: {} A, asked for before it existed",
            asked_first.name()
        );
        observe(
            dns,
            &zone,
            asked_first.name(),
            RecordType::A,
            asked_first.records().to_vec(),
            timeout,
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
            timeout,
        )
        .await;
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
            matches!(
                outcome,
                Ok(DeleteOutcome::Deleted | DeleteOutcome::NotPresent)
            ),
            format!("experiment: delete {} A: {outcome:?}", set.name()),
        );
    }
    eprintln!(
        "live: {TEST}: {} requests in all",
        requests.since(start).len()
    );
    failed
}

/// Exercises what the client assumes and the provider's documentation does not show (the
/// assumptions marked in `src/providers/ovh/`), in the zone `ZONEWRIGHT_LIVE_OVH_ZONE` under one
/// generated label `<ZONEWRIGHT_LIVE_OVH_PREFIX>-<16 hex digits>`; it writes nothing at the zone
/// itself. Every item prints what it met (`live: assumptions: ...`), an item that does not meet
/// what the client assumes is recorded as `FAILED` and the run goes on, and the test fails at its
/// end with the list. The items are [`assumptions_steps`], which
/// `ovh_assumptions_steps_hold_against_the_mock` runs against the mock. A write whose outcome is
/// unknown is settled by a read (`common::live::settle`).
///
/// Every set that changes is written with TTL 60, the smallest the client accepts; the changes
/// of the TTL alone raise it to 90. The one set written without a TTL takes the `ttl` of the
/// settings (120, the client's default, when they have none); it never changes and is asked for
/// last after the deletes. Every write operation ends with a refresh of the zone, which
/// publishes whatever else is staged in it: the zone holds nothing staged by anyone else.
///
/// 1. The zone itself, read only: the SOA through `get_rrset` is `UnsupportedRecordType` (the
///    record API lists none; the SOA has an endpoint of its own the client does not use); the NS
///    rrset at the apex, read with the listing filtered by type only (the apex form of
///    `subDomain`, `null` or `""`, an assumption of `api.rs`, `owner`), canonical, and, as an
///    observation, one round of questions to the name servers.
/// 2. One rrset or more of every writable type (A, AAAA, CAA, CNAME, MX, NS, SRV, TLSA, TXT),
///    created with `Expect::Absent`, read back equal and canonical with the TTL written, and
///    `Unchanged` when set again, with no record write and a successful refresh of a zone with
///    nothing staged (an assumption of `api.rs`, `refresh`):
///    - names: the label itself (CAA), a name below it, a wildcard, `_svc._tcp` and `_25._tcp`,
///      `in.host` next to `host` (a suffix) and `mx` next to `mx-apex` (a prefix); each read
///      finds only its own set, which shows that the `fieldType` and `subDomain` patterns never
///      leave out a record whose name and type equal them (an assumption of `api.rs`,
///      `record_ids`);
///    - two members in every A, AAAA, CAA, MX, NS, SRV, TLSA and TXT set that takes several;
///    - CNAME, MX, NS and SRV targets outside the zone, inside it (`host`, which has an A set)
///      and the zone itself; they read back equal, which shows that the API never states a host
///      name in `target` relative to the zone (an assumption of `records.rs`);
///    - CAA with the tags `issue`, `issuewild` and `iodef` and the flags 0 and 128;
///    - TXT: the classes the client writes, all plain (`txt_plain_only`): a plain value, one
///      with `;` and `=`, one of exactly 255 octets;
///    - TTL: 60 on every set but an A set written without one, which reads back with the `ttl`
///      of the settings.
/// 3. `list_rrsets` holds every set under the same name and type with the same records (the TTL
///    compared for the sets written with one), nothing else under the label, and no record whose
///    owner name the client cannot read (`UnsupportedName`: an apex stated in another form than
///    `null` or `""`).
/// 4. Every authoritative name server serves exactly each set (`Dns::Exact`), the wildcard asked
///    by its own name: a refresh sent after the answer to a record write publishes that write (an
///    assumption of `client.rs`). The NS sets below the zone are delegations, read through the
///    API only (NOT APPLICABLE at the name servers).
/// 5. Replacements that keep the TTL, read back and asked at the name servers: an A, an AAAA and
///    an NS set that keep one member and lose one, a TLSA set in which one member changes, a CAA
///    value, a CNAME target (outside the zone to inside it), an MX priority alone, an SRV port
///    alone, and one TXT value.
/// 6. A change of the TTL alone, to 90, on one set of every writable type: one `PUT` per record
///    with `target` as read; each reads back with the new TTL and every value as before, and is
///    asked at the name servers (the NS set through the API only). A change from the provider's
///    default TTL and back is NOT APPLICABLE: the client offers none.
/// 7. Refusals before any write (the error `InvalidInput`, `UnsupportedRecordType` or
///    `NameOutsideZone`, and no record write in the request record; `set_rrset` reads first and
///    closes with a refresh, which writes no record): every TXT class the client does not write
///    (a space, a double quote, double quotes around the value, a backslash, text outside ASCII,
///    256 octets, no character, a control character), through `set_rrset` and through
///    `add_txt_value` (before any request); a null MX, an SRV "no service" and an SRV with the root
///    target and a port, a CNAME target with a backslash escape, CAA with the flags 1, the tag
///    `issuemail`, an empty value and a value with parameters; PTR, a type the client does not
///    write; the TTLs 59 and 86401; an AAAA set of 1001 records (the client reads back at most
///    1000); a name outside the zone; and through `add_txt_value` the TTLs 59 and 86401 and a
///    name outside the zone. A type the client reads but does not write is NOT APPLICABLE: there
///    is none.
/// 8. TXT value operations: the three values added one by one at a name of their own with TTL 60
///    (`Created`, `Appended`), an add repeated at once (`AlreadyPresent` with no record write: the listing
///    shows a record created a moment before), read back with that TTL, served,
///    removed one by one (`Removed`, `RrsetDeleted`) and asked for their absence; a value that
///    joins the TXT set the record level wrote and leaves it, the others staying, the set's TTL
///    kept and the set served as before; then two clients of different contexts add one value at
///    one name at once, printing what each was answered and how many records the removal
///    deleted, and the value is asked at the name servers, removed and asked for its absence.
/// 9. Deletes: the TXT set by two clients of different contexts at once (one may be answered
///    `404`, which its new read confirms), every other set by one client with `Expect::Matches`;
///    a read at once afterwards finds nothing; then every set whose delete succeeded is asked for
///    its absence at the name servers.
/// 10. The assumptions marked in `src/providers/ovh/` are checks of the items above (the apex
///     form of `subDomain`, items 1 and 3; the filter patterns, item 2; host names never relative,
///     item 2; a refresh with nothing staged, item 2; a refresh publishes the write before it,
///     items 4 to 9), or NOT COVERED below.
/// 11. Last, an experiment that only prints and cannot fail the test, under a second generated
///     label: the name servers are asked for an A set at `asked-first` before it exists (for
///     10 s); then it and a wildcard next to it are created before the deletes of item 9, and
///     after the waits of item 9 each is observed for up to 60 s, with the time every server
///     took printed (`live: observe: ...`). Both are then deleted; their removal is not asked.
///
/// Not applicable: the zone's SOA (the record API lists none); a set with the provider's default
/// TTL, and a change to it and back (the client offers no provider default); a type read but not
/// written (there is none); a refused commit and its rollback (the API has no rollback, and a
/// refresh publishes everything staged); questions about NS sets below the zone (delegations).
///
/// Not covered, and why:
///
/// - that the record endpoints read the staged state (`client.rs`, `mod.rs`): every write of the
///   client is refreshed at once, so a run cannot see a change that is stored and not published;
///   a probe with plain requests (a create without the refresh, then a read) would show it;
/// - a refresh the provider refuses, and a zone with changes staged by someone else: the client
///   cannot tell that a zone has staged changes and no input makes a refresh fail;
/// - the TTL upper bound 86400 (`config.rs`), an assumption: written and read back by
///   `live_ovh_probes`, and P3 records the API's answer around it; it is not written here,
///   because every set of this test changes or is deleted and is written with the smallest TTL;
/// - a `PUT` without `ttl` leaving the TTL as it is (`api.rs`, `RecordUpdate`), the meaning of a
///   `ttl` of `0` or `null` (`api.rs`, `stated_ttl`), and the TTL served for a record created
///   without `ttl` next to such records (`records.rs`, `Unstated`): the client sends those forms
///   only for records another writer created without a TTL;
/// - whether the name servers serve records of the types SPF, DKIM and DMARC as TXT
///   (`records.rs`): the client writes none of those types;
/// - the raw `target` and `subDomain` text of the API's answers, a `404` to an update or a
///   delete, a record listed and not yet readable, the rate limit and the listing's size bound:
///   a run of the client cannot show them (probes P2, P4, P5 and P6).
///
/// At its end the test prints the number of requests it sent. Requests: about 700 (an estimate:
/// each operation reads the identifiers and each record of the set, writes, and refreshes; the
/// listing reads every record of the zone). Name servers: about 60 questions, each for up to
/// 60 s, the default propagation timeout; the experiment adds up to 130 s. Expected duration: 10
/// to 20 minutes (an estimate: no run exists). Leaves nothing behind: everything it created is
/// deleted afterwards by name and type, also when an item failed; it touches nothing else.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_ovh_assumptions() {
    const TEST: &str = "assumptions";
    let id = ProviderId::Ovh;
    let (client, zone) = common::live::client(id);
    // A second client with a context, and so with name locks, of its own.
    let (other, _) = common::live::client(id);
    let prefix = common::live::env("ZONEWRIGHT_LIVE_OVH_PREFIX");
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

    // Cleanup: every name and type the test may have written, all below its own random labels.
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

/// Under the mock `common::live::settle` does not settle an unknown outcome by a read: a mock
/// with no injected fault answers every request, so a write that ends in an error with
/// `maybe_applied` is a defect of the client, and the twin must fail on it. (A client whose every
/// write ended in such an error, though the mock applied it, once passed the twin: the read
/// found the write applied.)
#[tokio::test]
async fn settle_returns_an_unknown_outcome_under_the_mock() {
    let mock = OvhMock::start(Seed::standard()).await;
    let client = AnyProvider::from_json(
        ProviderId::Ovh,
        &serde_json::json!({ "application_key": AK, "base_url": mock.base_url() }).to_string(),
        &SecretString::from(
            serde_json::json!({ "application_secret": AS, "consumer_key": CK }).to_string(),
        ),
        &context(),
    )
    .unwrap();
    let zone = zone();
    let set = RrSet::new(
        dn("settle.example.org"),
        RecordType::A,
        None,
        [RecordData::parse(RecordType::A, "192.0.2.1").unwrap()],
    )
    .unwrap();
    // The write is applied, so a read would find it as written.
    client.set_rrset(&zone, &set, Expect::Absent).await.unwrap();
    let outcome = common::live::settle_set(
        "settle",
        "create",
        &client,
        &zone,
        &set,
        SetOutcome::Created,
        || async { Err::<SetOutcome, _>(Error::transient("an answer lost on the way")) },
    )
    .await;
    assert!(
        matches!(&outcome, Err(e) if e.kind() == ErrorKind::Transient && e.maybe_applied()),
        "{outcome:?}"
    );
    client
        .delete_rrset(&zone, set.name(), RecordType::A, Expect::Any)
        .await
        .unwrap();
}

/// The twin of `live_ovh_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2): the same
/// items against the mock, without the name servers, on a zone with an NS set at its apex (as
/// another writer would have it). Every item holds, and after the cleanup no record is left
/// under the labels, staged or published.
#[tokio::test]
async fn ovh_assumptions_steps_hold_against_the_mock() {
    let mock = OvhMock::start(Seed::standard()).await;
    for target in ["dns10.ovh.test.", "ns10.ovh.test."] {
        mock.control()
            .insert_record("example.org", "", "NS", target, Some(86_400));
    }
    let build = || {
        Arc::new(
            AnyProvider::from_json(
                ProviderId::Ovh,
                &serde_json::json!({
                    "application_key": AK,
                    "base_url": mock.base_url(),
                    "read_retry_ms": 1,
                })
                .to_string(),
                &SecretString::from(
                    serde_json::json!({ "application_secret": AS, "consumer_key": CK }).to_string(),
                ),
                // A context each, as two processes would have: the clients share no name
                // locks, so the items of two clients at once race as in the live run.
                &context(),
            )
            .unwrap(),
        )
    };
    let client = build();
    let plan = Plan::new(&zone(), "zwlive", RrsetTtl::from_secs(120).unwrap());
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
    let under = |records: Vec<zonewright_mock::ovh::Record>| -> Vec<zonewright_mock::ovh::Record> {
        records
            .into_iter()
            .filter(|r| {
                let owner = if r.sub_domain.is_empty() {
                    r.zone.clone()
                } else {
                    format!("{}.{}", r.sub_domain, r.zone)
                };
                labels.iter().any(|label| dn(&owner).is_within(label))
            })
            .collect()
    };
    let left = under(mock.control().records());
    assert!(left.is_empty(), "staged: {left:?}");
    let left = under(mock.control().published_records());
    assert!(left.is_empty(), "published: {left:?}");
    assert!(!mock.control().pending("example.org"));
}

/// The apex test in the throwaway zone the maintainer names in `ZONEWRIGHT_LIVE_OVH_APEX_ZONE`
/// (`common::live::apex`): refused when it equals, contains or lies within the zone of the series,
/// or when the public DNS delegates it; the steps of `common::apex::apex_steps`; everything they
/// changed put back afterwards, also when the body failed. The SOA fields MNAME (`server`), the
/// serial, REFRESH, EXPIRE and MINIMUM (`nxDomainTtl`); RETRY, RNAME, the TTL and the apex NS rrset
/// are refused before any request (NOT APPLICABLE). OVHcloud has no throwaway zone (a zone is an
/// order with a payment method, its deletion needs a token sent by e-mail), so the test runs only
/// in a zone the maintainer gives for it; every write ends with a refresh of the zone, which
/// publishes whatever else is staged in it. No run exists: about 40 requests, under a minute (an
/// estimate). NOT COVERED: the SOA as the name servers serve it.
///
/// After a rate refusal nothing more is sent, the cleanup included (`TESTING_PROVIDERS.md`, section
/// 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_ovh_apex() {
    common::live::apex(ProviderId::Ovh).await;
}
