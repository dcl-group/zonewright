//! Tests of the Gandi client (`gandi`) against its mock (`zonewright_mock::gandi`). No network;
//! the fixtures are synthetic.
#![cfg(feature = "gandi")]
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
use std::time::Duration;

use secrecy::SecretString;
use serde_json::{Value, json};
use zonewright::providers::gandi::{Gandi, GandiConfig, GandiCredentials};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome,
    SkipReason, Txt,
};
use zonewright_mock::axum;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::echo::{EchoServer, Echoed, Render};
use zonewright_mock::gandi::{DEFAULT_NAME_SERVERS, GandiMock, Paging, PatchReading, Seed};
use zonewright_mock::{Fault, MockServer};

use common::echo::{CANARY_KEY, CANARY_TOKEN, LogCapture, REDACTED, assert_clean, dialects};
use common::live::Dns;
use common::{context, dn};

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

assert_not_impl!(Gandi: std::fmt::Display, serde::Serialize);
assert_not_impl!(GandiCredentials: std::fmt::Display, serde::Serialize);

// ---- Fixtures ----------------------------------------------------------------------------------

/// The token of the standard seed.
const TOKEN: &str = "test-only-token";

/// The zone of the standard seed.
const ZONE: &str = "example.org";

/// The owner name most tests write to, and its name relative to the zone.
const NAME: &str = "_acme-challenge.example.org";
const RR: &str = "_acme-challenge";

/// The owner name the record-level tests write to, and its name relative to the zone.
const REC: &str = "rec.example.org";
const REC_RR: &str = "rec";

/// Fault patterns of the mock's paths.
const DOMAINS: &str = "/v5/livedns/domains";
const DOMAIN: &str = "/v5/livedns/domains/*";
const RECORDS: &str = "/v5/livedns/domains/*/records";
const TXT_RRSET: &str = "/v5/livedns/domains/*/records/*/TXT";
const A_RRSET: &str = "/v5/livedns/domains/*/records/*/A";
const ANY_RRSET: &str = "/v5/livedns/domains/*/records/*/*";

fn zone() -> DomainName {
    dn(ZONE)
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// `value` in double quotes: how the client writes a TXT value.
fn q(value: &str) -> String {
    format!("\"{value}\"")
}

fn client_at(base_url: String, token: &str, ctx: &Context) -> Gandi {
    let mut config = GandiConfig::default();
    config.base_url = base_url;
    Gandi::new(
        config,
        GandiCredentials::new(SecretString::from(token.to_owned())),
        ctx,
    )
    .unwrap()
}

fn client_with(mock: &GandiMock, token: &str, ctx: &Context) -> Gandi {
    client_at(mock.base_url(), token, ctx)
}

async fn setup() -> (GandiMock, Gandi) {
    let mock = GandiMock::start(Seed::standard()).await;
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
fn writes(mock: &MockServer) -> usize {
    let log = mock.log();
    ["POST", "PUT", "PATCH", "DELETE"]
        .iter()
        .map(|method| log.count(Some(method), ANY_RRSET))
        .sum()
}

fn rd(rtype: RecordType, text: &str) -> RecordData {
    RecordData::parse(rtype, text).unwrap()
}

/// An rrset of canonical texts.
fn rrset(name: &str, rtype: RecordType, ttl: Option<u32>, texts: &[&str]) -> RrSet {
    RrSet::new(
        dn(name),
        rtype,
        ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
        texts.iter().map(|t| rd(rtype, t)),
    )
    .unwrap()
}

/// The TXT values the mock holds at [`NAME`].
fn txt_values(mock: &GandiMock) -> Vec<String> {
    mock.control().values(ZONE, RR, "TXT")
}

/// The JSON body of the last request of `method` to `path`.
fn last_body(mock: &GandiMock, method: &str, path: &str) -> Value {
    mock.log()
        .matching(Some(method), path)
        .pop()
        .unwrap()
        .body_json()
        .unwrap()
}

// ---- Secrets (design section 12.2) -------------------------------------------------------------

/// What the echo's rrset read answers: no rrset, an rrset with a foreign value, or one with the
/// value `v1`.
#[derive(Clone, Copy, Debug)]
enum Existing {
    Nothing,
    Foreign,
    Ours,
}

fn ok(body: Value) -> axum::response::Response {
    (StatusCode::OK, axum::Json(body)).into_response()
}

/// Which requests the echo answers like the API; the others are the echo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answered {
    /// None: the probe of `check` is the echo.
    Nothing,
    /// The domain listing (the probe): the domain read is the echo.
    Probe,
    /// The domain listing, the domain and the rrset reads: the request of the operation is the
    /// echo.
    Reads,
}

/// A renderer that answers like the API what `answered` says, and every other request with
/// `errors`.
fn answering(errors: Render, existing: Existing, answered: Answered) -> Render {
    Arc::new(move |e: &Echoed| {
        if answered == Answered::Nothing || e.method != Method::GET {
            return errors(e);
        }
        let segments: Vec<&str> = e.path.trim_start_matches('/').split('/').collect();
        if answered == Answered::Probe && segments.len() != 3 {
            return errors(e);
        }
        match segments.as_slice() {
            ["v5", "livedns", "domains"] => ok(json!([{ "fqdn": ZONE }])),
            ["v5", "livedns", "domains", _] => ok(json!({ "fqdn": ZONE })),
            ["v5", "livedns", "domains", _, "records", _, rtype] => {
                let value = match existing {
                    Existing::Nothing => {
                        return (
                            StatusCode::NOT_FOUND,
                            axum::Json(json!({"code": 404, "message": "not found"})),
                        )
                            .into_response();
                    }
                    Existing::Foreign => q("foreign"),
                    Existing::Ours => q("v1"),
                };
                ok(json!({
                    "rrset_name": RR, "rrset_type": rtype, "rrset_ttl": 300,
                    "rrset_values": [value]
                }))
            }
            _ => errors(e),
        }
    })
}

/// An operation against the echo.
#[derive(Clone, Copy, Debug)]
enum Op {
    Add,
    Remove,
    List,
    Set,
    Delete,
}

/// `check` and the operation against an echo that quotes every request back: no canary in any
/// error, `ZoneCheck::detail` or `Debug`, and the operation's error shows the redaction.
async fn echo_round(label: &str, client: &Gandi, op: Op) {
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
    let ours = rrset(NAME, RecordType::TXT, None, &["\"v1\""]);
    let result = match op {
        Op::Add => add(client, "v1").await.map(|o| format!("{o:?}")),
        Op::Remove => remove(client, "v1").await.map(|o| format!("{o:?}")),
        Op::List => client.list_rrsets(&zone()).await.map(|l| format!("{l:?}")),
        Op::Set => client
            .set_rrset(&zone(), &ours, Expect::Any)
            .await
            .map(|o| format!("{o:?}")),
        Op::Delete => client
            .delete_rrset(&zone(), &name(), RecordType::TXT, Expect::Any)
            .await
            .map(|o| format!("{o:?}")),
    };
    let text = match result {
        Ok(outcome) => panic!("{label}: the echo accepted the operation: {outcome}"),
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

/// `check` and every kind of request against an echo, for every dialect: the probe, the domain
/// read, the listing, the create, the value-level change (add and remove), the replacement and
/// the delete. Reads are not given a 5xx: the transport repeats them, which would add seconds per
/// dialect without coverage. A create is not given a `409`: the documented answer to a create of
/// an existing rrset becomes a constant `Conflict`.
#[tokio::test]
async fn gandi_secret_echo() {
    let ctx = context();
    let echo = EchoServer::start(200).await;
    let client = || client_at(echo.url("/v5/livedns"), CANARY_TOKEN, &ctx);
    for dialect in dialects() {
        for status in [400, 401, 403] {
            let label = format!("{} {:?} {status} probe", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status).render_under(
                "/v5/livedns",
                answering(dialect.render.clone(), Existing::Nothing, Answered::Nothing),
            ));
            echo_round(&label, &client(), Op::Add).await;
            assert!(
                echo.log().count(Some("GET"), DOMAINS) > 0,
                "{label}: the probe did not reach the echo"
            );
        }
        for status in [400, 401, 403, 422] {
            let label = format!("{} {:?} {status} domain", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status).render_under(
                "/v5/livedns",
                answering(dialect.render.clone(), Existing::Nothing, Answered::Probe),
            ));
            let client = client();
            let e = client.check(&[zone()]).await.unwrap_err();
            let text = format!("{e} | {e:?} | {client:?}");
            assert!(text.contains(REDACTED), "{label}: {text}");
            assert_clean(&label, &text, &[CANARY_TOKEN]);
            assert_eq!(echo.log().count(Some("GET"), DOMAIN), 1, "{label}");
        }
        for (existing, op, method, path, statuses) in [
            (
                Existing::Nothing,
                Op::Add,
                "POST",
                TXT_RRSET,
                [400, 401, 403, 422, 500].as_slice(),
            ),
            (
                Existing::Foreign,
                Op::Add,
                "PATCH",
                TXT_RRSET,
                [400, 401, 403, 409, 422, 500].as_slice(),
            ),
            (
                Existing::Ours,
                Op::Remove,
                "PATCH",
                TXT_RRSET,
                [400, 401, 403, 409, 422, 500].as_slice(),
            ),
            (
                Existing::Nothing,
                Op::List,
                "GET",
                RECORDS,
                [400, 401, 403, 422].as_slice(),
            ),
            (
                Existing::Nothing,
                Op::Set,
                "POST",
                TXT_RRSET,
                [400, 401, 403, 422, 500].as_slice(),
            ),
            (
                Existing::Foreign,
                Op::Set,
                "PUT",
                TXT_RRSET,
                [400, 401, 403, 409, 422, 500].as_slice(),
            ),
            (
                Existing::Foreign,
                Op::Delete,
                "DELETE",
                TXT_RRSET,
                [400, 401, 403, 409, 422, 500].as_slice(),
            ),
        ] {
            for &status in statuses {
                let label = format!(
                    "{} {:?} {status} {op:?} {existing:?}",
                    dialect.name, dialect.spelling
                );
                echo.reset(dialect.echo(status).render_under(
                    "/v5/livedns",
                    answering(dialect.render.clone(), existing, Answered::Reads),
                ));
                echo_round(&label, &client(), op).await;
                assert_eq!(
                    echo.log().count(Some(method), path),
                    1,
                    "{label}: the request did not reach the echo exactly once"
                );
            }
        }
    }
}

/// A `TRACE` capture over successes, a 401, a 500 and a wrong token: the transport's events are
/// there, and no canary is.
#[tokio::test(flavor = "current_thread")]
async fn gandi_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.tokens = vec![CANARY_TOKEN.into()];
    let mock = GandiMock::start(seed).await;
    let client = client_with(&mock, CANARY_TOKEN, &context());
    let mut texts = Vec::new();

    client.check(&[zone()]).await.unwrap();
    add(&client, "v1").await.unwrap();
    add(&client, "v2").await.unwrap();
    remove(&client, "v1").await.unwrap();
    let set = rrset(REC, RecordType::A, Some(300), &["192.0.2.1"]);
    client
        .set_rrset(&zone(), &set, Expect::Absent)
        .await
        .unwrap();
    client.list_rrsets(&zone()).await.unwrap();
    client.list_zones().await.unwrap();
    client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap();

    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).always().status(401));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?}"));
    mock.faults().clear();

    mock.faults()
        .push(Fault::on("PATCH", TXT_RRSET).status(500));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    // An unknown bearer token is a 403 (the reference: "In case the bearer token has expired,
    // does not have enought permission or does not exists").
    let wrong = client_with(&mock, CANARY_KEY, &context());
    let e = wrong.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    texts.push(format!("{e} | {e:?} | {wrong:?} | {client:?}"));

    let entries = capture.entries();
    assert!(
        entries.iter().any(|e| e.target == "zonewright::http"),
        "the capture holds no transport event"
    );
    texts.push(capture.text());
    for text in &texts {
        assert_clean("gandi logs and errors", text, &[CANARY_TOKEN, CANARY_KEY]);
    }
}

/// The token travels in `Authorization: Bearer <token>`, and only there: never in a path or a
/// query.
#[tokio::test]
async fn gandi_token_is_sent_as_bearer() {
    let (mock, client) = setup().await;
    client.check(&[zone()]).await.unwrap();
    add(&client, "v1").await.unwrap();
    add(&client, "v2").await.unwrap();
    let entries = mock.log().entries();
    assert!(!entries.is_empty());
    for entry in entries {
        assert_eq!(
            entry.header("authorization"),
            Some("Bearer test-only-token"),
            "{entry:?}"
        );
        assert!(!entry.path.contains(TOKEN));
        assert!(!entry.query.as_deref().unwrap_or("").contains(TOKEN));
    }
}

/// A refusal carries the `code` of the documented error body (`cause`, `code`, `message`,
/// `object`); its kind does not change.
#[tokio::test]
async fn gandi_refusal_carries_the_provider_code() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", TXT_RRSET).respond(
        400,
        r#"{"cause":"Bad Request","code":400,"message":"invalid value","object":"HTTPBadRequest"}"#,
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("400"));
    assert!(e.to_string().contains("invalid value"), "{e}");

    add(&client, "AAA").await.unwrap();
    mock.faults().push(
        Fault::on("PATCH", TXT_RRSET).respond(422, r#"{"code":4221,"message":"not accepted"}"#),
    );
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("4221"));

    // A body without a code gives none.
    mock.faults()
        .push(Fault::on("PATCH", TXT_RRSET).respond(400, r#"{"message":"no code"}"#));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.provider_code(), None);
}

/// A code that echoes the token is not carried, and the token appears nowhere in the error. The
/// token is a number here, so it fits the code's alphabet and only the scrubber keeps it out.
#[tokio::test]
async fn gandi_provider_code_never_carries_a_credential() {
    let token = "731948265013";
    let mut seed = Seed::standard();
    seed.tokens = vec![token.into()];
    let mock = GandiMock::start(seed).await;
    let client = client_with(&mock, token, &context());
    let body = format!(r#"{{"code":{token},"message":"m"}}"#);
    mock.faults()
        .push(Fault::on("POST", TXT_RRSET).respond(400, body.clone()));
    let created = add(&client, "AAA").await.unwrap_err();
    add(&client, "AAA").await.unwrap();
    mock.faults()
        .push(Fault::on("PATCH", TXT_RRSET).respond(422, body));
    let patched = add(&client, "BBB").await.unwrap_err();
    for e in [created, patched] {
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
        assert_eq!(e.provider_code(), None);
        let text = format!("{e} | {e:?}");
        assert!(!text.contains(token), "{text}");
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request, by every mutating operation: another
/// zone, a name that merely ends with the zone's text, the zone's text inside another name, and
/// a sibling zone.
#[tokio::test]
async fn gandi_name_outside_zone_sends_nothing() {
    let (mock, client) = setup().await;
    let value = txt("v1");
    for (zone, name) in [
        ("example.org", "example.net"),
        ("example.org", "badexample.org"),
        ("example.org", "example.org.evil.net"),
        ("a.example.org", "b.example.org"),
    ] {
        let (zone, name) = (dn(zone), dn(name));
        let set = RrSet::new(
            name.clone(),
            RecordType::TXT,
            None,
            [value.to_data().unwrap()],
        )
        .unwrap();
        let errors = [
            client
                .add_txt_value(&zone, &name, &value, None)
                .await
                .unwrap_err(),
            client
                .remove_txt_value(&zone, &name, &value)
                .await
                .unwrap_err(),
            client
                .set_rrset(&zone, &set, Expect::Any)
                .await
                .unwrap_err(),
            client
                .delete_rrset(&zone, &name, RecordType::TXT, Expect::Any)
                .await
                .unwrap_err(),
        ];
        for e in errors {
            assert!(matches!(e, Error::NameOutsideZone { .. }), "{e:?}");
        }
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

/// A value the capabilities do not accept, a TTL outside 300 to 2592000 and a type outside the
/// record types are refused before any request.
#[tokio::test]
async fn gandi_invalid_input_sends_nothing() {
    let (mock, client) = setup().await;
    let long = "x".repeat(256);
    for value in [
        "quo\"te",
        "back\\slash",
        "",
        "tab\there",
        "caf\u{e9}",
        long.as_str(),
    ] {
        let e = add(&client, value).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value}: {e:?}");
        let e = remove(&client, value).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value}: {e:?}");
    }
    for ttl in [
        Some(RrsetTtl::ProviderDefault),
        RrsetTtl::from_secs(299).ok(),
        RrsetTtl::from_secs(2_592_001).ok(),
    ] {
        let e = client
            .add_txt_value(&zone(), &name(), &txt("v1"), ttl)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{ttl:?}: {e:?}");
    }
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, Some(60), &["192.0.2.1"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    for rtype in [RecordType::CAA, RecordType::SOA, RecordType::TLSA] {
        let e = client
            .get_rrset(&zone(), &dn(REC), rtype)
            .await
            .unwrap_err();
        assert!(
            matches!(e, Error::UnsupportedRecordType { .. }),
            "{rtype}: {e:?}"
        );
    }
    // The NS set at the apex is written only under `Expect::Matches` (since 0.5, design
    // section 3.4).
    let e = client
        .set_rrset(
            &zone(),
            &rrset(ZONE, RecordType::NS, None, &["ns1.example.net."]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

/// `Created`, `Appended` for a second value (the apex and the wildcard of one certificate share
/// a name), then `AlreadyPresent` without a write.
#[tokio::test]
async fn gandi_add_is_idempotent() {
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
    assert_eq!(txt_values(&mock), [q("AAA"), q("BBB")]);
}

/// Removing an absent value next to foreign ones writes nothing; adding and removing our value
/// sends only our value and leaves the foreign values (one quoted, one bare, one the client does
/// not read) and the TTL as they were. A single foreign value is never a reason to delete the
/// rrset.
#[tokio::test]
async fn gandi_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let foreign = [
        "\"foreign value\"",
        "bare-foreign",
        "\"esc\\\"aped\"",
        "two words",
    ];
    control.insert_rrset(ZONE, RR, "TXT", Some(600), &foreign);
    let original = control.rrset(ZONE, RR, "TXT").unwrap();

    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 0);
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    assert_eq!(
        last_body(&mock, "PATCH", TXT_RRSET),
        json!({ "add_rrset_values": [q("ours")], "rrset_ttl": 600 })
    );
    let during = control.rrset(ZONE, RR, "TXT").unwrap();
    assert_eq!(during.ttl, Some(600));
    let mut expected: Vec<String> = foreign.iter().map(|v| (*v).to_owned()).collect();
    expected.push(q("ours"));
    assert_eq!(during.values, expected);

    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(
        last_body(&mock, "PATCH", TXT_RRSET),
        json!({ "remove_rrset_values": [q("ours")], "rrset_ttl": 600 })
    );
    assert_eq!(control.rrset(ZONE, RR, "TXT").unwrap(), original);
    assert_eq!(mock.log().count(Some("PUT"), ANY_RRSET), 0);
    assert_eq!(mock.log().count(Some("DELETE"), ANY_RRSET), 0);

    // A single foreign value: nothing is deleted.
    control.insert_rrset(
        ZONE,
        "_acme-challenge.www",
        "TXT",
        Some(300),
        &["\"foreign\""],
    );
    let before = writes(&mock);
    assert_eq!(
        client
            .remove_txt_value(
                &zone(),
                &dn("_acme-challenge.www.example.org"),
                &txt("ours")
            )
            .await
            .unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), before);
    assert_eq!(
        control.values(ZONE, "_acme-challenge.www", "TXT"),
        [q("foreign")]
    );
}

/// The last value is removed with the value-level change, which leaves no rrset (`204`); no
/// `DELETE` is sent.
#[tokio::test]
async fn gandi_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().rrsets().is_empty());
    assert_eq!(mock.log().count(Some("PATCH"), TXT_RRSET), 1);
    assert_eq!(mock.log().count(Some("DELETE"), TXT_RRSET), 0);
}

#[tokio::test]
async fn gandi_remove_is_idempotent() {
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

/// Two clients sharing a `Context` add to one name at once, the first create delayed: both
/// values end up in the rrset. Without the name lock both would read "no rrset" and the second
/// create would be refused.
#[tokio::test]
async fn gandi_concurrent_adds_are_serialized() {
    let mock = GandiMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, TOKEN, &ctx);
    let b = client_with(&mock, TOKEN, &ctx);
    mock.faults()
        .push(Fault::on("POST", TXT_RRSET).delay(Duration::from_millis(300)));
    let (zone, name, aaa, bbb) = (zone(), name(), txt("AAA"), txt("BBB"));
    let (ra, rb) = tokio::join!(
        a.add_txt_value(&zone, &name, &aaa, None),
        b.add_txt_value(&zone, &name, &bbb, None),
    );
    let mut outcomes = [ra.unwrap(), rb.unwrap()];
    outcomes.sort_by_key(|o| format!("{o:?}"));
    assert_eq!(outcomes, [AddOutcome::Appended, AddOutcome::Created]);
    let mut values = txt_values(&mock);
    values.sort();
    assert_eq!(values, [q("AAA"), q("BBB")]);
}

/// Every write is sent once: a 502, a 429 and a 401 on the create, the value-level add and
/// remove, the replacement and the delete are the operation's error, with exactly one such
/// request each; the repeat starts with a read and converges.
#[tokio::test]
async fn gandi_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let faults = |method: &str, path: &str| {
        [
            (Fault::on(method, path).status(502), ErrorKind::Transient),
            (
                Fault::on(method, path).rate_limited("1"),
                ErrorKind::RateLimited,
            ),
            (Fault::on(method, path).status(401), ErrorKind::Auth),
        ]
    };
    // The create of the TXT rrset, the add of a second value, the remove of a value.
    for (method, op, value) in [
        ("POST", "add", "AAA"),
        ("PATCH", "add", "BBB"),
        ("PATCH", "remove", "AAA"),
    ] {
        if (method, op) == ("PATCH", "add") {
            add(&client, "AAA").await.unwrap();
        }
        if op == "remove" {
            add(&client, "BBB").await.unwrap();
        }
        let mut sent = mock.log().count(Some(method), TXT_RRSET);
        for (fault, kind) in faults(method, TXT_RRSET) {
            mock.faults().push(fault);
            let e = match op {
                "add" => add(&client, value).await.map(drop),
                _ => remove(&client, value).await.map(drop),
            }
            .unwrap_err();
            assert_eq!(e.kind(), kind, "{method} {op}: {e:?}");
            sent += 1;
            assert_eq!(
                mock.log().count(Some(method), TXT_RRSET),
                sent,
                "{method} {op}"
            );
        }
    }
    assert_eq!(txt_values(&mock), [q("AAA"), q("BBB")]);

    // The remove is answered 502 and not applied; meanwhile another writer adds a value. The
    // repeat reads the new state and removes only our value.
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("PATCH", TXT_RRSET)
            .run(move || {
                hook.edit_rrset(ZONE, RR, "TXT", |rrset| rrset.values.push(q("foreign")));
            })
            .status(502),
    );
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(txt_values(&mock), [q("BBB"), q("foreign")]);

    // The record level: a create, a replacement and a delete.
    let set = |texts: &[&str]| rrset(REC, RecordType::A, None, texts);
    let control = mock.control();
    for (method, ..) in [("POST", ()), ("PUT", ()), ("DELETE", ())] {
        for (fault, kind) in faults(method, A_RRSET) {
            control.delete_rrset(ZONE, REC_RR, "A");
            if method != "POST" {
                control.insert_rrset(ZONE, REC_RR, "A", Some(300), &["192.0.2.1"]);
            }
            let sent = mock.log().count(Some(method), A_RRSET);
            mock.faults().push(fault);
            let e = match method {
                "POST" => client
                    .set_rrset(&zone(), &set(&["192.0.2.1"]), Expect::Any)
                    .await
                    .map(drop),
                "PUT" => client
                    .set_rrset(&zone(), &set(&["192.0.2.2"]), Expect::Any)
                    .await
                    .map(drop),
                _ => client
                    .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
                    .await
                    .map(drop),
            }
            .unwrap_err();
            assert_eq!(e.kind(), kind, "{method}: {e:?}");
            assert_eq!(
                mock.log().count(Some(method), A_RRSET),
                sent + 1,
                "{method}"
            );
            let expected: Vec<String> = if method == "POST" {
                Vec::new()
            } else {
                vec!["192.0.2.1".to_owned()]
            };
            assert_eq!(control.values(ZONE, REC_RR, "A"), expected, "{method}");
        }
    }
}

/// A create that meets an rrset another writer created after the read is `Conflict`, both for
/// the documented `409` (other values) and for the documented `200` (the same values); nothing
/// is overwritten, and the repeat converges.
#[tokio::test]
async fn gandi_create_race_is_conflict() {
    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("POST", TXT_RRSET).run(move || {
            hook.insert_rrset(ZONE, RR, "TXT", Some(300), &["\"foreign\""]);
        }));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(txt_values(&mock), [q("foreign")]);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);
    assert_eq!(txt_values(&mock), [q("foreign"), q("AAA")]);

    mock.control().delete_rrset(ZONE, RR, "TXT");
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("POST", TXT_RRSET).run(move || {
            hook.insert_rrset(ZONE, RR, "TXT", Some(300), &["\"AAA\""]);
        }));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );

    // The record level.
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", A_RRSET).run(move || {
        hook.insert_rrset(ZONE, REC_RR, "A", Some(600), &["192.0.2.9"]);
    }));
    let wanted = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(mock.control().values(ZONE, REC_RR, "A"), ["192.0.2.9"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
}

/// A value-level add or a replacement of an rrset that went away after the read is `Conflict`
/// with nothing written; the repeat creates the rrset.
#[tokio::test]
async fn gandi_write_to_a_vanished_rrset_is_conflict() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("PATCH", TXT_RRSET).run(move || hook.delete_rrset(ZONE, RR, "TXT")));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(mock.control().rrsets().is_empty());
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Created);

    // A `204` after an add is an answer the client cannot interpret.
    mock.faults()
        .push(Fault::on("PATCH", TXT_RRSET).respond(204, ""));
    let e = add(&client, "CCC").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");

    // A replacement answered 404.
    mock.control()
        .insert_rrset(ZONE, REC_RR, "A", Some(300), &["192.0.2.1"]);
    mock.faults()
        .push(Fault::on("PUT", A_RRSET).respond(404, r#"{"code":404,"message":"not found"}"#));
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.2"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
}

/// A removal answered 404 counts as done only when a new read no longer finds the value; a
/// delete answered 404 only when a new read finds no rrset. Otherwise the result is a retryable
/// `Conflict`.
#[tokio::test]
async fn gandi_not_found_on_a_removal_reads_again() {
    let (mock, client) = setup().await;
    let control = mock.control();
    add(&client, "AAA").await.unwrap();
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("PATCH", TXT_RRSET).run(move || hook.delete_rrset(ZONE, RR, "TXT")));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );

    add(&client, "AAA").await.unwrap();
    let hook = control.clone();
    mock.faults().push(
        Fault::on("PATCH", TXT_RRSET)
            .run(move || {
                hook.delete_rrset(ZONE, RR, "TXT");
                hook.insert_rrset(ZONE, RR, "TXT", Some(300), &["\"AAA\""]);
            })
            .respond(404, r#"{"code":404,"message":"not found"}"#),
    );
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );

    // The record level's delete.
    control.insert_rrset(ZONE, REC_RR, "A", Some(300), &["192.0.2.1"]);
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("DELETE", A_RRSET).run(move || hook.delete_rrset(ZONE, REC_RR, "A")));
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    control.insert_rrset(ZONE, REC_RR, "A", Some(300), &["192.0.2.1"]);
    mock.faults()
        .push(Fault::on("DELETE", A_RRSET).respond(404, r#"{"code":404,"message":"not found"}"#));
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(control.values(ZONE, REC_RR, "A"), ["192.0.2.1"]);
}

/// `Expect::Absent` on an existing set and `Expect::Matches` on a changed one are
/// `PreconditionFailed` and write nothing; `Expect::Absent` on a delete is `InvalidInput`.
#[tokio::test]
async fn gandi_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(ZONE, REC_RR, "A", Some(600), &["192.0.2.1"]);
    let current = rrset(REC, RecordType::A, Some(600), &["192.0.2.1"]);
    let stale = rrset(REC, RecordType::A, Some(600), &["192.0.2.9"]);
    let wanted = rrset(REC, RecordType::A, None, &["192.0.2.2"]);
    for expect in [Expect::Absent, Expect::Matches(&stale)] {
        let e = client
            .set_rrset(&zone(), &wanted, expect)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    }
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Matches(&stale))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    let other_ttl = rrset(REC, RecordType::A, Some(300), &["192.0.2.1"]);
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Matches(&other_ttl))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Absent)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    control.delete_rrset(ZONE, REC_RR, "A");
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Matches(&current))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    assert_eq!(writes(&mock), 0);
    control.insert_rrset(ZONE, REC_RR, "A", Some(600), &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&current))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    // The TTL is kept: the write sends the rrset's.
    assert_eq!(last_body(&mock, "PUT", A_RRSET)["rrset_ttl"], 600);
}

/// The listing holds every rrset of the zone, values canonical where the text has the form of
/// its type; a value with a name without the trailing dot is non-canonical. What the model
/// cannot hold is skipped: an unknown type, a name the crate cannot hold, two records of a
/// singleton type. One `WARN` event names the number of skipped sets.
#[tokio::test(flavor = "current_thread")]
async fn gandi_listing_reports_skipped_sets() {
    let (capture, _guard) = LogCapture::install();
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(
        ZONE,
        "@",
        "NS",
        Some(10_800),
        &["ns1.example.net.", "ns2.example.net."],
    );
    control.insert_rrset(ZONE, "@", "MX", None, &["10 spool.mail.gandi.net."]);
    control.insert_rrset(ZONE, REC_RR, "A", Some(300), &["192.0.2.1", "192.0.2.2"]);
    control.insert_rrset(ZONE, REC_RR, "TXT", Some(600), &["\"v=spf1 ?all\""]);
    control.insert_rrset(ZONE, "odd", "A", Some(600), &["not-an-address"]);
    control.insert_rrset(ZONE, "rel", "CNAME", Some(600), &["www.example.net"]);
    control.insert_rrset(ZONE, "w", "WIZARD", Some(600), &["magic"]);
    let long_label = "x".repeat(64);
    control.insert_rrset(ZONE, &long_label, "A", Some(600), &["192.0.2.1"]);
    control.insert_rrset(
        ZONE,
        "c",
        "CNAME",
        Some(600),
        &["a.example.net.", "b.example.net."],
    );
    // A type outside the record-level types is listed all the same (design section 3.4).
    control.insert_rrset(
        ZONE,
        "caa",
        "CAA",
        Some(600),
        &["0 issue \"ca.example.net\""],
    );
    // Another domain's rrset is not part of the listing.
    control.insert_zone("example.com");
    control.insert_rrset("example.com", "other", "A", Some(600), &["192.0.2.7"]);

    let listing = client.list_rrsets(&zone()).await.unwrap();
    let sets: Vec<(String, RecordType)> = listing
        .rrsets
        .iter()
        .map(|s| (s.name().to_string(), s.rtype()))
        .collect();
    assert_eq!(
        sets,
        [
            ("caa.example.org.".to_owned(), RecordType::CAA),
            ("example.org.".to_owned(), RecordType::NS),
            ("example.org.".to_owned(), RecordType::MX),
            ("odd.example.org.".to_owned(), RecordType::A),
            ("rec.example.org.".to_owned(), RecordType::A),
            ("rec.example.org.".to_owned(), RecordType::TXT),
            ("rel.example.org.".to_owned(), RecordType::CNAME),
        ]
    );
    let find = |name: &str, rtype: RecordType| {
        listing
            .rrsets
            .iter()
            .find(|s| s.name() == &dn(name) && s.rtype() == rtype)
            .unwrap()
    };
    assert_eq!(
        find(REC, RecordType::A),
        &rrset(REC, RecordType::A, Some(300), &["192.0.2.1", "192.0.2.2"])
    );
    assert_eq!(
        find(REC, RecordType::TXT),
        &rrset(REC, RecordType::TXT, Some(600), &["\"v=spf1 ?all\""])
    );
    assert_eq!(
        find(ZONE, RecordType::NS),
        &rrset(
            ZONE,
            RecordType::NS,
            Some(10_800),
            &["ns1.example.net.", "ns2.example.net."]
        )
    );
    // No `rrset_ttl` in the answer: no TTL stated.
    assert_eq!(
        find(ZONE, RecordType::MX),
        &rrset(ZONE, RecordType::MX, None, &["10 spool.mail.gandi.net."])
    );
    assert_eq!(
        find("caa.example.org", RecordType::CAA).records(),
        [rd(RecordType::CAA, "0 issue \"ca.example.net\"")]
    );
    for (owner, rtype, text) in [
        ("odd.example.org", RecordType::A, "not-an-address"),
        ("rel.example.org", RecordType::CNAME, "www.example.net"),
    ] {
        let record = &find(owner, rtype).records()[0];
        assert!(!record.is_canonical(), "{owner}");
        assert_eq!(record.as_str(), text);
    }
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
    assert_eq!(warnings[0].field("provider"), Some("gandi"));
    // One page, then the empty page that ends the listing.
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 2);
}

// ---- TXT values --------------------------------------------------------------------------------

/// The first value creates the rrset with `POST`: the zone without the trailing dot and the
/// relative name in the path (`@` as `%40` at the apex), the configured TTL, the value quoted.
/// A later value is added with `PATCH`, without a TTL.
#[tokio::test]
async fn gandi_request_shapes() {
    let (mock, client) = setup().await;
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    let create = mock.log().matching(Some("POST"), TXT_RRSET).pop().unwrap();
    assert_eq!(
        create.path,
        "/v5/livedns/domains/example.org/records/_acme-challenge/TXT"
    );
    assert_eq!(create.header("content-type"), Some("application/json"));
    assert_eq!(
        create.body_json().unwrap(),
        json!({ "rrset_values": [q("AAA")], "rrset_ttl": 300 })
    );
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    let patch = mock.log().matching(Some("PATCH"), TXT_RRSET).pop().unwrap();
    assert_eq!(
        patch.body_json().unwrap(),
        json!({ "add_rrset_values": [q("BBB")], "rrset_ttl": 300 })
    );

    // A requested TTL for a new rrset; the apex.
    client
        .add_txt_value(
            &zone(),
            &zone(),
            &txt("apex"),
            RrsetTtl::from_secs(900).ok(),
        )
        .await
        .unwrap();
    let create = mock.log().matching(Some("POST"), TXT_RRSET).pop().unwrap();
    assert_eq!(
        create.path,
        "/v5/livedns/domains/example.org/records/%40/TXT"
    );
    assert_eq!(create.body_json().unwrap()["rrset_ttl"], 900);
    assert_eq!(mock.control().values(ZONE, "@", "TXT"), [q("apex")]);

    // The configured TTL.
    let mut config = GandiConfig::default();
    config.base_url = mock.base_url();
    config.ttl = RrsetTtl::from_secs(3600).unwrap();
    let client = Gandi::new(
        config,
        GandiCredentials::new(SecretString::from(TOKEN.to_owned())),
        &context(),
    )
    .unwrap();
    client
        .add_txt_value(&zone(), &dn("x.example.org"), &txt("v"), None)
        .await
        .unwrap();
    assert_eq!(
        mock.control().rrset(ZONE, "x", "TXT").unwrap().ttl,
        Some(3600)
    );
}

/// TXT text is read quoted (one string or several) or bare; text the rule leaves undecided is
/// never a value of ours, and a value spelled bare is removed by its own text.
#[tokio::test]
async fn gandi_txt_dialect() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(
        ZONE,
        RR,
        "TXT",
        Some(300),
        &["bare", "\"quo\" \"ted\"", "two words"],
    );
    assert_eq!(
        add(&client, "bare").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        add(&client, "quoted").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    // `two words` is not the value `twowords`, nor the value `two words`: bare text with a
    // space is undecided.
    assert_eq!(
        add(&client, "twowords").await.unwrap(),
        AddOutcome::Appended
    );
    assert_eq!(
        add(&client, "two words").await.unwrap(),
        AddOutcome::Appended
    );
    assert_eq!(
        last_body(&mock, "PATCH", TXT_RRSET)["add_rrset_values"],
        json!([q("two words")])
    );
    assert_eq!(
        remove(&client, "bare").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(
        last_body(&mock, "PATCH", TXT_RRSET),
        json!({ "remove_rrset_values": ["bare"], "rrset_ttl": 300 })
    );
    let set = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    let texts: Vec<String> = set
        .records()
        .iter()
        .map(|r| r.as_str().to_owned())
        .collect();
    assert!(texts.contains(&"\"quoted\"".to_owned()), "{texts:?}");
    assert!(texts.contains(&"\"twowords\"".to_owned()), "{texts:?}");
    let raw = set.records().iter().find(|r| !r.is_canonical()).unwrap();
    assert_eq!(raw.as_str(), "two words");
}

// ---- Zones -------------------------------------------------------------------------------------

/// `check` reads one page of the domain listing (`per_page=1`, with `sharing_id` when set) and
/// looks every zone up; a missing zone is reported as not found.
#[tokio::test]
async fn gandi_check_reports_zones() {
    let (mock, client) = setup().await;
    let report = client
        .check(&[zone(), dn("missing.example.net")])
        .await
        .unwrap();
    assert!(report.credentials_verified);
    let found: Vec<bool> = report.zones.iter().map(|z| z.found).collect();
    assert_eq!(found, [true, false]);
    let probe = mock.log().matching(Some("GET"), DOMAINS);
    assert_eq!(probe.len(), 1);
    assert_eq!(probe[0].query.as_deref(), Some("per_page=1"));
    assert_eq!(mock.log().count(Some("GET"), DOMAIN), 2);

    let report = client.check(&[]).await.unwrap();
    assert!(report.credentials_verified);

    let mut config = GandiConfig::default();
    config.base_url = mock.base_url();
    config.sharing_id = Some("org-1".to_owned());
    let shared = Gandi::new(
        config,
        GandiCredentials::new(SecretString::from(TOKEN.to_owned())),
        &context(),
    )
    .unwrap();
    mock.log().clear();
    shared.check(&[zone()]).await.unwrap();
    let probe = mock.log().matching(Some("GET"), DOMAINS);
    assert_eq!(
        probe[0].query.as_deref(),
        Some("per_page=1&sharing_id=org-1")
    );

    let wrong = client_with(&mock, "wrong-token", &context());
    let e = wrong.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    mock.faults()
        .push(Fault::on("GET", DOMAINS).respond(401, r#"{"code":401,"message":"no"}"#));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
}

/// Every domain, all pages; with `sharing_id`, the organization's domains only. A listing that
/// ends before its `Total-Count` is `Protocol`.
#[tokio::test]
async fn gandi_list_zones_reads_every_page() {
    let (mock, client) = setup().await;
    for i in 0..4 {
        mock.control().insert_zone(&format!("z{i}.example.net"));
    }
    mock.control()
        .insert_zone_of(Some("org-1"), "shared.example.com");
    mock.control().set_page_size(2);
    let zones: Vec<String> = client
        .list_zones()
        .await
        .unwrap()
        .into_iter()
        .map(|z| z.name.to_string())
        .collect();
    assert_eq!(
        zones,
        [
            "example.org.",
            "z0.example.net.",
            "z1.example.net.",
            "z2.example.net.",
            "z3.example.net."
        ]
    );
    let queries: Vec<String> = mock
        .log()
        .matching(Some("GET"), DOMAINS)
        .iter()
        .map(|r| r.query.clone().unwrap_or_default())
        .collect();
    assert_eq!(queries, ["page=1", "page=2", "page=3"]);

    let mut config = GandiConfig::default();
    config.base_url = mock.base_url();
    config.sharing_id = Some("org-1".to_owned());
    let shared = Gandi::new(
        config,
        GandiCredentials::new(SecretString::from(TOKEN.to_owned())),
        &context(),
    )
    .unwrap();
    let zones: Vec<String> = shared
        .list_zones()
        .await
        .unwrap()
        .into_iter()
        .map(|z| z.name.to_string())
        .collect();
    assert_eq!(zones, ["shared.example.com."]);

    mock.faults().push(
        Fault::on("GET", DOMAINS)
            .skip(1)
            .respond(200, "[]")
            .header("Total-Count", "5"),
    );
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults().push(
        Fault::on("GET", DOMAINS)
            .respond(200, "[]")
            .header("Total-Count", "many"),
    );
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

/// The rrset listing ends correctly under every reading of the paging the documentation allows:
/// a `Total-Count` that counts the page only still gives the whole listing, read until an empty
/// page; a server that ignores `page` and answers the same page again is `Protocol`, not an
/// endless loop; a listing without the header ends on the empty page; a listing that fits one
/// page costs one more request, for the empty page.
#[tokio::test]
async fn gandi_listing_ends_under_every_paging_reading() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for i in 0..5 {
        control.insert_rrset(ZONE, &format!("h{i}"), "A", Some(300), &["192.0.2.1"]);
        control.insert_zone(&format!("z{i}.example.net"));
    }
    control.set_page_size(2);
    assert_eq!(client.list_rrsets(&zone()).await.unwrap().rrsets.len(), 5);
    let queries = |mock: &GandiMock| -> Vec<String> {
        mock.log()
            .matching(Some("GET"), RECORDS)
            .iter()
            .map(|r| r.query.clone().unwrap_or_default())
            .collect()
    };
    assert_eq!(queries(&mock), ["page=1", "page=2", "page=3"]);

    control.set_paging(Paging::PageCount);
    mock.log().clear();
    assert_eq!(client.list_rrsets(&zone()).await.unwrap().rrsets.len(), 5);
    assert_eq!(client.list_zones().await.unwrap().len(), 6);
    assert_eq!(queries(&mock), ["page=1", "page=2", "page=3", "page=4"]);

    control.set_paging(Paging::IgnorePage);
    for e in [
        client.list_rrsets(&zone()).await.unwrap_err(),
        client.list_zones().await.unwrap_err(),
    ] {
        assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
        assert!(e.to_string().contains("repeated"), "{e}");
    }

    control.set_paging(Paging::Total);
    control.set_page_size(100);
    mock.log().clear();
    assert_eq!(client.list_rrsets(&zone()).await.unwrap().rrsets.len(), 5);
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 2);

    // Without the header the empty page ends the listing.
    mock.log().clear();
    mock.faults().push(Fault::on("GET", RECORDS).respond(
        200,
        r#"[{"rrset_name":"h","rrset_type":"A","rrset_values":["192.0.2.1"]}]"#,
    ));
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(200, "[]"));
    assert_eq!(client.list_rrsets(&zone()).await.unwrap().rrsets.len(), 1);
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 2);
}

/// The answer to a read of one rrset may leave out `rrset_name` and `rrset_type`, which the path
/// states; another name or type is `Protocol`, and so is an answer without `rrset_values`. In a
/// listing an item without a name or a type is `Protocol`.
#[tokio::test]
async fn gandi_single_rrset_answer_may_omit_name_and_type() {
    let (mock, client) = setup().await;
    for body in [
        r#"{"rrset_values":["\"v1\""],"rrset_ttl":300}"#,
        r#"{"rrset_name":"_ACME-challenge","rrset_values":["\"v1\""]}"#,
    ] {
        mock.faults()
            .push(Fault::on("GET", TXT_RRSET).respond(200, body));
        assert_eq!(
            add(&client, "v1").await.unwrap(),
            AddOutcome::AlreadyPresent,
            "{body}"
        );
    }
    for body in [
        r#"{"rrset_name":"other","rrset_values":[]}"#,
        r#"{"rrset_type":"A","rrset_values":[]}"#,
        r#"{"rrset_name":"_acme-challenge","rrset_type":"TXT"}"#,
        r#"{"rrset_values":"v1"}"#,
    ] {
        mock.faults()
            .push(Fault::on("GET", TXT_RRSET).respond(200, body));
        let e = add(&client, "v1").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
    }
    for body in [
        r#"[{"rrset_type":"A","rrset_values":[]}]"#,
        r#"[{"rrset_name":"a","rrset_values":[]}]"#,
        r#"{"rrset_name":"a"}"#,
    ] {
        mock.faults()
            .push(Fault::on("GET", RECORDS).respond(200, body));
        let e = client.list_rrsets(&zone()).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);
}

/// A zone the API does not know is `ZoneNotFound` for reads and writes, after the rrset read
/// answered 404 and the domain read confirmed it; nothing is written.
#[tokio::test]
async fn gandi_zone_not_found() {
    let (mock, client) = setup().await;
    let zone = dn("missing.example.net");
    let name = dn("_acme-challenge.missing.example.net");
    let set = RrSet::new(
        name.clone(),
        RecordType::TXT,
        None,
        [txt("v").to_data().unwrap()],
    )
    .unwrap();
    let errors = [
        client
            .add_txt_value(&zone, &name, &txt("v"), None)
            .await
            .unwrap_err(),
        client
            .remove_txt_value(&zone, &name, &txt("v"))
            .await
            .unwrap_err(),
        client.list_rrsets(&zone).await.unwrap_err(),
        client
            .get_rrset(&zone, &name, RecordType::TXT)
            .await
            .unwrap_err(),
        client
            .set_rrset(&zone, &set, Expect::Any)
            .await
            .unwrap_err(),
    ];
    for e in errors {
        assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    }
    assert_eq!(writes(&mock), 0);
}

// ---- Transport ---------------------------------------------------------------------------------

/// A throttled read is retried and succeeds. (A throttled write is reported, not repeated:
/// `gandi_writes_are_sent_once`.)
#[tokio::test]
async fn gandi_rate_limit() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).rate_limited("0"));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.log().count(Some("GET"), TXT_RRSET), 2);
}

/// A 5xx on a read is retried, then `Transient`.
#[tokio::test]
async fn gandi_server_errors_are_retried_then_transient() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).times(3).status(503));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), TXT_RRSET), 3);
    assert_eq!(writes(&mock), 0);
}

/// Refusals: a 400 with the error body is `Rejected` with its message, a 403 is `Forbidden`, an
/// unexpected status is `Protocol`, an answer of an rrset other than the one asked for is
/// `Protocol`.
#[tokio::test]
async fn gandi_refusals_are_classified() {
    let (mock, client) = setup().await;
    mock.faults().push(
        Fault::on("GET", TXT_RRSET).respond(400, r#"{"code":400,"message":"name is not valid"}"#),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    assert!(
        matches!(
            e,
            Error::Rejected {
                status: Some(400),
                ..
            }
        ),
        "{e:?}"
    );
    assert!(e.to_string().contains("name is not valid"), "{e}");
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).respond(403, r#"{"message":"no access"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).respond(418, "teapot"));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults().push(Fault::on("GET", TXT_RRSET).respond(
        200,
        r#"{"rrset_name":"other","rrset_type":"TXT","rrset_values":[]}"#,
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn gandi_from_json_builds_the_client() {
    let (mock, _) = setup().await;
    let settings = json!({ "base_url": mock.base_url(), "ttl": 600 }).to_string();
    let credentials = format!(r#"{{"personal_access_token":"{TOKEN}"}}"#);
    let client = AnyProvider::from_json(
        ProviderId::Gandi,
        &settings,
        &SecretString::from(credentials.clone()),
        &context(),
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::Gandi);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        mock.control().rrset(ZONE, RR, "TXT").unwrap().ttl,
        Some(600)
    );
    // A minimal configuration: the credentials alone.
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = AnyProvider::from_json(
        ProviderId::Gandi,
        "{}",
        &SecretString::from(credentials),
        &ctx,
    )
    .unwrap();
    assert!(format!("{client:?}").contains("https://api.gandi.net/v5/livedns"));
}

/// Configuration errors name the key and never the value.
#[test]
fn gandi_config_errors_name_no_value() {
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let canary = "canary-Value-9d1e";
    let token = json!({ "personal_access_token": canary });
    for (settings, credentials, key) in [
        (json!({"ttl": 0}), token.clone(), "ttl"),
        (json!({"ttl": 299}), token.clone(), "ttl"),
        (json!({"ttl": 2_592_001}), token.clone(), "ttl"),
        (json!({"ttl": "provider_default"}), token.clone(), "ttl"),
        (
            json!({"base_url": format!("https://user:{canary}@example.net/v5/livedns")}),
            token.clone(),
            "base_url",
        ),
        (
            json!({"sharing_id": format!("{canary}/x")}),
            token.clone(),
            "sharing_id",
        ),
        (json!({"sharing_id": ""}), token.clone(), "sharing_id"),
        (
            json!({}),
            json!({"personal_access_token": "  "}),
            "personal_access_token",
        ),
        (
            json!({}),
            json!({"api_key": canary}),
            "personal_access_token",
        ),
        (json!({"zz": canary}), token.clone(), "line"),
    ] {
        let e = AnyProvider::from_json(
            ProviderId::Gandi,
            &settings.to_string(),
            &SecretString::from(credentials.to_string()),
            &ctx,
        )
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config, "{settings}");
        let text = format!("{e} | {e:?}");
        assert!(text.contains(key), "{settings}: {text}");
        assert!(!text.contains(canary), "{settings}: {text}");
    }
    let e = AnyProvider::from_json(
        ProviderId::Gandi,
        "{}",
        &SecretString::from(json!({ "personal_access_token": format!("{canary}\nx") }).to_string()),
        &ctx,
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config);
    assert!(!format!("{e} | {e:?}").contains(canary));
}

// ---- Record level ------------------------------------------------------------------------------

/// Every record type of the capabilities is written in its documented form, read back
/// canonical, and an identical repeat is `Unchanged` without a write; a change is one `PUT`
/// carrying the values and the TTL.
#[tokio::test]
async fn gandi_record_round_trips() {
    let (mock, client) = setup().await;
    for (owner, rr, rtype, texts) in [
        (
            "a.example.org",
            "a",
            RecordType::A,
            vec!["192.0.2.1", "192.0.2.2"],
        ),
        ("a.example.org", "a", RecordType::AAAA, vec!["2001:db8::1"]),
        (
            "alias.example.org",
            "alias",
            RecordType::CNAME,
            vec!["target.example.net."],
        ),
        (
            "example.org",
            "@",
            RecordType::MX,
            vec!["10 mail.example.org.", "20 mx2.example.net."],
        ),
        (
            "sub.example.org",
            "sub",
            RecordType::NS,
            vec!["ns1.example.net.", "ns2.example.net."],
        ),
        (
            "_sip._tcp.example.org",
            "_sip._tcp",
            RecordType::SRV,
            vec!["10 20 5060 sip.example.org."],
        ),
        (
            "t.example.org",
            "t",
            RecordType::TXT,
            vec!["\"v=spf1 include:_mailcust.gandi.net ?all\"", "\"plain\""],
        ),
    ] {
        let set = rrset(owner, rtype, None, &texts);
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{rtype}"
        );
        let stored = mock.control().rrset(ZONE, rr, &rtype.to_string()).unwrap();
        // The values of a set travel in the set's (sorted) order.
        let mut sent = stored.values.clone();
        sent.sort();
        let mut expected = texts.clone();
        expected.sort();
        assert_eq!(sent, expected, "{rtype}");
        assert_eq!(stored.ttl, Some(300), "{rtype}");
        let read = client
            .get_rrset(&zone(), &dn(owner), rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, rrset(owner, rtype, Some(300), &texts), "{rtype}");
        let before = writes(&mock);
        assert_eq!(
            client
                .set_rrset(&zone(), &read, Expect::Matches(&read))
                .await
                .unwrap(),
            SetOutcome::Unchanged,
            "{rtype}"
        );
        assert_eq!(writes(&mock), before, "{rtype}");
    }
    let changed = rrset("a.example.org", RecordType::A, Some(900), &["192.0.2.3"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &changed, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let put = mock.log().matching(Some("PUT"), A_RRSET).pop().unwrap();
    assert_eq!(put.path, "/v5/livedns/domains/example.org/records/a/A");
    assert_eq!(
        put.body_json().unwrap(),
        json!({ "rrset_values": ["192.0.2.3"], "rrset_ttl": 900 })
    );
    assert_eq!(
        client
            .delete_rrset(
                &zone(),
                &dn("a.example.org"),
                RecordType::A,
                Expect::Matches(&changed)
            )
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn("a.example.org"), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
    assert!(mock.control().rrset(ZONE, "a", "A").is_none());
}

/// What the client reads as non-canonical (a name without the trailing dot) is written back
/// exactly as read when a set keeps it; it cannot be introduced. Data whose encoding no source
/// establishes is refused after the read with nothing written: a TXT value with a quote, one
/// over 255 octets, a null MX.
#[tokio::test]
async fn gandi_escapes_and_non_canonical_data() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(ZONE, "@", "MX", Some(600), &["10 mail.example.org"]);
    let listed = client
        .get_rrset(&zone(), &zone(), RecordType::MX)
        .await
        .unwrap()
        .unwrap();
    assert!(!listed.records()[0].is_canonical());
    // The set as read, with a value added: the odd value travels back as it was.
    let mut records = listed.records().to_vec();
    records.push(rd(RecordType::MX, "20 mx2.example.net."));
    let grown = RrSet::new(zone(), RecordType::MX, None, records).unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &grown, Expect::Matches(&listed))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        control.values(ZONE, "@", "MX"),
        ["10 mail.example.org", "20 mx2.example.net."]
    );
    assert_eq!(control.rrset(ZONE, "@", "MX").unwrap().ttl, Some(600));

    let before = writes(&mock);
    let long = format!("\"{}\"", "x".repeat(256));
    for set in [
        rrset(REC, RecordType::TXT, None, &["\"quo\\\"te\""]),
        rrset(REC, RecordType::TXT, None, &[long.as_str()]),
        rrset(REC, RecordType::MX, None, &["0 ."]),
        rrset(REC, RecordType::CNAME, None, &["we\\.ird.example.org."]),
    ] {
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
    }
    // Non-canonical data the rrset at the provider does not hold cannot be introduced.
    let elsewhere = RrSet::new(dn(REC), RecordType::MX, None, listed.records().to_vec()).unwrap();
    let e = client
        .set_rrset(&zone(), &elsewhere, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), before);

    // A foreign TXT value with an escape is kept by a value-level add.
    control.insert_rrset(ZONE, RR, "TXT", Some(300), &["\"say \\\"hi\\\"\""]);
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    assert_eq!(txt_values(&mock), ["\"say \\\"hi\\\"\"", &q("ours")]);
}

/// An rrset read without `rrset_ttl` reads with no TTL stated; a write that does not ask for one
/// sends the `ttl` setting (the client always sends a TTL).
#[tokio::test]
async fn gandi_record_ttl() {
    let (mock, client) = setup().await;
    mock.control()
        .insert_rrset(ZONE, REC_RR, "A", None, &["192.0.2.1"]);
    let read = client
        .get_rrset(&zone(), &dn(REC), RecordType::A)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.ttl(), None);
    client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.1", "192.0.2.2"]),
            Expect::Matches(&read),
        )
        .await
        .unwrap();
    assert_eq!(last_body(&mock, "PUT", A_RRSET)["rrset_ttl"], 300);
    // The bounds of the reference.
    for (ttl, ok) in [
        (300, true),
        (2_592_000, true),
        (299, false),
        (2_592_001, false),
    ] {
        let result = client
            .set_rrset(
                &zone(),
                &rrset(REC, RecordType::A, Some(ttl), &["192.0.2.1"]),
                Expect::Any,
            )
            .await;
        assert_eq!(result.is_ok(), ok, "{ttl}: {result:?}");
    }
}

/// Two record-level writes to one name from clients sharing a `Context`, the first create
/// delayed: the second waits, reads the created set and replaces it.
#[tokio::test]
async fn gandi_concurrent_sets_are_serialized() {
    let mock = GandiMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, TOKEN, &ctx);
    let b = client_with(&mock, TOKEN, &ctx);
    mock.faults()
        .push(Fault::on("POST", A_RRSET).delay(Duration::from_millis(300)));
    let first = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    let second = rrset(REC, RecordType::A, None, &["192.0.2.2"]);
    let zone = zone();
    let (ra, rb) = tokio::join!(
        a.set_rrset(&zone, &first, Expect::Any),
        b.set_rrset(&zone, &second, Expect::Any),
    );
    let mut outcomes = [ra.unwrap(), rb.unwrap()];
    outcomes.sort_by_key(|o| format!("{o:?}"));
    assert_eq!(outcomes, [SetOutcome::Created, SetOutcome::Replaced]);
    assert_eq!(mock.log().count(Some("POST"), A_RRSET), 1);
}

// ---- The value-level change where the reference is silent -------------------------------------

/// The `PATCH` carries the TTL the read stated, for an add and for a remove; when the read stated
/// none, it carries none.
#[tokio::test]
async fn gandi_patch_carries_the_ttl_read() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(ZONE, RR, "TXT", Some(7200), &["\"foreign\""]);
    add(&client, "ours").await.unwrap();
    assert_eq!(last_body(&mock, "PATCH", TXT_RRSET)["rrset_ttl"], 7200);
    remove(&client, "ours").await.unwrap();
    assert_eq!(last_body(&mock, "PATCH", TXT_RRSET)["rrset_ttl"], 7200);

    control.insert_rrset(ZONE, RR, "TXT", None, &["\"foreign\""]);
    add(&client, "ours").await.unwrap();
    assert_eq!(
        last_body(&mock, "PATCH", TXT_RRSET),
        json!({ "add_rrset_values": [q("ours")] })
    );
}

/// Under every reading of the `PATCH` the documentation allows, an add and a remove next to a
/// foreign value leave the foreign value and the rrset's TTL as they were.
#[tokio::test]
async fn gandi_patch_readings_keep_foreign_values_and_the_ttl() {
    for reading in [
        PatchReading::Lenient,
        PatchReading::TtlReset,
        PatchReading::DuplicateAddRefused,
        PatchReading::AbsentRemoveRefused,
        PatchReading::MissingCreated,
    ] {
        let (mock, client) = setup().await;
        let control = mock.control();
        control.set_patch(reading);
        control.insert_rrset(ZONE, RR, "TXT", Some(600), &["\"foreign\"", "bare"]);
        let original = control.rrset(ZONE, RR, "TXT").unwrap();
        assert_eq!(
            add(&client, "ours").await.unwrap(),
            AddOutcome::Appended,
            "{reading:?}"
        );
        assert_eq!(
            control.rrset(ZONE, RR, "TXT").unwrap().ttl,
            Some(600),
            "{reading:?}"
        );
        assert_eq!(
            remove(&client, "ours").await.unwrap(),
            RemoveOutcome::Removed,
            "{reading:?}"
        );
        assert_eq!(
            control.rrset(ZONE, RR, "TXT").unwrap(),
            original,
            "{reading:?}"
        );
    }
}

/// When another writer changes the rrset between the read and the `PATCH`, the client either
/// ends in the right state or returns the provider's refusal: it never removes or overwrites
/// another value, and never reports a change that did not happen.
#[tokio::test]
async fn gandi_patch_races_fail_safely() {
    // A duplicate add: the value arrived meanwhile.
    for (reading, expect_ok) in [
        (PatchReading::Lenient, true),
        (PatchReading::DuplicateAddRefused, false),
    ] {
        let (mock, client) = setup().await;
        let control = mock.control();
        control.set_patch(reading);
        control.insert_rrset(ZONE, RR, "TXT", Some(600), &["\"foreign\""]);
        let hook = control.clone();
        mock.faults()
            .push(Fault::on("PATCH", TXT_RRSET).run(move || {
                hook.edit_rrset(ZONE, RR, "TXT", |rrset| rrset.values.push(q("ours")));
            }));
        let result = add(&client, "ours").await;
        match result {
            Ok(outcome) => {
                assert!(expect_ok, "{reading:?}");
                assert_eq!(outcome, AddOutcome::Appended);
            }
            Err(e) => {
                assert!(!expect_ok, "{reading:?}: {e:?}");
                assert_eq!(e.kind(), ErrorKind::Rejected, "{reading:?}: {e:?}");
            }
        }
        assert_eq!(txt_values(&mock), [q("foreign"), q("ours")], "{reading:?}");
        assert_eq!(control.rrset(ZONE, RR, "TXT").unwrap().ttl, Some(600));
        assert_eq!(
            add(&client, "ours").await.unwrap(),
            AddOutcome::AlreadyPresent
        );
    }
    // An absent remove: the value left meanwhile.
    for (reading, expect_ok) in [
        (PatchReading::Lenient, true),
        (PatchReading::AbsentRemoveRefused, false),
    ] {
        let (mock, client) = setup().await;
        let control = mock.control();
        control.set_patch(reading);
        control.insert_rrset(ZONE, RR, "TXT", Some(600), &["\"foreign\"", "\"ours\""]);
        let hook = control.clone();
        mock.faults()
            .push(Fault::on("PATCH", TXT_RRSET).run(move || {
                hook.edit_rrset(ZONE, RR, "TXT", |rrset| {
                    rrset.values.retain(|v| v != "\"ours\"")
                });
            }));
        let result = remove(&client, "ours").await;
        assert_eq!(result.is_ok(), expect_ok, "{reading:?}: {result:?}");
        if let Err(e) = result {
            assert_eq!(e.kind(), ErrorKind::Rejected, "{reading:?}: {e:?}");
        }
        assert_eq!(txt_values(&mock), [q("foreign")], "{reading:?}");
        assert_eq!(
            remove(&client, "ours").await.unwrap(),
            RemoveOutcome::NotPresent
        );
    }
    // A missing rrset: deleted meanwhile by its owner. A server that answers `404` gives
    // `Conflict`; one that creates the rrset holds our value afterwards, with the TTL sent.
    for reading in [PatchReading::Lenient, PatchReading::MissingCreated] {
        let (mock, client) = setup().await;
        let control = mock.control();
        control.set_patch(reading);
        control.insert_rrset(ZONE, RR, "TXT", Some(600), &["\"foreign\""]);
        let hook = control.clone();
        mock.faults()
            .push(Fault::on("PATCH", TXT_RRSET).run(move || hook.delete_rrset(ZONE, RR, "TXT")));
        let result = add(&client, "ours").await;
        match reading {
            PatchReading::Lenient => {
                assert_eq!(result.unwrap_err().kind(), ErrorKind::Conflict);
                assert!(control.rrsets().is_empty());
                assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Created);
            }
            _ => {
                assert_eq!(result.unwrap(), AddOutcome::Appended);
                let rrset = control.rrset(ZONE, RR, "TXT").unwrap();
                assert_eq!(rrset.values, [q("ours")]);
                assert_eq!(rrset.ttl, Some(600));
            }
        }
    }
}

/// What a failed call says about its write (`Error::maybe_applied`): nothing may have been
/// applied when the read the operation starts with fails or the provider refuses the write;
/// the outcome is unknown when the write gets a 5xx answer, loses its connection or is answered
/// with something that contradicts it, and also when a read after the write fails, although
/// that request by itself changes nothing.
#[tokio::test]
async fn gandi_failed_call_says_whether_the_write_may_have_been_applied() {
    let (mock, client) = setup().await;
    mock.control()
        .insert_rrset(ZONE, RR, "TXT", Some(300), &["\"foreign\""]);

    // The read fails with all its attempts: no write was sent.
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).times(3).status(503));
    let e = add(&client, "ours").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!(writes(&mock), 0);

    // The provider refuses the write.
    mock.faults()
        .push(Fault::on("PATCH", TXT_RRSET).respond(400, r#"{"message":"refused"}"#));
    let e = add(&client, "ours").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");

    // The write gets a 5xx answer, or its connection breaks before an answer.
    for fault in [
        Fault::on("PATCH", TXT_RRSET).status(502),
        Fault::on("PATCH", TXT_RRSET).drop_connection(),
    ] {
        mock.faults().push(fault);
        let e = add(&client, "ours").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
        assert!(e.maybe_applied(), "{e:?}");
    }

    // The write is answered without the values, and the read that would confirm it fails. The
    // request that failed only reads; the call had written before it.
    mock.faults()
        .push(Fault::on("PATCH", TXT_RRSET).respond(200, r#"{"message":"ok"}"#));
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).skip(1).times(3).status(503));
    let e = add(&client, "ours").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");

    // The write is answered with an rrset that does not hold the value: an answer the client
    // cannot interpret, after a write.
    mock.faults().push(Fault::on("PATCH", TXT_RRSET).respond(
        200,
        r#"{"rrset_name":"_acme-challenge","rrset_type":"TXT","rrset_values":["\"foreign\""]}"#,
    ));
    let e = add(&client, "ours").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");

    // An answer that cannot be interpreted before any write has no flag.
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).respond(200, "not json"));
    let e = add(&client, "ours").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!(txt_values(&mock), [q("foreign")]);
}

/// A `200` to a `PATCH` is a success only when the rrset it states shows the change; an answer
/// without the values is confirmed by a read. A create answered with a status the reference does
/// not give for it is `Protocol`.
#[tokio::test]
async fn gandi_write_answers_are_checked() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(ZONE, RR, "TXT", Some(300), &["\"foreign\""]);
    // The answer states an rrset without the value added: nothing is claimed.
    mock.faults().push(Fault::on("PATCH", TXT_RRSET).respond(
        200,
        r#"{"rrset_name":"_acme-challenge","rrset_type":"TXT","rrset_values":["\"foreign\""]}"#,
    ));
    let e = add(&client, "ours").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    // A respelled value counts.
    mock.faults().push(
        Fault::on("PATCH", TXT_RRSET).respond(200, r#"{"rrset_values":["\"foreign\"","ours"]}"#),
    );
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    assert_eq!(txt_values(&mock), [q("foreign")]);
    // An answer without values is confirmed by a read: the value is not there.
    let reads = mock.log().count(Some("GET"), TXT_RRSET);
    mock.faults()
        .push(Fault::on("PATCH", TXT_RRSET).respond(200, r#"{"message":"ok"}"#));
    let e = add(&client, "ours").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), TXT_RRSET), reads + 2);
    // Without a fault the change is applied and the answer shows it.
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);

    // A remove whose answer still holds the value.
    mock.faults().push(
        Fault::on("PATCH", TXT_RRSET)
            .respond(200, r#"{"rrset_values":["\"foreign\"","\"ours\""]}"#),
    );
    let e = remove(&client, "ours").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    // An answer without values, the value gone after all: a success after the read.
    let hook = control.clone();
    mock.faults().push(
        Fault::on("PATCH", TXT_RRSET)
            .run(move || {
                hook.edit_rrset(ZONE, RR, "TXT", |rrset| {
                    rrset.values.retain(|v| v != "\"ours\"")
                });
            })
            .respond(200, "{}"),
    );
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(txt_values(&mock), [q("foreign")]);

    // A create answered `202`: not a documented "created".
    mock.faults()
        .push(Fault::on("POST", A_RRSET).respond(202, r#"{"message":"accepted"}"#));
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.1"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

// ---- Live (design section 12.5, TESTING_PROVIDERS.md; run only by the maintainer) --------------
//
// The five tests of the standard, by their fixed names. No run against the live API exists yet:
// every duration below is an estimate. Gandi's propagation timeout is 1200 s
// (`src/providers/gandi/meta.rs`), above five minutes, so the assumptions test asks the sets of
// one phase in one wait (TESTING_PROVIDERS.md, section 5, item 3).

/// The provider of the live tests.
const ID: ProviderId = ProviderId::Gandi;

/// The TTL the live tests write sets that change with: the smallest the client accepts, the
/// documented minimum of `rrset_ttl` (`src/providers/gandi/config.rs`). A changed or deleted set
/// can be served from caches for the TTL it had, so the smallest is used.
const LIVE_TTL: u32 = 300;

/// The TTL the changes of the TTL alone ask for.
const LIVE_RAISED_TTL: u32 = 600;

/// Name-server waits of one test that may fail before its remaining questions are not asked:
/// each failed wait lasts the whole propagation timeout (TESTING_PROVIDERS.md, section 5, item
/// 10).
const DNS_FAILURES: usize = 2;

/// One question of a batched wait: the name, the type and exactly the records expected (none:
/// the rrset is gone).
type Asked = (DomainName, RecordType, Vec<RecordData>);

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

/// A generated label below `zone`: `<prefix>-<16 hex digits>`.
fn live_label(zone: &DomainName, prefix: &str) -> DomainName {
    zone.prepend(&format!("{prefix}-{:016x}", common::live::random_u64()))
        .unwrap()
}

/// The wait for the name servers: `ZONEWRIGHT_LIVE_DNS_TIMEOUT_SECS`, else the provider's
/// default propagation timeout, as `common::live::dns` takes it.
fn live_dns_timeout() -> Duration {
    std::env::var("ZONEWRIGHT_LIVE_DNS_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_secs)
        .or(ID.meta().default_propagation_timeout)
        .unwrap_or(Duration::from_secs(300))
}

/// The TTL the client gives a set written without one: the `ttl` of the live settings, else the
/// client's default (`GandiConfig::default`).
fn live_configured_ttl() -> u32 {
    let settings = common::live::env("ZONEWRIGHT_LIVE_GANDI_SETTINGS");
    let config: GandiConfig = serde_json::from_str(&settings).unwrap();
    config.ttl.explicit().unwrap().as_secs()
}

/// Every authoritative name server of `zone` is asked every question of `expected` in every
/// round, until each answers each exactly as expected or `timeout` has passed: one wait for the
/// sets of a phase, not one per set. Prints the time each server took and, when the wait ends
/// without it, each server's answers of the last round, which tell a set still served from the
/// servers that disagree in each round (TESTING_PROVIDERS.md, section 5, item 3). `what` begins
/// each line: `dns` for a check, `observe` for an observation. `ZONEWRIGHT_LIVE_DNS=off` skips
/// it. Returns whether every server answered every question as expected.
#[cfg(feature = "inspector")]
async fn live_wait_all(
    what: &str,
    zone: &DomainName,
    expected: &[Asked],
    timeout: Duration,
) -> bool {
    use zonewright::inspector::{
        Condition, Expectation, Inspector, InspectorConfig, InspectorError, Question, Report,
        WaitOptions,
    };

    if std::env::var("ZONEWRIGHT_LIVE_DNS").is_ok_and(|v| v == "off") {
        for (name, rtype, _) in expected {
            eprintln!("live: {what}: SKIPPED for {name} {rtype} (ZONEWRIGHT_LIVE_DNS=off)");
        }
        return true;
    }
    let rows = |report: &Report| {
        for row in &report.servers {
            eprintln!(
                "live: {what}:   {:?} {:?}: satisfied={} after={:?} not_asked={:?} last \
                 round={:?}",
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
            eprintln!("live: {what}: no inspector: {e:?}");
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
            eprintln!("live: {what}: asking for {name} {rtype}, expecting exactly {records:?}");
        }
        match inspector
            .wait(zone, &expectations, &WaitOptions::new(timeout))
            .await
        {
            Ok(report) => {
                eprintln!(
                    "live: {what}: the {} sets above are as expected at every name server \
                     after {:?} ({} rounds)",
                    chunk.len(),
                    report.elapsed,
                    report.rounds
                );
                rows(&report);
            }
            Err(InspectorError::Timeout { report, .. }) => {
                eprintln!(
                    "live: {what}: the {} sets above are NOT as expected at every name server \
                     within {timeout:?}; each server's answers of the last round follow",
                    chunk.len()
                );
                rows(&report);
                all = false;
            }
            Err(e) => {
                eprintln!("live: {what}: the name servers could not be asked: {e:?}");
                all = false;
            }
        }
    }
    all
}

/// Without the `inspector` feature the name servers are not asked; the skip is printed.
#[cfg(not(feature = "inspector"))]
async fn live_wait_all(
    what: &str,
    _zone: &DomainName,
    expected: &[Asked],
    _timeout: Duration,
) -> bool {
    for (name, rtype, _) in expected {
        eprintln!("live: {what}: SKIPPED for {name} {rtype} (built without the inspector feature)");
    }
    true
}

/// One round of questions at every authoritative name server of `zone`, each answer printed: an
/// observation that judges nothing (TESTING_PROVIDERS.md, section 5, item 5).
/// `ZONEWRIGHT_LIVE_DNS=off` skips it.
#[cfg(feature = "inspector")]
async fn live_ask(zone: &DomainName, questions: &[(DomainName, RecordType)]) {
    use zonewright::inspector::{Inspector, InspectorConfig, Question};

    if std::env::var("ZONEWRIGHT_LIVE_DNS").is_ok_and(|v| v == "off") {
        eprintln!("live: observe: SKIPPED a look at the name servers (ZONEWRIGHT_LIVE_DNS=off)");
        return;
    }
    let asked: Vec<Question> = questions
        .iter()
        .map(|(name, rtype)| Question::new(name.clone(), *rtype))
        .collect();
    let inspector = match Inspector::new(InspectorConfig::default()) {
        Ok(inspector) => inspector,
        Err(e) => {
            eprintln!("live: observe: no inspector: {e:?}");
            return;
        }
    };
    match inspector.observe(zone, &asked).await {
        Ok(rows) => {
            for (server, answers) in rows {
                eprintln!(
                    "live: observe:   {:?} {:?} not_asked={:?}: {questions:?} answered {answers:?}",
                    server.name, server.addr, server.not_asked
                );
            }
        }
        Err(e) => eprintln!("live: observe: the name servers could not be asked: {e:?}"),
    }
}

/// Without the `inspector` feature the name servers are not asked; the skip is printed.
#[cfg(not(feature = "inspector"))]
async fn live_ask(_zone: &DomainName, _questions: &[(DomainName, RecordType)]) {
    eprintln!(
        "live: observe: SKIPPED a look at the name servers (built without the inspector feature)"
    );
}

/// The questions of a wait for `sets`, each exactly as it stands (`absent`: gone). An NS set
/// below the zone is a delegation, answered with a referral, and is read through the API only:
/// it is left out with a printed line (TESTING_PROVIDERS.md, section 5, item 4).
fn live_questions(test: &str, sets: &[RrSet], absent: bool) -> Vec<Asked> {
    let mut asked = Vec::new();
    for set in sets {
        if set.rtype() == RecordType::NS {
            eprintln!(
                "live: {test}: NOT APPLICABLE: the name servers for {} NS: a delegation is \
                 answered with a referral",
                set.name()
            );
            continue;
        }
        let records = if absent {
            Vec::new()
        } else {
            set.records().to_vec()
        };
        asked.push((set.name().clone(), set.rtype(), records));
    }
    asked
}

/// The connection check and the listings; writes nothing (`common::live::read_only`).
///
/// Requests: the domain listing's first page and one domain read (the check), the domain listing
/// of every page, the record listing of every page and one empty page after the last (the client
/// reads until an empty page, `src/providers/gandi/api.rs`). No name server is asked. Expected
/// duration: seconds (an estimate). Leaves nothing behind. NOT APPLICABLE: nothing. NOT COVERED:
/// a listing of more than one page, unless the zone holds more rrsets than the server's page
/// (probe P5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_gandi_read_only() {
    common::live::read_only(ID).await;
}

/// The apex test in the throwaway zone the maintainer names in `ZONEWRIGHT_LIVE_GANDI_APEX_ZONE`
/// (`common::live::apex`): refused when it equals, contains or lies within the zone of the series,
/// or when the public DNS delegates it; the steps of `common::apex::apex_steps`; everything they
/// changed put back afterwards, also when the body failed. The apex NS rrset widened by a name
/// server outside the zone and put back. The SOA is not offered (NOT APPLICABLE). No run exists:
/// about 15 requests (an estimate).
///
/// A zone without NS records at `@` (the listing holds no NS rrset at the apex) reads as the
/// three default servers (`GET …/nameservers`), and a write there would leave them as NS records
/// at `@`, which the client cannot delete (an apex NS delete is refused): a live test removes
/// everything it created, so in such a zone nothing is written, and the apex NS write is NOT
/// COVERED. The listing is the only request then.
///
/// After a rate refusal nothing more is sent, the cleanup included (`TESTING_PROVIDERS.md`, section
/// 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_gandi_apex() {
    const TEST: &str = "apex";
    let (client, zone) = common::live::apex_client(ProviderId::Gandi).await;
    let listing = match client.list_rrsets(&zone).await {
        Ok(listing) => listing,
        Err(e) => {
            common::live::note(&e);
            panic!("live: {TEST}: the listing of {zone}: {e:?}");
        }
    };
    let explicit = listing
        .rrsets
        .iter()
        .any(|set| set.rtype() == RecordType::NS && set.name() == &zone);
    if !explicit {
        eprintln!(
            "live: {TEST}: NOT COVERED: {zone} has no NS records at `@`; a write of the apex NS \
             rrset would leave records there that the client cannot delete, so nothing is written"
        );
        return;
    }
    common::live::apex(ProviderId::Gandi).await;
}

/// Two TXT values at one generated name `_zw-live-<16 hex digits>` with the value operations:
/// `Created` (a `POST`), `Appended` (a `PATCH` with `add_rrset_values`), `AlreadyPresent` (no
/// write), then `Removed` (a `PATCH` with `remove_rrset_values`), `NotPresent` (no write) and
/// `RrsetDeleted` (a `PATCH` that leaves no value, answered `204`; no `DELETE` is sent). Every
/// write goes through `common::live::settle_value`.
///
/// Requests: about 20. Name-server waits: two, each for the one TXT set (`Dns::Exact` with both
/// values after the adds, with none after the last removal), each up to 1200 s. Expected
/// duration: under a minute plus the two waits (an estimate). Leaves nothing behind: the cleanup
/// removes exactly the two values with the value operations, also when the body failed.
/// NOT APPLICABLE: nothing. NOT COVERED: nothing.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_gandi_add_and_remove() {
    const TEST: &str = "add_and_remove";
    let (client, zone) = common::live::client(ID);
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
                    || client.add_txt_value(&zone, &name, value, None),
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
            let [a, b] = &values;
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
            let both = vec![a.to_data().unwrap(), b.to_data().unwrap()];
            common::live::dns(ID, &zone, &name, RecordType::TXT, Dns::Exact(both)).await;
            assert_eq!(
                remove(0, RemoveOutcome::Removed).await.unwrap(),
                RemoveOutcome::Removed
            );
            assert_eq!(
                remove(0, RemoveOutcome::NotPresent).await.unwrap(),
                RemoveOutcome::NotPresent
            );
            let log = common::live::log();
            let mark = log.mark();
            assert_eq!(
                remove(1, RemoveOutcome::RrsetDeleted).await.unwrap(),
                RemoveOutcome::RrsetDeleted
            );
            // The last value leaves with the value-level change, never with a `DELETE`
            // (`src/providers/gandi/txt.rs`).
            assert!(
                log.since(mark).iter().all(|s| s.method != "DELETE"),
                "{:?}",
                log.since(mark)
            );
            assert_eq!(
                client
                    .get_rrset(&zone, &name, RecordType::TXT)
                    .await
                    .unwrap(),
                None
            );
            common::live::dns(ID, &zone, &name, RecordType::TXT, Dns::Exact(Vec::new())).await;
        })
    };
    let outcome = body.await;
    let outcome = common::live::body_ended(TEST, &[&name], outcome);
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

/// A record-level round trip on an A rrset at `<prefix>-<16 hex digits>`: create with TTL 300
/// (the smallest) and two records (`POST`), read, list, the name servers; a replacement without a
/// TTL that keeps one record and loses one (`PUT`, the TTL read and sent again), read back with
/// TTL 300, an unchanged repeat that sends no write, the name servers; a change of the TTL alone
/// to 600 (`PUT`), read back with the records as they were, the name servers; a delete with
/// `Expect::Matches` (`DELETE`), a read at once, the name servers. Every write goes through
/// `common::live::settle_set` or `settle_delete`.
///
/// Requests: about 20. Name-server waits: four, each for the one A set (`Dns::Exact`; empty after
/// the delete), each up to 1200 s. Expected duration: under a minute plus the four waits, of
/// which the last can last up to the 600 s the set had (an estimate). Leaves nothing behind: the
/// cleanup deletes that A rrset, the only one the test wrote, also when the body failed.
/// NOT APPLICABLE: nothing. NOT COVERED: nothing.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_gandi_record_round_trip() {
    const TEST: &str = "record_round_trip";
    let (client, zone) = common::live::client(ID);
    let name = live_label(&zone, &common::live::env("ZONEWRIGHT_LIVE_GANDI_PREFIX"));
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
            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "create",
                    &client,
                    &zone,
                    &first,
                    SetOutcome::Created,
                    || client.set_rrset(&zone, &first, Expect::Absent)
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
            // A replacement without a TTL keeps the set's.
            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "replacement",
                    &client,
                    &zone,
                    &second,
                    SetOutcome::Replaced,
                    || client.set_rrset(&zone, &second, Expect::Matches(&first))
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
            assert!(read.same_records(&second), "{read:?}");
            assert_eq!(read.ttl(), first.ttl(), "{read:?}");
            let log = common::live::log();
            let mark = log.mark();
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
            assert!(
                log.since(mark).iter().all(|s| s.method == "GET"),
                "an unchanged repeat wrote: {:?}",
                log.since(mark)
            );
            served(second.records()).await;
            // The TTL alone.
            let before = read.clone();
            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "TTL change",
                    &client,
                    &zone,
                    &third,
                    SetOutcome::Replaced,
                    || client.set_rrset(&zone, &third, Expect::Matches(&before))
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
                    || {
                        client.delete_rrset(&zone, &name, RecordType::A, Expect::Matches(&third))
                    }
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

/// The probes of the standard (`common::live::probes`), under `<prefix>-<16 hex digits>`:
///
/// - `check` of a zone the account does not hold (`zw-live-<random>.invalid`) must report it as
///   not found (the domain read answered `404`, which the client takes for "no such domain"
///   without a source: `src/providers/gandi/api.rs`), and a read in it must find nothing; the
///   statuses are printed;
/// - an AAAA set (`v6`) and an NS set (`sub`, a delegation to `ns.zw-live.example.net.`) are
///   created and read back equal;
/// - A sets with TTL 300 (`ttl-min`) and 2592000 (`ttl-max`), the documented bounds of
///   `rrset_ttl`: each is printed as written, with the TTL it reads back with, or as refused,
///   which must be `InvalidInput` or `Rejected`.
///
/// Requests: about 25. Asks no name server (TESTING_PROVIDERS.md, section 4, rule 7: the
/// assumptions test asks for what it writes). Expected duration: under a minute (an estimate).
/// Leaves nothing behind: everything it created is deleted by name and type, also when a step
/// failed. NOT APPLICABLE: nothing. NOT COVERED: nothing.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_gandi_probes() {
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

    /// True when a request since `mark` was a `DELETE`.
    fn deleted(&self, mark: usize) -> bool {
        self.since(mark)
            .iter()
            .any(|(method, _)| method == "DELETE")
    }

    /// True when the provider refused a request of the run for its rate (`429`): from then on the
    /// run sends nothing more, not even its cleanup (TESTING_PROVIDERS.md, section 4, rule 5).
    fn rate_refused(&self) -> bool {
        self.since(0).iter().any(|(_, status)| *status == Some(429))
    }
}

/// The two clients of a run: `other` has a context, and so name locks, of its own.
struct Clients {
    client: Arc<AnyProvider>,
    other: Arc<AnyProvider>,
}

/// What a run of the assumptions writes, built once for the run and for its cleanup.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    base: DomainName,
    host: DomainName,
    /// The sets of item 2, in the order they are created.
    sets: Vec<RrSet>,
    /// The values of the TXT set of item 2, also added one by one in item 8.
    txt_values: Vec<Txt>,
    txt_name: DomainName,
    value_name: DomainName,
    race_value_name: DomainName,
    refused_name: DomainName,
    raced: DomainName,
    experiment: [RrSet; 2],
    /// The TTL the client gives a set written without one: the `ttl` of the settings.
    configured_ttl: u32,
}

impl Plan {
    /// The plan of a run in `zone` under labels that begin with `prefix`. Checks that every type
    /// the capabilities call writable has a set and that nothing is written at the zone itself.
    fn new(zone: &DomainName, prefix: &str, configured_ttl: u32) -> Plan {
        let capabilities = ID.meta().capabilities;
        let base = live_label(zone, prefix);
        assert_ne!(&base, zone);
        // `prepend` takes one label, and some of the names below have two.
        let owner = |labels: &str| {
            labels
                .rsplit('.')
                .fold(base.clone(), |name, label| name.prepend(label).unwrap())
        };
        let ttl = Some(LIVE_TTL);
        let host = owner("host");
        let experiment_base = live_label(zone, prefix);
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
        // The TXT classes the client writes (`src/providers/gandi/content.rs`): 1 to 255
        // printable ASCII octets without `"` or `\`. Probe P1 has not run; the classes the
        // client refuses are item 7.
        let txt_values = vec![
            txt("zw-live-plain"),
            txt("v=spf1 include:zw-live.example.net ~all; zw=live"),
            txt("zw-live  two  spaces"),
            txt(" zw-live edge spaces "),
            txt(&"y".repeat(255)),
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
            // The one set written without a TTL: the `ttl` of the settings. Never changed.
            live_set(
                &owner("v6-default"),
                RecordType::AAAA,
                None,
                &["2001:db8::12".to_owned()],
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
            // The label itself.
            live_set(
                &base,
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
            live_set(
                &owner("sub"),
                RecordType::NS,
                ttl,
                &[host.to_string(), "ns.zw-live.example.net.".to_owned()],
            ),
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
            RrSet::new(
                txt_name.clone(),
                RecordType::TXT,
                Some(RrsetTtl::from_secs(LIVE_TTL).unwrap()),
                txt_values.iter().map(|v| v.to_data().unwrap()),
            )
            .unwrap(),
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
            value_name: owner("txt-values"),
            race_value_name: owner("txt-race"),
            refused_name: owner("refused"),
            raced: owner("race"),
            base,
            host,
            sets,
            txt_values,
            txt_name,
            experiment,
            configured_ttl,
        }
    }

    /// Every name and type a run may write at, for the announcement and the cleanup. The inputs
    /// of item 7 are refused before any write and are not in it.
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

    /// The generated labels everything of a run is below.
    fn labels(&self) -> Vec<DomainName> {
        let mut labels = vec![self.base.clone()];
        labels.extend(self.experiment[0].name().parent());
        labels
    }
}

/// What a run found: the checks that did not hold, and the name-server waits that failed.
#[derive(Default)]
struct Findings {
    failed: Vec<String>,
    dns_failures: usize,
}

impl Findings {
    /// Records `what` as `FAILED` unless `ok`; returns `ok`.
    fn note(&mut self, ok: bool, what: String) -> bool {
        if !ok {
            eprintln!("live: assumptions: FAILED: {what}");
            self.failed.push(what);
        }
        ok
    }

    /// One wait at the name servers for the sets `phase` left (`expected`). Without `dns` (the
    /// twin) every question is printed as not asked. After two failed waits the questions are
    /// printed as not asked and recorded as `FAILED` (TESTING_PROVIDERS.md, section 5, item 10).
    async fn ask(&mut self, dns: bool, zone: &DomainName, phase: &str, expected: Vec<Asked>) {
        if expected.is_empty() {
            return;
        }
        if !dns {
            for (name, rtype, _) in &expected {
                eprintln!("live: dns: NOT ASKED: {name} {rtype} (a run against the mock)");
            }
            return;
        }
        if self.dns_failures >= DNS_FAILURES {
            for (name, rtype, _) in &expected {
                eprintln!("live: dns: NOT ASKED: {name} {rtype} (two waits failed before)");
            }
            self.note(
                false,
                format!("{phase}: not asked at the name servers (two waits failed before)"),
            );
            return;
        }
        if !live_wait_all("dns", zone, &expected, live_dns_timeout()).await {
            self.dns_failures += 1;
            self.note(
                false,
                format!("{phase}: the name servers do not serve every set as expected"),
            );
        }
    }
}

/// The items of the assumptions (`TESTING_PROVIDERS.md`, section 6), run by
/// `live_gandi_assumptions` against the live API and by
/// `gandi_assumptions_steps_hold_against_the_mock` against the mock. Returns what did not hold.
/// `dns` asks the zone's name servers; without it every question is printed as not asked. The
/// documentation of the live test says what each item does.
// The output of a run is its record.
#[allow(clippy::too_many_lines)]
async fn assumptions_steps(
    plan: Plan,
    clients: Clients,
    requests: Requests,
    dns: bool,
) -> Vec<String> {
    const TEST: &str = "assumptions";

    let capabilities = ID.meta().capabilities;
    let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
        panic!("the client's record types are not a list");
    };
    let Clients { client, other } = clients;
    let Plan {
        zone,
        base,
        host,
        sets,
        txt_values,
        txt_name,
        value_name,
        race_value_name,
        refused_name,
        raced,
        experiment,
        configured_ttl,
    } = plan;
    let owner = |labels: &str| {
        labels
            .rsplit('.')
            .fold(base.clone(), |name, label| name.prepend(label).unwrap())
    };
    let secs = |n: u32| Some(RrsetTtl::from_secs(n).unwrap());
    let ttl = Some(LIVE_TTL);
    let mut findings = Findings::default();
    eprintln!("live: {TEST}: works below {base}");

    // 1. The zone itself, read only; a zone the account does not hold; a name without a set.
    let missing = dn(&format!(
        "zw-live-{:016x}.invalid",
        common::live::random_u64()
    ));
    let mark = requests.mark();
    let report = client.check([&zone, &missing]).await.unwrap();
    eprintln!(
        "live: {TEST}: check of the zone and of a zone the account does not hold: {report:?}, \
         sent {}",
        requests.sent(mark)
    );
    assert!(
        report.credentials_verified && report.zones[0].found,
        "{report:?}"
    );
    // The client takes a `404` of the domain read for "no such domain", without a source
    // (`src/providers/gandi/api.rs`, `Api::domain`).
    findings.note(
        !report.zones[1].found,
        format!("a zone the account does not hold is reported as found: {report:?}"),
    );
    let mark = requests.mark();
    let read = client.get_rrset(&missing, &missing, RecordType::A).await;
    eprintln!(
        "live: {TEST}: a read in a zone the account does not hold: {read:?}, sent {}",
        requests.sent(mark)
    );
    findings.note(
        matches!(&read, Err(e) if e.kind() == ErrorKind::ZoneNotFound),
        format!("a read in a zone the account does not hold is not ZoneNotFound: {read:?}"),
    );
    let absent = owner("absent");
    let mark = requests.mark();
    let read = client.get_rrset(&zone, &absent, RecordType::A).await;
    eprintln!(
        "live: {TEST}: a read of {absent} A, which nobody wrote: {read:?}, sent {}",
        requests.sent(mark)
    );
    findings.note(
        matches!(read, Ok(None)),
        format!("a read of a set nobody wrote: {read:?}"),
    );
    // Whether the API lists an SOA or the zone's NS rrset is not documented
    // (`src/providers/gandi/records.rs`): observations.
    let mark = requests.mark();
    let soa = client.get_rrset(&zone, &zone, RecordType::SOA).await;
    eprintln!(
        "live: {TEST}: the zone's SOA reads as {soa:?}, sent {} (SOA is not a type the client \
         writes; whether the API lists one is not documented)",
        requests.sent(mark)
    );
    findings.note(
        !matches!(&soa, Err(e) if e.kind() != ErrorKind::UnsupportedRecordType),
        format!("a read of the zone's SOA failed: {soa:?}"),
    );
    let mark = requests.mark();
    let apex_ns = client.get_rrset(&zone, &zone, RecordType::NS).await;
    eprintln!(
        "live: {TEST}: the zone's NS rrset reads as {apex_ns:?}, sent {}",
        requests.sent(mark)
    );
    match &apex_ns {
        Ok(Some(set)) => {
            findings.note(
                set.records().iter().all(RecordData::is_canonical),
                format!("the zone's NS rrset holds non-canonical data: {set:?}"),
            );
            if dns {
                eprintln!(
                    "live: {TEST}: the zone's NS rrset at the name servers, one round (an \
                     observation); the API lists {:?}",
                    set.records()
                );
                live_ask(&zone, &[(zone.clone(), RecordType::NS)]).await;
            } else {
                eprintln!("live: dns: NOT ASKED: {zone} NS (a run against the mock)");
            }
        }
        Ok(None) => eprintln!("live: {TEST}: the API lists no NS rrset at the zone"),
        Err(e) => {
            findings.note(
                matches!(
                    e.kind(),
                    ErrorKind::InvalidInput | ErrorKind::UnsupportedRecordType
                ),
                format!("a read of the zone's NS rrset failed: {e:?}"),
            );
        }
    }

    // 2. Every set: created, read back equal and canonical, unchanged on a repeat.
    let mut written: Vec<RrSet> = Vec::new();
    // The sets written without a TTL: the listing's TTL is not compared for them.
    let mut untimed: Vec<(DomainName, RecordType)> = Vec::new();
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
            continue;
        }
        let mark = requests.mark();
        let read = client.get_rrset(&zone, name, rtype).await;
        eprintln!(
            "live: {TEST}: read {name} {rtype}: {read:?}, sent {}",
            requests.sent(mark)
        );
        // The set as it stands, with the TTL the API states for a set written without one.
        let stands = match &read {
            Ok(Some(read)) => set.clone().with_ttl(read.ttl()),
            _ => set.clone(),
        };
        written.push(stands);
        if set.ttl().is_none() {
            untimed.push((name.clone(), rtype));
        }
        // Names in values must come back with their trailing dot, TXT as one of the forms the
        // client reads (`src/providers/gandi/content.rs`): canonical data.
        let equal = matches!(&read, Ok(Some(read)) if read.same_records(set)
                    && read.records().iter().all(RecordData::is_canonical));
        findings.note(
            equal,
            format!("{name} {rtype} does not read back as written: {read:?}"),
        );
        if let Ok(Some(read)) = &read {
            let asked = set.ttl().or(secs(configured_ttl));
            findings.note(
                read.ttl() == asked,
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
            format!("a repeat of {name} {rtype} is not unchanged without a write: {repeat:?}"),
        );
    }
    // Two creates of one name and type by clients that do not share a lock. The slower create
    // meets the rrset of the faster: the documented `409` (other values), which the client
    // reports as `Conflict` (`src/providers/gandi/rrset.rs`).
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
        findings.note(
            matches!(outcome, Ok(SetOutcome::Created | SetOutcome::Replaced))
                || matches!(outcome, Err(e) if e.kind() == ErrorKind::Conflict),
            format!("a racing create of {raced} A: {outcome:?}"),
        );
    }
    findings.note(
        a.is_ok() || b.is_ok(),
        format!("neither racing create of {raced} A held"),
    );
    match client.get_rrset(&zone, &raced, RecordType::A).await {
        Ok(Some(raced_set)) => {
            eprintln!("live: {TEST}: after the race {raced} A reads {raced_set:?}");
            findings.note(
                raced_set.same_records(&first) || raced_set.same_records(&second),
                format!("after the race {raced} A holds neither set whole: {raced_set:?}"),
            );
            written.push(raced_set);
        }
        other => {
            findings.note(false, format!("after the race {raced} A reads {other:?}"));
        }
    }
    if requests.rate_refused() {
        findings.note(
            false,
            "the provider refused a request for its rate".to_owned(),
        );
        return findings.failed;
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
            }
            eprintln!(
                "live: {TEST}: the listing holds an SOA rrset: {} (an observation)",
                listing.rrsets.iter().any(|l| l.rtype() == RecordType::SOA)
            );
            let listed: Vec<&RrSet> = listing
                .rrsets
                .iter()
                .filter(|l| l.name().is_within(&base))
                .collect();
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
                let (name, rtype) = (set.name(), set.rtype());
                let timed = !untimed.contains(&(name.clone(), rtype));
                findings.note(
                    listed.iter().any(|l| {
                        l.name() == name
                            && l.rtype() == rtype
                            && l.same_records(set)
                            && (!timed || l.ttl() == set.ttl())
                    }),
                    format!("{name} {rtype} is not in the listing as written"),
                );
            }
            findings.note(
                listed.len() == written.len(),
                format!(
                    "the listing holds {} rrsets under the label, {} were written",
                    listed.len(),
                    written.len()
                ),
            );
        }
        Err(e) => {
            findings.note(false, format!("the listing failed: {e:?}"));
        }
    }

    // 4. The name servers: one wait for every set written, the wildcard asked by its own name.
    findings
        .ask(
            dns,
            &zone,
            "the creates",
            live_questions(TEST, &written, false),
        )
        .await;

    // 5. Replacements without a TTL, which keep the set's, each read back; then one wait. A
    // replacement that held takes the place of its set in `written`.
    let mut txt_changed: Vec<String> = txt_values
        .iter()
        .skip(1)
        .map(|v| v.to_data().unwrap().as_str().to_owned())
        .collect();
    txt_changed.push("\"zw-live-changed\"".to_owned());
    let replacements = [
        // One member kept, one lost.
        live_set(
            &host,
            RecordType::A,
            None,
            &["192.0.2.2".to_owned(), "192.0.2.3".to_owned()],
        ),
        // A target change: outside the zone to inside it.
        live_set(
            &owner("alias"),
            RecordType::CNAME,
            None,
            &[host.to_string()],
        ),
        // A priority alone.
        live_set(
            &base,
            RecordType::MX,
            None,
            &[format!("30 {host}"), "20 mx.example.net.".to_owned()],
        ),
        // A port alone.
        live_set(
            &owner("_svc._tcp"),
            RecordType::SRV,
            None,
            &[
                format!("10 20 5070 {host}"),
                "20 0 5061 sip.example.net.".to_owned(),
            ],
        ),
        // One TXT value changed.
        live_set(&txt_name, RecordType::TXT, None, &txt_changed),
    ];
    let mut replaced: Vec<RrSet> = Vec::new();
    for after in &replacements {
        let (name, rtype) = (after.name(), after.rtype());
        let Some(position) = written
            .iter()
            .position(|w| w.name() == name && w.rtype() == rtype)
        else {
            eprintln!("live: dns: NOT ASKED: {name} {rtype} as replaced (its create failed)");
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
        findings.note(
            ok,
            format!("the replacement of {name} {rtype} did not hold"),
        );
        if let Ok(Some(read)) = &read {
            findings.note(
                read.ttl() == secs(LIVE_TTL),
                format!(
                    "{name} {rtype} replaced without a TTL reads {:?}, the set had {LIVE_TTL}",
                    read.ttl()
                ),
            );
        }
        if !ok {
            eprintln!("live: dns: NOT ASKED: {name} {rtype} as replaced (the replacement failed)");
            continue;
        }
        let now = after.clone().with_ttl(secs(LIVE_TTL));
        if let Some(slot) = written.get_mut(position) {
            *slot = now.clone();
        }
        replaced.push(now);
    }
    findings
        .ask(
            dns,
            &zone,
            "the replacements",
            live_questions(TEST, &replaced, false),
        )
        .await;

    // 6. A change of the TTL alone, on one set of every writable type; then one wait.
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a change from the provider's default TTL to a number and \
         back: the client offers no provider's default (it always sends a number)"
    );
    let mut retuned_types = Vec::new();
    let mut retuned_sets: Vec<RrSet> = Vec::new();
    for (name, rtype) in [
        (host.clone(), RecordType::A),
        (owner("v6"), RecordType::AAAA),
        (owner("alias-in"), RecordType::CNAME),
        (owner("mx-apex"), RecordType::MX),
        (owner("sub"), RecordType::NS),
        (owner("_apex._tcp"), RecordType::SRV),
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
            eprintln!("live: dns: NOT ASKED: {name} {rtype} after the TTL change (it failed)");
            continue;
        }
        retuned_types.push(rtype);
        if let Some(slot) = written.get_mut(position) {
            *slot = retuned.clone();
        }
        retuned_sets.push(retuned);
    }
    for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
        findings.note(
            retuned_types.contains(rtype),
            format!("no TTL change of a set of type {rtype} held"),
        );
    }
    findings
        .ask(
            dns,
            &zone,
            "the changes of the TTL alone",
            live_questions(TEST, &retuned_sets, false),
        )
        .await;
    if requests.rate_refused() {
        findings.note(
            false,
            "the provider refused a request for its rate".to_owned(),
        );
        return findings.failed;
    }

    // 7. What the client refuses before any write (reads are allowed): `InvalidInput` or
    // `UnsupportedRecordType`, and no write in the request record since the item began.
    // A name outside the zone has an error kind of its own, `NameOutsideZone`.
    fn refused<T>(outcome: &Result<T, Error>) -> bool {
        matches!(outcome, Err(e) if matches!(
            e.kind(),
            ErrorKind::InvalidInput
                | ErrorKind::UnsupportedRecordType
                | ErrorKind::NameOutsideZone
        ))
    }
    // The TXT classes the client does not write (`src/providers/gandi/content.rs`), through
    // both operations.
    for (what, value) in [
        ("a TXT value with a double quote", txt("zw-live say \"hi\"")),
        (
            "a TXT value wrapped in double quotes",
            txt("\"zw-live in quotes\""),
        ),
        ("a TXT value with a backslash", txt("zw-live back\\slash")),
        ("a TXT value outside ASCII", txt("zw-live-café")),
        ("a TXT value with a tab", txt("zw-live\ttab")),
        ("a TXT value of 256 octets", txt(&"z".repeat(256))),
        ("an empty TXT value", txt("")),
    ] {
        let set = RrSet::new(
            refused_name.clone(),
            RecordType::TXT,
            secs(LIVE_TTL),
            [value.to_data().unwrap()],
        )
        .unwrap();
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(&zone, &set, Expect::Any).await;
        eprintln!(
            "live: {TEST}: {what} through set_rrset: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        findings.note(
            refused(&outcome) && !requests.wrote(mark),
            format!("{what} was not refused by set_rrset before a write: {outcome:?}"),
        );
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client
            .add_txt_value(&zone, &refused_name, &value, secs(LIVE_TTL))
            .await;
        eprintln!(
            "live: {TEST}: {what} through add_txt_value: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        findings.note(
            refused(&outcome) && !requests.wrote(mark),
            format!("{what} was not refused by add_txt_value before a write: {outcome:?}"),
        );
    }
    let outside = dn("zw-live-outside.example.net");
    let refusals = [
        (
            "an A set at a name outside the zone",
            live_set(&outside, RecordType::A, ttl, &["192.0.2.40".to_owned()]),
        ),
        (
            "an A set with TTL 299, below the documented minimum",
            live_set(
                &refused_name,
                RecordType::A,
                Some(299),
                &["192.0.2.40".to_owned()],
            ),
        ),
        (
            "an A set with TTL 2592001, above the documented maximum",
            live_set(
                &refused_name,
                RecordType::A,
                Some(2_592_001),
                &["192.0.2.40".to_owned()],
            ),
        ),
        (
            "an A set with the provider's default TTL, which the client does not offer",
            RrSet::new(
                refused_name.clone(),
                RecordType::A,
                Some(RrsetTtl::ProviderDefault),
                [rd(RecordType::A, "192.0.2.40")],
            )
            .unwrap(),
        ),
        (
            "a null MX (the root as the target)",
            live_set(&refused_name, RecordType::MX, ttl, &["0 .".to_owned()]),
        ),
        (
            "an SRV with the root as the target",
            live_set(&refused_name, RecordType::SRV, ttl, &["0 0 0 .".to_owned()]),
        ),
        (
            "a CAA set, a type the client lists and does not write",
            live_set(
                &refused_name,
                RecordType::CAA,
                ttl,
                &["0 issue \"ca.example.net\"".to_owned()],
            ),
        ),
        (
            "a TLSA set, a type the client lists and does not write",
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
        findings.note(
            refused(&outcome) && !requests.wrote(mark),
            format!("{what} was not refused before a write: {outcome:?}"),
        );
    }
    for (what, name, ttl) in [
        ("a TXT value at a name outside the zone", &outside, ttl),
        (
            "a TXT value with TTL 299, below the documented minimum",
            &refused_name,
            Some(299),
        ),
    ] {
        let value = txt("zw-live-refused");
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client
            .add_txt_value(
                &zone,
                name,
                &value,
                ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
            )
            .await;
        eprintln!(
            "live: {TEST}: {what} through add_txt_value: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        findings.note(
            refused(&outcome) && !requests.wrote(mark),
            format!("{what} was not refused by add_txt_value before a write: {outcome:?}"),
        );
    }

    // 8. TXT value operations, in two phases with one wait each: the adds, then the removals.
    let txt_now = written
        .iter()
        .find(|w| w.name() == &txt_name && w.rtype() == RecordType::TXT)
        .cloned();
    let joined = txt("zw-live joined; value");
    let mut adds: Vec<Asked> = Vec::new();
    // A value joins the set the record level wrote: a `PATCH` that carries the TTL read, which
    // must stay as it was (`src/providers/gandi/txt.rs`).
    let mut joined_held = false;
    if let Some(txt_now) = &txt_now {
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
        let mut with: Vec<RecordData> = txt_now.records().to_vec();
        with.push(joined.to_data().unwrap());
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: with the value {txt_name} TXT reads {read:?}");
        joined_held = findings.note(
            matches!(added, Ok(AddOutcome::Appended)),
            format!("a value added to the TXT set: {added:?}"),
        ) & findings.note(
            matches!(&read, Ok(Some(read)) if read.records().len() == with.len()
                && with.iter().all(|r| read.contains(r))),
            "the TXT set does not hold its values and the added one".to_owned(),
        );
        if let Ok(Some(read)) = &read {
            findings.note(
                read.ttl() == txt_now.ttl(),
                format!(
                    "the value-level add changed the TTL of {txt_name} TXT from {:?} to {:?}",
                    txt_now.ttl(),
                    read.ttl()
                ),
            );
        }
        if joined_held {
            adds.push((txt_name.clone(), RecordType::TXT, with));
        }
    }
    // The values of item 2 one by one at a name of their own.
    let mut added_all = true;
    for (index, value) in txt_values.iter().enumerate() {
        let expected = if index == 0 {
            AddOutcome::Created
        } else {
            AddOutcome::Appended
        };
        let mark = requests.mark();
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
        eprintln!(
            "live: {TEST}: add value {index} at {value_name}: {added:?}, sent {}",
            requests.sent(mark)
        );
        added_all &= findings.note(
            matches!(&added, Ok(outcome) if *outcome == expected),
            format!("add value {index} at {value_name}: {added:?}"),
        );
    }
    let values_data: Vec<RecordData> = txt_values.iter().map(|v| v.to_data().unwrap()).collect();
    let read = client.get_rrset(&zone, &value_name, RecordType::TXT).await;
    eprintln!("live: {TEST}: the values at {value_name} read {read:?}");
    added_all &= findings.note(
        matches!(&read, Ok(Some(read)) if read.records().len() == values_data.len()
            && values_data.iter().all(|d| read.contains(d))
            && read.ttl() == secs(LIVE_TTL)),
        format!("the values at {value_name} do not read back as added, with TTL {LIVE_TTL}"),
    );
    if added_all {
        adds.push((value_name.clone(), RecordType::TXT, values_data.clone()));
    }
    // Two clients of different contexts add one value at once. The slower create meets the
    // rrset of the faster with the same values: the documented `200` ("Same record already
    // exists"), which the client reports as `Conflict` (`src/providers/gandi/rrset.rs`).
    let raced_value = txt("zw-live raced value");
    let mark = requests.mark();
    let (a, b) = tokio::join!(
        common::live::settle_value(
            TEST,
            "racing add",
            &client,
            &zone,
            &race_value_name,
            &raced_value,
            true,
            AddOutcome::Created,
            || client.add_txt_value(&zone, &race_value_name, &raced_value, secs(LIVE_TTL))
        ),
        common::live::settle_value(
            TEST,
            "racing add",
            &other,
            &zone,
            &race_value_name,
            &raced_value,
            true,
            AddOutcome::Created,
            || other.add_txt_value(&zone, &race_value_name, &raced_value, secs(LIVE_TTL))
        ),
    );
    eprintln!(
        "live: {TEST}: two adds of one value at {race_value_name} at once gave {a:?} and {b:?}, \
         sent {}",
        requests.sent(mark)
    );
    for outcome in [&a, &b] {
        findings.note(
            matches!(
                outcome,
                Ok(AddOutcome::Created | AddOutcome::AlreadyPresent)
            ) || matches!(outcome, Err(e) if e.kind() == ErrorKind::Conflict),
            format!("a racing add at {race_value_name}: {outcome:?}"),
        );
    }
    let raced_data = raced_value.to_data().unwrap();
    let read = client
        .get_rrset(&zone, &race_value_name, RecordType::TXT)
        .await;
    eprintln!("live: {TEST}: after the race {race_value_name} TXT reads {read:?}");
    let raced_held = findings.note(
        matches!(&read, Ok(Some(read)) if read.records() == [raced_data.clone()]),
        format!("after the race {race_value_name} does not hold the value once: {read:?}"),
    );
    if raced_held {
        adds.push((race_value_name.clone(), RecordType::TXT, vec![raced_data]));
    }
    findings.ask(dns, &zone, "the TXT value adds", adds).await;
    let mut removals: Vec<Asked> = Vec::new();
    if let Some(txt_now) = &txt_now
        && joined_held
    {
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
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        let ok = findings.note(
            matches!(removed, Ok(RemoveOutcome::Removed)),
            format!("the value removed from the TXT set: {removed:?}"),
        ) & findings.note(
            matches!(&read, Ok(Some(read)) if read == txt_now),
            format!("after the removal the TXT set reads {read:?}, not as before the add"),
        );
        if ok {
            removals.push((
                txt_name.clone(),
                RecordType::TXT,
                txt_now.records().to_vec(),
            ));
        }
    }
    if added_all {
        let mut removed_all = true;
        for (index, value) in txt_values.iter().enumerate() {
            let last = index + 1 == txt_values.len();
            let expected = if last {
                RemoveOutcome::RrsetDeleted
            } else {
                RemoveOutcome::Removed
            };
            let mark = requests.mark();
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
            eprintln!(
                "live: {TEST}: remove value {index} at {value_name}: {removed:?}, sent {}",
                requests.sent(mark)
            );
            removed_all &= findings.note(
                matches!(&removed, Ok(outcome) if *outcome == expected),
                format!("remove value {index} at {value_name}: {removed:?}"),
            );
            if last {
                // The last value leaves with the value-level change, which the API answers
                // `204` with no rrset left; no `DELETE` is sent (`src/providers/gandi/txt.rs`).
                removed_all &= findings.note(
                    !requests.deleted(mark),
                    format!("the removal of the last value at {value_name} sent a DELETE"),
                );
            }
        }
        let read = client.get_rrset(&zone, &value_name, RecordType::TXT).await;
        removed_all &= findings.note(
            matches!(read, Ok(None)),
            format!("after the removals {value_name} TXT reads {read:?}"),
        );
        if removed_all {
            removals.push((value_name.clone(), RecordType::TXT, Vec::new()));
        }
    }
    if raced_held {
        let removed = common::live::settle_value(
            TEST,
            "removal",
            &client,
            &zone,
            &race_value_name,
            &raced_value,
            false,
            RemoveOutcome::RrsetDeleted,
            || client.remove_txt_value(&zone, &race_value_name, &raced_value),
        )
        .await;
        eprintln!("live: {TEST}: the raced value removed: {removed:?}");
        if findings.note(
            matches!(removed, Ok(RemoveOutcome::RrsetDeleted)),
            format!("the raced value removed: {removed:?}"),
        ) {
            removals.push((race_value_name.clone(), RecordType::TXT, Vec::new()));
        }
    }
    findings
        .ask(dns, &zone, "the TXT value removals", removals)
        .await;
    if requests.rate_refused() {
        findings.note(
            false,
            "the provider refused a request for its rate".to_owned(),
        );
        return findings.failed;
    }

    // 11. The experiment starts: its name asked for before it exists, then it and a wildcard
    // next to it created. They are observed during the wait of item 9.
    let mut experiment_written: Vec<RrSet> = Vec::new();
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
        if findings.note(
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
        let ok = if name == &txt_name {
            // Two clients that do not share a lock: both read the rrset, both delete it, and
            // the slower one may be answered `404`, which the client confirms by a read
            // (`src/providers/gandi/rrset.rs`).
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
                done(&a) && done(&b),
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
        if ok && gone {
            deleted.push(set.clone());
        } else {
            eprintln!("live: dns: NOT ASKED: the absence of {name} {rtype} (its delete failed)");
        }
    }
    eprintln!("live: {TEST}: a read at once after each delete found nothing, unless noted above");
    if requests.rate_refused() {
        findings.note(
            false,
            "the provider refused a request for its rate".to_owned(),
        );
        return findings.failed;
    }

    // 9, at the name servers: one wait for the absence of every deleted set, and the experiment
    // observed during it (11), so that it adds no wait of its own.
    let gone = live_questions(TEST, &deleted, true);
    let observed = async {
        if !dns {
            for set in &experiment_written {
                eprintln!(
                    "live: observe: NOT ASKED: {} A (a run against the mock)",
                    set.name()
                );
            }
            return;
        }
        eprintln!(
            "live: {TEST}: experiment: observed from {:?} after the creates",
            experiment_created.elapsed()
        );
        let expected: Vec<Asked> = experiment_written
            .iter()
            .map(|s| (s.name().clone(), s.rtype(), s.records().to_vec()))
            .collect();
        live_wait_all("observe", &zone, &expected, live_dns_timeout()).await;
        eprintln!(
            "live: {TEST}: experiment: observed until {:?} after the creates",
            experiment_created.elapsed()
        );
    };
    let ((), ()) = tokio::join!(findings.ask(dns, &zone, "the deletes", gone), observed);
    // The experiment's sets are deleted; their removal is not waited for.
    for set in &experiment_written {
        let outcome = common::live::settle_delete(
            TEST,
            "delete",
            &client,
            &zone,
            set.name(),
            set.rtype(),
            DeleteOutcome::Deleted,
            || client.delete_rrset(&zone, set.name(), set.rtype(), Expect::Matches(set)),
        )
        .await;
        findings.note(
            matches!(outcome, Ok(DeleteOutcome::Deleted)),
            format!("experiment: delete {} A: {outcome:?}", set.name()),
        );
    }
    eprintln!("live: {TEST}: {} requests in all", requests.since(0).len());
    findings.failed
}

/// Exercises everything the client assumes (TESTING_PROVIDERS.md, section 6) in the zone
/// `ZONEWRIGHT_LIVE_GANDI_ZONE` under one generated label `<ZONEWRIGHT_LIVE_GANDI_PREFIX>-<16 hex
/// digits>`, the experiment under a second one; it writes nothing at the zone itself. Every item
/// prints what it met (`live: assumptions: ...`); a check that does not hold is printed as
/// `FAILED`, the run goes on, and the test fails at its end with the list. Its items are
/// `assumptions_steps`, which `gandi_assumptions_steps_hold_against_the_mock` runs against the
/// mock in the default test run. Every write goes through `common::live::settle` and its
/// variants. Expectations come from the client's sources (`src/providers/gandi/`); where they
/// leave an outcome open, the item prints it.
///
/// Every set that changes is written with TTL 300, the smallest the client accepts; one AAAA set
/// is written without a TTL and must read back with the `ttl` of the settings (300 when they have
/// none).
///
/// 1. The zone itself, read only: `check` of the zone and of a zone the account does not hold
///    (`found == false`: the domain read answered `404`, an assumption of `Api::domain`); a read
///    in that zone (`ZoneNotFound`) and of a set nobody wrote (`None`); the SOA and the zone's NS
///    rrset as the client reads them (whether the API lists them is not documented: printed);
///    the NS rrset at the name servers, one round, as an observation.
/// 2. One rrset or more of every type the capabilities call writable (A, AAAA, CNAME, MX, NS,
///    SRV, TXT), each created with `Expect::Absent` (`POST`), read back equal and canonical (names
///    in values with their trailing dot, TXT in a form the client reads) with the TTL written,
///    and `Unchanged` without a write when set again:
///    - names: the label itself (MX), a name below it, a wildcard (`*` sent as `%2A`, an
///      assumption of `api.rs`), `_svc._tcp` (SRV);
///    - two members in the A, AAAA, MX, NS, SRV and TXT sets;
///    - CNAME, MX, NS and SRV targets outside the zone, inside it (`host`, given an address
///      first) and the zone itself;
///    - TXT in the classes the client writes: plain, spaces and `;` inside, two spaces in a row,
///      spaces at both ends, exactly 255 octets;
///    - two creates of one A set at once by two clients of different contexts: the slower meets
///      the documented `409`, so each gives `Created`, `Replaced` or `Conflict`, one holds, and
///      the set holds one of the two whole.
/// 3. `list_rrsets` holds every one of those sets under the same name and type with the same
///    records (the TTL compared where it was written), and nothing else under the label; what it
///    skipped, whether it holds an SOA, and the number of listing requests are printed.
/// 4. The name servers serve exactly each set: one wait for all of them, the wildcard asked by
///    its own name.
/// 5. Replacements without a TTL (`PUT`), which keep the set's: an A set that keeps one member and
///    loses one, a CNAME target, an MX priority alone, an SRV port alone, one TXT value changed.
///    Each is read back with TTL 300; then one wait.
/// 6. A change of the TTL alone, to 600, on a set of every writable type, read back with the
///    records as they were; then one wait.
/// 7. What the client refuses before any write: TXT values with a double quote, wrapped in double
///    quotes, with a backslash, outside ASCII, with a tab, of 256 octets, and empty, through
///    `set_rrset` and `add_txt_value`; an A set at a name outside the zone, with TTL 299, with
///    TTL 2592001 and with the provider's default TTL; a null MX; an SRV with the root target; a
///    CAA and a TLSA set (types the client lists and does not write), through `set_rrset`; a TXT
///    value at a name outside the zone and with TTL 299 through `add_txt_value`. Each must be
///    `InvalidInput`, `UnsupportedRecordType` or (a name outside the zone) `NameOutsideZone`,
///    with no write in the request record. The NS
///    rrset at the zone under `Expect::Any` and the SOA are refused too, but a test never writes
///    at the apex: the mock tests cover them.
/// 8. TXT value operations, in two phases with one wait each. The adds: a value joins the TXT
///    set the record level wrote (`PATCH`, which carries the TTL read; the TTL must stay 600);
///    the values of item 2 added one by one at a name of their own (`POST`, then `PATCH`), read
///    back with TTL 300; two clients of different contexts adding one value at once (the slower
///    create meets the documented `200` for the same values: `Created`, `AlreadyPresent` or
///    `Conflict`), after which the name holds the value once. The removals: the joined value
///    leaves (the set reads as before), the values leave one by one (the last with a `PATCH`
///    answered `204`, no `DELETE`), the raced value leaves.
/// 9. Deletes: the TXT set by two clients of different contexts at once (the slower one may be
///    answered `404`, which the client confirms by a read: an assumption of `api.rs`), every
///    other set by one client with `Expect::Matches`; a read at once after each finds nothing;
///    then one wait for the absence of every set whose delete held.
/// 10. The client's assumptions (`grep` of `src/providers/gandi/`, TESTING_PROVIDERS.md, section
///     2.1, item 4): `*` in a path taken as `%2A` (items 2 to 4, 9); a `404` of the domain read
///     for a domain the account does not hold (item 1); a `404` of a `DELETE` for a missing
///     rrset (item 9, when the race produces it).
/// 11. Last, an experiment that only prints and cannot fail the test (only the API's answers
///     can), under the second label: the name servers are asked once for an A set at
///     `asked-first` before it exists; then it and a wildcard next to it are created, observed
///     during the wait of item 9 for up to the propagation timeout with the time every server
///     took printed, and deleted; their removal is not waited for.
///
/// NOT APPLICABLE: the name servers for an NS set below the zone (a delegation, answered with a
/// referral); a change from the provider's default TTL to a number and back (the client offers
/// no provider's default); CAA, TLSA, PTR, HTTPS, SVCB, DNAME, ALIAS and the other types of the
/// API's list as written sets (the client does not write them: no source gives their value
/// form).
///
/// NOT COVERED, because a run of the client cannot show it: a `PATCH` that adds a value the
/// rrset holds, removes one it does not hold, or addresses a missing rrset, and the `404` the
/// client takes for "the rrset is gone" (the client sends these only when another writer changed
/// the rrset between its read and its write; the mock tests cover how the client handles each
/// reading); the status of a refused request body (`400` or `422`, an assumption of
/// `Api::refusal`: the client refuses before any request what it knows the API refuses, probes
/// P1 and P3 record what the API answers); what the API does with an rrset written without
/// `rrset_ttl` (the client always sends one); a listing of more than one page (probe P5); the
/// rate limit (probe P6); a token that is wrong, expired or without permission (`403`).
///
/// About 260 requests and eight questions to the name servers: six batched waits (up to 32 sets
/// each), each usually answered within seconds and waited for at most 1200 s, one round for the
/// zone's NS rrset and one for the experiment's first question. Expected duration 5 to 10
/// minutes, plus whatever the waits take beyond seconds (an estimate: no run exists).
/// Everything it created is deleted afterwards by name and type, also when a step failed; it
/// touches nothing else and leaves nothing behind.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_gandi_assumptions() {
    const TEST: &str = "assumptions";
    let (client, zone) = common::live::client(ID);
    // A second client with a context, and so with name locks, of its own.
    let (other, _) = common::live::client(ID);
    let prefix = common::live::env("ZONEWRIGHT_LIVE_GANDI_PREFIX");
    let plan = Plan::new(&zone, &prefix, live_configured_ttl());
    let created = plan.created();
    let announced: Vec<&DomainName> = created.iter().map(|(name, _)| name).collect();
    common::live::announce(TEST, &announced);
    let body = tokio::spawn(assumptions_steps(
        plan,
        Clients {
            client: client.clone(),
            other,
        },
        Requests::Live,
        true,
    ));
    let outcome = body.await;
    let outcome = common::live::body_ended(TEST, &announced, outcome);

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

/// The twin of `live_gandi_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2): the same
/// items against the mock, without the name servers, on a domain with an NS rrset at its apex.
/// Every item holds, and after the cleanup no rrset is left under the labels.
#[tokio::test]
async fn gandi_assumptions_steps_hold_against_the_mock() {
    let mock = GandiMock::start(Seed::standard()).await;
    // The NS rrset at the apex, which the first item reads.
    mock.control().insert_rrset(
        ZONE,
        "@",
        "NS",
        Some(10_800),
        &["ns1.example.net.", "ns2.example.net."],
    );
    let build = || {
        Arc::new(
            AnyProvider::from_json(
                ID,
                &json!({ "base_url": mock.base_url() }).to_string(),
                &SecretString::from(json!({ "personal_access_token": TOKEN }).to_string()),
                // A context each, as two processes would have: the clients share no name
                // locks, so the items of two clients at once race as in the live run.
                &context(),
            )
            .unwrap(),
        )
    };
    let client = build();
    let plan = Plan::new(&zone(), "zwlive", 300);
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
    let left: Vec<String> = mock
        .control()
        .rrsets()
        .into_iter()
        .filter(|r| r.name != "@")
        .map(|r| format!("{}.{}", r.name, r.zone))
        .filter(|owner| labels.iter().any(|label| dn(owner).is_within(label)))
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

    use super::{NAME, add, rrset, setup};
    use crate::common::link::{ask, is_absent, rd, txt, txt_round_trip, values};

    /// A value written through the client is served over DNS, and gone when removed.
    #[tokio::test]
    async fn gandi_txt_value_is_served_over_dns() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        txt_round_trip(&mock, &client, &dns).await;
    }

    /// Names inside values are published fully qualified.
    #[tokio::test]
    async fn gandi_names_in_values_are_served_fully_qualified() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        let zone = crate::common::dn("example.org");
        for set in [
            rrset(
                "alias.example.org",
                RecordType::CNAME,
                Some(300),
                &["target.example.net."],
            ),
            rrset(
                "example.org",
                RecordType::MX,
                Some(300),
                &["10 mail.example.org."],
            ),
        ] {
            client.set_rrset(&zone, &set, Expect::Any).await.unwrap();
        }
        link.settled().await;
        assert_eq!(link.skipped(), 0);
        for (name, rtype, text) in [
            (
                "alias.example.org",
                RecordType::CNAME,
                "target.example.net.",
            ),
            ("example.org", RecordType::MX, "10 mail.example.org."),
        ] {
            assert_eq!(
                values(ask(dns.addr(), name, rtype).await),
                [rd(rtype, text)],
                "{name} {rtype}"
            );
        }
        assert!(mock.published().zones.contains(&"example.org".to_owned()));
    }

    /// `reset` returns the mock to its seed: the record is gone from the mock and from DNS, the
    /// request log is empty, and the client works again.
    #[tokio::test]
    async fn gandi_reset_returns_the_mock_to_its_seed() {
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

// ---- The NS rrset at the apex (design sections 3.6 and 3.7) ------------------------------------

const NAME_SERVERS: &str = "/v5/livedns/domains/*/nameservers";
const APEX_NS: &str = "/v5/livedns/domains/*/records/*/NS";

/// The NS rrset at the apex under `Expect::Matches`. A domain without NS records at `@` reads
/// as the default name servers (`GET …/nameservers`), and the first write creates the rrset
/// (`POST`); once it exists it is read and replaced (`PUT`) as any rrset. `Any`, `Absent` and a
/// delete are refused before any request; an expectation that does not hold is
/// `PreconditionFailed` with no write.
#[tokio::test]
async fn gandi_apex_ns_replace() {
    let (mock, client) = setup().await;
    let defaults: Vec<String> = DEFAULT_NAME_SERVERS
        .iter()
        .map(|name| format!("{name}."))
        .collect();
    let read = client
        .get_rrset(&zone(), &zone(), RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    let texts: Vec<&str> = defaults.iter().map(String::as_str).collect();
    assert!(read.same_records(&rrset(ZONE, RecordType::NS, None, &texts)));
    assert_eq!(read.ttl(), None);
    assert_eq!(mock.log().count(Some("GET"), NAME_SERVERS), 1);

    let mut wider = texts.clone();
    wider.push("ns.other.example.net.");
    let wider = rrset(ZONE, RecordType::NS, Some(3600), &wider);
    mock.log().clear();
    assert_eq!(
        client
            .set_rrset(&zone(), &wider, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(mock.log().count(Some("POST"), APEX_NS), 1);
    assert_eq!(writes(&mock), 1);
    let mut stored = mock.control().values(ZONE, "@", "NS");
    stored.sort();
    let mut expected: Vec<String> = defaults.clone();
    expected.push("ns.other.example.net.".to_owned());
    expected.sort();
    assert_eq!(stored, expected);

    // Back to the default servers: the rrset holds them now, replaced with `PUT`.
    let now = client
        .get_rrset(&zone(), &zone(), RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    assert!(now.same_records(&wider));
    mock.log().clear();
    assert_eq!(
        client
            .set_rrset(&zone(), &read, Expect::Matches(&now))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(mock.log().count(Some("PUT"), APEX_NS), 1);
    assert_eq!(mock.log().count(Some("GET"), NAME_SERVERS), 0);
    let mut stored = mock.control().values(ZONE, "@", "NS");
    stored.sort();
    let mut expected = defaults.clone();
    expected.sort();
    assert_eq!(stored, expected);

    // An expectation that no longer holds.
    mock.log().clear();
    let err = client
        .set_rrset(&zone(), &read, Expect::Matches(&wider))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PreconditionFailed, "{err:?}");
    assert_eq!(writes(&mock), 0);
    // `Any`, `Absent` and a delete: before any request.
    mock.log().clear();
    for expect in [Expect::Any, Expect::Absent] {
        let err = client.set_rrset(&zone(), &wider, expect).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    }
    let err = client
        .delete_rrset(&zone(), &zone(), RecordType::NS, Expect::Matches(&read))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

/// A missing name-server resource does not establish that the domain disappeared. The
/// conditional write must stop if either the name servers or the domain cannot be read.
#[tokio::test]
async fn gandi_apex_ns_404_rechecks_the_domain() {
    let desired = rrset(ZONE, RecordType::NS, Some(3600), &["ns.example.net."]);
    for (status, kind) in [
        (200, ErrorKind::Protocol),
        (404, ErrorKind::ZoneNotFound),
        (401, ErrorKind::Auth),
        (403, ErrorKind::Forbidden),
        (503, ErrorKind::Transient),
    ] {
        let (mock, client) = setup().await;
        let domain = "/v5/livedns/domains/example.org";
        if status == 404 {
            // The first domain read succeeded; the mock removes it just before the NS lookup.
            let control = mock.control().clone();
            mock.faults()
                .push(Fault::on("GET", NAME_SERVERS).run(move || control.remove_zone(ZONE)));
        } else {
            mock.faults()
                .push(Fault::on("GET", NAME_SERVERS).status(404));
            if status != 200 {
                mock.faults()
                    .push(Fault::on("GET", domain).skip(1).always().status(status));
            }
        }
        let err = client
            .set_rrset(&zone(), &desired, Expect::Matches(&desired))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), kind, "{err:?}");
        assert!(!err.maybe_applied(), "{err:?}");
        assert!(mock.log().count(Some("GET"), domain) >= 2);
        assert_eq!(mock.log().count(Some("GET"), NAME_SERVERS), 1);
        assert_eq!(writes(&mock), 0);
    }
}

/// A successful but empty server list supplies neither explicit nor default name servers.
#[tokio::test]
async fn gandi_apex_ns_empty_default_list_is_protocol() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", NAME_SERVERS).respond(200, "[]"));
    let err = client
        .get_rrset(&zone(), &zone(), RecordType::NS)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Protocol);
    assert!(!err.maybe_applied());
    assert_eq!(
        mock.log()
            .count(Some("GET"), "/v5/livedns/domains/example.org"),
        1
    );
    assert_eq!(writes(&mock), 0);
}

/// The apex steps of `tests/common/apex.rs` hold against the mock (`common::apex::twin`): the
/// SOA is not offered (`Unsupported`), the apex NS rrset is widened and put back, and the restore
/// of the live test puts back what a body that stopped half-way changed.
#[tokio::test]
async fn gandi_apex_steps_hold_against_the_mock() {
    let (mock, client) = setup().await;
    mock.control().insert_rrset(
        ZONE,
        "@",
        "NS",
        Some(10_800),
        &["ns1.example.net.", "ns2.example.net."],
    );
    let log = mock.log().clone();
    common::apex::twin(&client, &zone(), move || log.len()).await;
    let mut stored = mock.control().values(ZONE, "@", "NS");
    stored.sort();
    assert_eq!(stored, ["ns1.example.net.", "ns2.example.net."]);
}
