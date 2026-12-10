//! Tests of the deSEC client (`desec`) against its mock (`zonewright_mock::desec`). No network;
//! fixtures are synthetic. The live tests at the end are `#[ignore]` and run only by the
//! maintainer.
#![cfg(feature = "desec")]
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
use zonewright::providers::desec::{Desec, DesecConfig, DesecCredentials};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome,
    SkipReason, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::axum;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::desec::{DesecMock, Paging, Seed};
use zonewright_mock::echo::{EchoServer, Echoed, Render};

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

assert_not_impl!(Desec: std::fmt::Display, serde::Serialize);
assert_not_impl!(DesecCredentials: std::fmt::Display, serde::Serialize);

// ---- Fixtures ----------------------------------------------------------------------------------

/// The token of the standard seed.
const TOKEN: &str = "test-only-token";

/// The owner name most tests write to.
const NAME: &str = "_acme-challenge.example.org";

/// The owner name the record-level tests write to.
const REC: &str = "rec.example.org";

/// Path patterns of the mock.
const DOMAINS: &str = "/api/v1/domains/";
const DOMAIN: &str = "/api/v1/domains/*/";
const RRSETS: &str = "/api/v1/domains/*/rrsets/";
const TXT_RRSET: &str = "/api/v1/domains/*/rrsets/*/TXT/";
const ANY_RRSET: &str = "/api/v1/domains/*/rrsets/*/*/";
const REC_A: &str = "/api/v1/domains/*/rrsets/rec/A/";

fn zone() -> DomainName {
    dn("example.org")
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// The record content of a TXT value as the API holds it.
fn quoted(value: &str) -> String {
    format!("\"{value}\"")
}

/// A client of the mock, without the pacing of writes (`desec_writes_are_paced` tests it).
fn client_at(base_url: String, token: &str, ctx: &Context) -> Desec {
    let mut config = DesecConfig::default();
    config.base_url = base_url;
    config.min_write_interval_ms = 0;
    Desec::new(
        config,
        DesecCredentials::new(SecretString::from(token.to_owned())),
        ctx,
    )
    .unwrap()
}

fn client_with(mock: &DesecMock, token: &str, ctx: &Context) -> Desec {
    client_at(mock.base_url(), token, ctx)
}

async fn setup() -> (DesecMock, Desec) {
    let mock = DesecMock::start(Seed::standard()).await;
    let client = client_with(&mock, TOKEN, &context());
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

/// Number of write requests the mock received: creates, changes and deletes.
fn writes(mock: &DesecMock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), RRSETS)
        + log.count(Some("PATCH"), ANY_RRSET)
        + log.count(Some("PUT"), ANY_RRSET)
        + log.count(Some("DELETE"), ANY_RRSET)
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

/// The TXT contents the mock holds at [`NAME`].
fn stored_txt(mock: &DesecMock) -> Vec<String> {
    mock.control().records(NAME, "TXT")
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

fn ok(body: Value) -> axum::response::Response {
    (StatusCode::OK, axum::Json(body)).into_response()
}

/// A renderer that answers like the API what `answered` says, and every other request with
/// `errors`.
fn answering(errors: Render, existing: Existing, answered: Answered) -> Render {
    Arc::new(move |e: &Echoed| {
        if answered == Answered::Nothing || e.method != Method::GET {
            return errors(e);
        }
        let path = e.path.trim_start_matches('/').trim_end_matches('/');
        let segments: Vec<&str> = path.split('/').collect();
        if answered == Answered::Probe && segments.len() != 3 {
            return errors(e);
        }
        match segments.as_slice() {
            ["api", "v1", "domains"] => ok(json!([{"name": "example.org", "minimum_ttl": 3600}])),
            ["api", "v1", "domains", zone] => ok(json!({"name": zone, "minimum_ttl": 3600})),
            ["api", "v1", "domains", _, "rrsets", subname, rtype] => {
                let value = match existing {
                    Existing::Nothing => {
                        return (
                            StatusCode::NOT_FOUND,
                            axum::Json(json!({"detail": "Not found."})),
                        )
                            .into_response();
                    }
                    Existing::Foreign => "\"foreign\"",
                    Existing::Ours => "\"v1\"",
                };
                ok(json!({
                    "subname": subname, "type": rtype, "ttl": 3600, "records": [value]
                }))
            }
            _ => errors(e),
        }
    })
}

fn echo_client(echo: &EchoServer, ctx: &Context) -> Desec {
    client_at(echo.url("/api/v1"), CANARY_TOKEN, ctx)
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
async fn echo_round(label: &str, client: &Desec, op: Op) {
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

/// `check` and every kind of request against an echo that repeats the token, for every dialect:
/// the probe, the domain read, the rrset read, the listing, the create (and the reads that follow
/// a refused create), the change and the delete. Reads are not given a 5xx: the transport
/// repeats them, which would add seconds per dialect without coverage.
#[tokio::test]
async fn desec_secret_echo() {
    let ctx = context();
    let echo = EchoServer::start(200).await;
    for dialect in dialects() {
        for status in [400, 401, 403] {
            let label = format!("{} {:?} {status} probe", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status).render_under(
                "/api/v1",
                answering(dialect.render.clone(), Existing::Nothing, Answered::Nothing),
            ));
            let client = echo_client(&echo, &ctx);
            echo_round(&label, &client, Op::Add).await;
            assert!(
                echo.log().count(Some("GET"), DOMAINS) > 0,
                "{label}: the probe did not reach the echo"
            );
        }
        for status in [400, 401, 403, 422] {
            let label = format!("{} {:?} {status} domain", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status).render_under(
                "/api/v1",
                answering(dialect.render.clone(), Existing::Nothing, Answered::Probe),
            ));
            let client = echo_client(&echo, &ctx);
            let e = client.check(&[zone()]).await.unwrap_err();
            let text = format!("{e} | {e:?} | {client:?}");
            assert!(text.contains(REDACTED), "{label}: {text}");
            assert_clean(&label, &text, &[CANARY_TOKEN]);
            assert_eq!(echo.log().count(Some("GET"), DOMAIN), 1, "{label}");
        }
        for (existing, op, statuses) in [
            (
                Existing::Nothing,
                Op::Add,
                [400, 401, 403, 409, 422, 500].as_slice(),
            ),
            (
                Existing::Foreign,
                Op::Add,
                [400, 401, 403, 409, 422, 500].as_slice(),
            ),
            (
                Existing::Ours,
                Op::Remove,
                [400, 401, 403, 422, 500].as_slice(),
            ),
            (Existing::Nothing, Op::List, [400, 401, 403, 422].as_slice()),
            (
                Existing::Nothing,
                Op::Set,
                [400, 401, 403, 409, 422, 500].as_slice(),
            ),
            (
                Existing::Foreign,
                Op::Set,
                [400, 401, 403, 409, 422, 500].as_slice(),
            ),
            (
                Existing::Foreign,
                Op::Delete,
                [400, 401, 403, 422, 500].as_slice(),
            ),
        ] {
            for &status in statuses {
                let label = format!(
                    "{} {:?} {status} {op:?} {existing:?}",
                    dialect.name, dialect.spelling
                );
                echo.reset(dialect.echo(status).render_under(
                    "/api/v1",
                    answering(dialect.render.clone(), existing, Answered::Reads),
                ));
                let client = echo_client(&echo, &ctx);
                echo_round(&label, &client, op).await;
                let (method, path) = match (op, existing) {
                    (Op::Add | Op::Set, Existing::Nothing) => ("POST", RRSETS),
                    (Op::Add | Op::Set, _) => ("PATCH", ANY_RRSET),
                    (Op::Remove | Op::Delete, _) => ("DELETE", ANY_RRSET),
                    (Op::List, _) => ("GET", RRSETS),
                };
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
async fn desec_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.tokens = vec![CANARY_TOKEN.into()];
    let mock = DesecMock::start(seed).await;
    let client = client_with(&mock, CANARY_TOKEN, &context());
    let mut texts = Vec::new();

    client.check(&[zone()]).await.unwrap();
    add(&client, "v1").await.unwrap();
    add(&client, "v2").await.unwrap();
    remove(&client, "v1").await.unwrap();
    let set = rrset(REC, RecordType::A, Some(3600), &["192.0.2.1"]);
    client
        .set_rrset(&zone(), &set, Expect::Absent)
        .await
        .unwrap();
    client.list_rrsets(&zone()).await.unwrap();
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
        assert_clean("desec logs and errors", text, &[CANARY_TOKEN, CANARY_KEY]);
    }
}

/// The token travels in `Authorization: Token <token>`, and only there: never in a path or a
/// query.
#[tokio::test]
async fn desec_token_is_sent_in_the_authorization_header() {
    let (mock, client) = setup().await;
    client.check(&[zone()]).await.unwrap();
    add(&client, "v1").await.unwrap();
    client.list_rrsets(&zone()).await.unwrap();
    let entries = mock.log().entries();
    assert!(!entries.is_empty());
    for entry in entries {
        assert_eq!(
            entry.header("authorization"),
            Some("Token test-only-token"),
            "{entry:?}"
        );
        assert!(!entry.path.contains(TOKEN));
        assert!(!entry.query.as_deref().unwrap_or("").contains(TOKEN));
        assert!(!entry.body_str().contains(TOKEN));
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request, by every mutating operation.
#[tokio::test]
async fn desec_name_outside_zone_sends_nothing() {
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

/// `Created`, `Appended` for a second value, then `AlreadyPresent` without a write.
#[tokio::test]
async fn desec_add_is_idempotent() {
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
    assert_eq!(stored_txt(&mock), [quoted("AAA"), quoted("BBB")]);
}

/// Removing an absent value next to foreign ones writes nothing; adding and removing our value
/// leaves the foreign records (one with two strings, one the client does not read) and the TTL
/// as they were. A single foreign value is never a reason to delete the rrset.
#[tokio::test]
async fn desec_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let foreign = ["\"foreign\"", "\"two\" \"strings\"", "unquoted-foreign"];
    control.insert_rrset("example.org", NAME, "TXT", 7200, &foreign);
    let original = control.rrset(NAME, "TXT").unwrap();

    let ours = txt("ours");
    assert_eq!(
        client
            .remove_txt_value(&zone(), &name(), &ours)
            .await
            .unwrap(),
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
    let during = control.rrset(NAME, "TXT").unwrap();
    assert_eq!(during.ttl, 7200);
    let mut expected: Vec<String> = foreign.iter().map(|s| (*s).to_owned()).collect();
    expected.push(quoted("ours"));
    assert_eq!(during.records, expected);
    let patch = mock.log().matching(Some("PATCH"), TXT_RRSET).pop().unwrap();
    assert_eq!(
        patch.body_json().unwrap(),
        json!({"ttl": 7200, "records": expected})
    );
    assert_eq!(
        client
            .remove_txt_value(&zone(), &name(), &ours)
            .await
            .unwrap(),
        RemoveOutcome::Removed
    );
    let after = control.rrset(NAME, "TXT").unwrap();
    assert_eq!(after.records, original.records);
    assert_eq!(after.ttl, original.ttl);
    // "two" + "strings" is the value "twostrings", not ours either.
    assert_eq!(
        remove(&client, "two").await.unwrap(),
        RemoveOutcome::NotPresent
    );

    // A single foreign value: nothing is deleted.
    let other = "_acme-challenge.www.example.org";
    control.insert_rrset("example.org", other, "TXT", 3600, &["\"foreign\""]);
    let before = writes(&mock);
    assert_eq!(
        client
            .remove_txt_value(&zone(), &dn(other), &ours)
            .await
            .unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), before);
    assert_eq!(control.records(other, "TXT"), ["\"foreign\""]);
}

#[tokio::test]
async fn desec_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().rrset(NAME, "TXT").is_none());
    assert_eq!(mock.log().count(Some("DELETE"), TXT_RRSET), 1);
    assert_eq!(mock.log().count(Some("PATCH"), TXT_RRSET), 0);
}

#[tokio::test]
async fn desec_remove_is_idempotent() {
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
    assert!(mock.control().rrset(NAME, "TXT").is_none());
}

/// Two clients sharing a `Context` add to one name at once, the first create delayed: both
/// values end up in the rrset. Without the name lock both would read "no rrset" and the second
/// create would be refused.
#[tokio::test]
async fn desec_concurrent_adds_are_serialized() {
    let mock = DesecMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, TOKEN, &ctx);
    let b = client_with(&mock, TOKEN, &ctx);
    mock.faults()
        .push(Fault::on("POST", RRSETS).delay(Duration::from_millis(300)));
    let (zone, name, aaa, bbb) = (zone(), name(), txt("AAA"), txt("BBB"));
    let (ra, rb) = tokio::join!(
        a.add_txt_value(&zone, &name, &aaa, None),
        b.add_txt_value(&zone, &name, &bbb, None),
    );
    let mut outcomes = [ra.unwrap(), rb.unwrap()];
    outcomes.sort_by_key(|o| format!("{o:?}"));
    assert_eq!(outcomes, [AddOutcome::Appended, AddOutcome::Created]);
    let mut values = stored_txt(&mock);
    values.sort();
    assert_eq!(values, [quoted("AAA"), quoted("BBB")]);
}

/// Every write is sent once: a 502, a 429 and a 401 on the create, the change and the delete are
/// the operation's error, with exactly one such request each; the repeat starts with a read and
/// converges. A repeated delete could remove a value another writer added after the read.
#[tokio::test]
async fn desec_writes_are_sent_once() {
    let (mock, client) = setup().await;
    for (method, path, op) in [
        ("POST", RRSETS, "add"),
        ("PATCH", TXT_RRSET, "add"),
        ("DELETE", TXT_RRSET, "remove"),
    ] {
        if method == "PATCH" {
            add(&client, "AAA").await.unwrap();
        }
        let mut sent = mock.log().count(Some(method), path);
        for (fault, kind) in [
            (Fault::on(method, path).status(502), ErrorKind::Transient),
            (
                Fault::on(method, path).rate_limited("1"),
                ErrorKind::RateLimited,
            ),
            (Fault::on(method, path).status(401), ErrorKind::Auth),
        ] {
            mock.faults().push(fault);
            let value = if method == "DELETE" { "AAA" } else { "BBB" };
            let e = match op {
                "add" => add(&client, value).await.map(drop),
                _ => remove(&client, value).await.map(drop),
            }
            .unwrap_err();
            assert_eq!(e.kind(), kind, "{method}: {e:?}");
            sent += 1;
            assert_eq!(mock.log().count(Some(method), path), sent, "{method}");
        }
    }
    assert_eq!(stored_txt(&mock), [quoted("AAA")]);

    // The delete is answered 502 and not applied; meanwhile another writer adds a value. The
    // repeat reads the new state and removes only our value.
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("DELETE", TXT_RRSET)
            .run(move || {
                hook.edit_rrset(NAME, "TXT", |rrset| rrset.records.push(quoted("foreign")));
            })
            .status(502),
    );
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(stored_txt(&mock), [quoted("AAA"), quoted("foreign")]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(stored_txt(&mock), [quoted("foreign")]);

    // The record level: a create, a change and a delete are each sent once for a 502, a 429 and
    // a 401, and each failed write leaves the rrset as it was.
    let set = |texts: &[&str]| rrset(REC, RecordType::A, None, texts);
    let creates = || {
        mock.log()
            .matching(Some("POST"), RRSETS)
            .iter()
            .filter(|r| r.body_str().contains("\"A\""))
            .count()
    };
    for status in [502, 429, 401] {
        let control = mock.control();
        control.delete_rrset(REC, "A");
        let expected = match status {
            429 => ErrorKind::RateLimited,
            401 => ErrorKind::Auth,
            _ => ErrorKind::Transient,
        };
        let inject = |method: &str, path: &str| {
            if status == 429 {
                mock.faults()
                    .push(Fault::on(method, path).rate_limited("1"));
            } else {
                mock.faults().push(Fault::on(method, path).status(status));
            }
        };
        let posts = creates();
        inject("POST", RRSETS);
        let e = client
            .set_rrset(&zone(), &set(&["192.0.2.1"]), Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), expected, "{status}: {e:?}");
        assert_eq!(creates(), posts + 1);
        assert!(control.rrset(REC, "A").is_none());
        client
            .set_rrset(&zone(), &set(&["192.0.2.1"]), Expect::Absent)
            .await
            .unwrap();

        let patches = mock.log().count(Some("PATCH"), REC_A);
        inject("PATCH", REC_A);
        let e = client
            .set_rrset(&zone(), &set(&["192.0.2.2"]), Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), expected, "{status}: {e:?}");
        assert_eq!(mock.log().count(Some("PATCH"), REC_A), patches + 1);
        assert_eq!(control.records(REC, "A"), ["192.0.2.1"]);

        let deletes = mock.log().count(Some("DELETE"), REC_A);
        inject("DELETE", REC_A);
        let e = client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), expected, "{status}: {e:?}");
        assert_eq!(mock.log().count(Some("DELETE"), REC_A), deletes + 1);
        assert_eq!(control.records(REC, "A"), ["192.0.2.1"]);
    }
}

/// `Expect::Absent` on an existing set and `Expect::Matches` on a changed one are
/// `PreconditionFailed` and write nothing; `Expect::Absent` on a delete is `InvalidInput`.
#[tokio::test]
async fn desec_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset("example.org", REC, "A", 7200, &["192.0.2.1"]);
    let current = rrset(REC, RecordType::A, Some(7200), &["192.0.2.1"]);
    let stale = rrset(REC, RecordType::A, Some(7200), &["192.0.2.9"]);
    let wanted = rrset(REC, RecordType::A, None, &["192.0.2.2"]);
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Absent)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Matches(&stale))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Matches(&stale))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    let other_ttl = rrset(REC, RecordType::A, Some(3600), &["192.0.2.1"]);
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
    control.delete_rrset(REC, "A");
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Matches(&current))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    control.insert_rrset("example.org", REC, "A", 7200, &["192.0.2.1"]);
    assert_eq!(writes(&mock), 0);
    assert_eq!(control.records(REC, "A"), ["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&current))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(control.records(REC, "A"), ["192.0.2.2"]);
    assert_eq!(control.rrset(REC, "A").unwrap().ttl, 7200);
}

/// The listing holds every rrset of the zone, the apex NS included, values canonical where the
/// content has the documented form; what the model cannot hold is skipped: an unknown type, a
/// name the crate cannot hold, two records of a singleton type. A type outside the record-level
/// list is listed; content outside the documented form is non-canonical. One `WARN` event names
/// the number of skipped sets. Every listing request carries `cursor`.
#[tokio::test]
async fn desec_listing_reports_skipped_sets() {
    let (capture, _guard) = LogCapture::install();
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset("example.org", REC, "A", 3600, &["192.0.2.1", "192.0.2.2"]);
    control.insert_rrset("example.org", REC, "TXT", 7200, &["\"v=spf1 -all\""]);
    control.insert_rrset(
        "example.org",
        "example.org",
        "MX",
        3600,
        &["10 mail.example.org."],
    );
    control.insert_rrset(
        "example.org",
        "dotless.example.org",
        "MX",
        3600,
        &["10 mail"],
    );
    control.insert_rrset(
        "example.org",
        "h.example.org",
        "HINFO",
        3600,
        &["\"PC\" \"Linux\""],
    );
    control.insert_rrset("example.org", "w.example.org", "WIZARD", 3600, &["magic"]);
    let long_label = format!("{}.example.org", "x".repeat(64));
    control.insert_rrset("example.org", &long_label, "A", 3600, &["192.0.2.1"]);
    control.insert_rrset(
        "example.org",
        "c.example.org",
        "CNAME",
        3600,
        &["a.example.net.", "b.example.net."],
    );
    control.insert_zone("example.com");
    control.insert_rrset(
        "example.com",
        "other.example.com",
        "A",
        3600,
        &["192.0.2.7"],
    );

    let listing = client.list_rrsets(&zone()).await.unwrap();
    let sets: Vec<(String, RecordType)> = listing
        .rrsets
        .iter()
        .map(|s| (s.name().to_string(), s.rtype()))
        .collect();
    assert_eq!(
        sets,
        [
            ("dotless.example.org.".to_owned(), RecordType::MX),
            ("example.org.".to_owned(), RecordType::NS),
            ("example.org.".to_owned(), RecordType::MX),
            (
                "h.example.org.".to_owned(),
                "HINFO".parse::<RecordType>().unwrap()
            ),
            ("rec.example.org.".to_owned(), RecordType::A),
            ("rec.example.org.".to_owned(), RecordType::TXT),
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
        &rrset(REC, RecordType::A, Some(3600), &["192.0.2.1", "192.0.2.2"])
    );
    assert_eq!(
        find(REC, RecordType::TXT),
        &rrset(REC, RecordType::TXT, Some(7200), &["\"v=spf1 -all\""])
    );
    assert_eq!(
        find("example.org", RecordType::NS),
        &rrset(
            "example.org",
            RecordType::NS,
            Some(3600),
            &["ns1.desec.test.", "ns2.desec.test."]
        )
    );
    let dotless = find("dotless.example.org", RecordType::MX);
    assert!(!dotless.records()[0].is_canonical());
    assert_eq!(dotless.records()[0].as_str(), "10 mail");
    assert!(
        !find("h.example.org", "HINFO".parse::<RecordType>().unwrap()).records()[0].is_canonical()
    );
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
    // One page, no `next` link: one request, with the empty cursor of the first page.
    let requests = mock.log().matching(Some("GET"), RRSETS);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].query.as_deref(), Some("cursor="));
}

// ---- TXT values --------------------------------------------------------------------------------

/// The first value creates the rrset with `POST …/rrsets/`: the subname, the type, the
/// configured TTL, the value quoted. Later values change the rrset with `PATCH`, carrying every
/// record and the TTL as read. The apex is `@` in a path and `""` in a body; a wildcard owner's
/// `*` is percent-encoded; an internationalized name travels as A-labels.
#[tokio::test]
async fn desec_request_shapes() {
    let (mock, client) = setup().await;
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    let create = mock.log().matching(Some("POST"), RRSETS).pop().unwrap();
    assert_eq!(create.path, "/api/v1/domains/example.org/rrsets/");
    assert_eq!(
        create.body_json().unwrap(),
        json!({"subname": "_acme-challenge", "type": "TXT", "ttl": 3600, "records": ["\"AAA\""]})
    );
    mock.control()
        .edit_rrset(NAME, "TXT", |rrset| rrset.ttl = 7200);
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    let read = mock.log().matching(Some("GET"), TXT_RRSET).pop().unwrap();
    assert_eq!(
        read.path,
        "/api/v1/domains/example.org/rrsets/_acme-challenge/TXT/"
    );
    let patch = mock.log().matching(Some("PATCH"), TXT_RRSET).pop().unwrap();
    assert_eq!(patch.path, read.path);
    assert_eq!(
        patch.body_json().unwrap(),
        json!({"ttl": 7200, "records": ["\"AAA\"", "\"BBB\""]})
    );
    // The TTL of a new rrset: the caller's, else the setting.
    client
        .add_txt_value(
            &zone(),
            &dn("_acme-challenge.www.example.org"),
            &txt("CCC"),
            Some(RrsetTtl::from_secs(43200).unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(
        mock.control()
            .rrset("_acme-challenge.www.example.org", "TXT")
            .unwrap()
            .ttl,
        43200
    );
    // The apex.
    let apex = rrset("example.org", RecordType::A, None, &["192.0.2.1"]);
    client.set_rrset(&zone(), &apex, Expect::Any).await.unwrap();
    let create = mock.log().matching(Some("POST"), RRSETS).pop().unwrap();
    assert_eq!(create.body_json().unwrap()["subname"], "");
    let apex = rrset("example.org", RecordType::A, None, &["192.0.2.2"]);
    client.set_rrset(&zone(), &apex, Expect::Any).await.unwrap();
    let patch = mock.log().matching(Some("PATCH"), ANY_RRSET).pop().unwrap();
    assert_eq!(patch.path, "/api/v1/domains/example.org/rrsets/@/A/");
    assert_eq!(mock.control().records("example.org", "A"), ["192.0.2.2"]);
    // A wildcard and an internationalized name.
    let wildcard = rrset("*.example.org", RecordType::A, None, &["192.0.2.1"]);
    client
        .set_rrset(&zone(), &wildcard, Expect::Any)
        .await
        .unwrap();
    let wild = rrset("*.example.org", RecordType::A, None, &["192.0.2.3"]);
    client.set_rrset(&zone(), &wild, Expect::Any).await.unwrap();
    let last = mock.log().matching(Some("PATCH"), ANY_RRSET).pop().unwrap();
    assert_eq!(last.path, "/api/v1/domains/example.org/rrsets/%2A/A/");
    assert_eq!(mock.control().records("*.example.org", "A"), ["192.0.2.3"]);
    let idn = dn("_acme-challenge.пример.example.org");
    client
        .add_txt_value(&zone(), &idn, &txt("DDD"), None)
        .await
        .unwrap();
    let last = mock.log().matching(Some("POST"), RRSETS).pop().unwrap();
    assert_eq!(
        last.body_json().unwrap()["subname"],
        "_acme-challenge.xn--e1afmkfd"
    );
}

/// Values of any bytes are accepted by the TXT value operations (`txt_plain_only` is false):
/// written as quoted presentation text with escapes, read back by the same rule, also when the
/// API stores them re-split or with other escapes.
#[tokio::test]
async fn desec_txt_values_of_any_bytes() {
    let (mock, client) = setup().await;
    let long = "x".repeat(300);
    for value in ["two words", "quo\"te", "back\\slash", "ключ", long.as_str()] {
        assert_eq!(
            add(&client, value).await.unwrap(),
            AddOutcome::Created,
            "{value}"
        );
        assert_eq!(
            add(&client, value).await.unwrap(),
            AddOutcome::AlreadyPresent,
            "{value}"
        );
        let read = client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.records(), [txt(value).to_data().unwrap()], "{value}");
        assert_eq!(
            remove(&client, value).await.unwrap(),
            RemoveOutcome::RrsetDeleted,
            "{value}"
        );
    }
    let stored = mock
        .log()
        .matching(Some("POST"), RRSETS)
        .iter()
        .map(|r| {
            r.body_json().unwrap()["records"][0]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect::<Vec<_>>();
    assert_eq!(stored[1], "\"quo\\\"te\"");
    assert_eq!(stored[2], "\"back\\\\slash\"");
    assert_eq!(stored[3], "\"\\208\\186\\208\\187\\209\\142\\209\\135\"");
    assert_eq!(
        stored[4],
        format!("\"{}\" \"{}\"", "x".repeat(255), "x".repeat(45))
    );
    // Another writer's spelling of our value: one long string, an escape of a plain byte.
    mock.control()
        .insert_rrset("example.org", NAME, "TXT", 3600, &["\"a\\098c\""]);
    assert_eq!(
        add(&client, "abc").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        remove(&client, "abc").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
}

/// A create that meets an rrset another writer created after the read is a retryable
/// `Conflict`: the API answers it with `400`, which it also answers for invalid content, so after
/// any refused create the client reads again, and only an rrset found there makes the refusal a
/// `Conflict`. A refusal with nothing there afterwards is the provider's refusal with its
/// message.
#[tokio::test]
async fn desec_create_race_is_conflict() {
    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("POST", RRSETS).pass().run(move || {
            hook.insert_rrset("example.org", NAME, "TXT", 3600, &["\"foreign\""]);
        }));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(stored_txt(&mock), [quoted("foreign")]);
    // The read of the operation, and the read after the refused create.
    assert_eq!(mock.log().count(Some("GET"), TXT_RRSET), 2);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);
    assert_eq!(stored_txt(&mock), [quoted("foreign"), quoted("AAA")]);

    // The API refuses the content (the zone's minimum TTL): `Rejected` with the message.
    mock.log().clear();
    let low = rrset(REC, RecordType::A, Some(60), &["192.0.2.1"]);
    let e = client
        .set_rrset(&zone(), &low, Expect::Any)
        .await
        .unwrap_err();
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
    assert!(
        e.to_string().contains("greater than or equal to 3600"),
        "{e}"
    );
    assert_eq!(mock.log().count(Some("GET"), REC_A), 2);
    assert!(mock.control().rrset(REC, "A").is_none());
}

/// A change answered 404 means the rrset went away after the read: `Conflict`, nothing written,
/// and the repeat creates it.
#[tokio::test]
async fn desec_change_of_a_vanished_rrset_is_conflict() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("PATCH", TXT_RRSET)
            .pass()
            .run(move || hook.delete_rrset(NAME, "TXT")),
    );
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(mock.control().rrset(NAME, "TXT").is_none());
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Created);
}

/// A delete is answered `204` also when the rrset is gone: a removal that meets an rrset another
/// writer deleted meanwhile succeeds. A delete answered `404` (the domain went away) is
/// followed by a read, which reports the missing zone.
#[tokio::test]
async fn desec_delete_answers() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("DELETE", TXT_RRSET)
            .pass()
            .run(move || hook.delete_rrset(NAME, "TXT")),
    );
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    add(&client, "AAA").await.unwrap();
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("DELETE", TXT_RRSET)
            .pass()
            .run(move || hook.remove_zone("example.org")),
    );
    let e = remove(&client, "AAA").await.unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
}

// ---- Zones -------------------------------------------------------------------------------------

/// `check` verifies the token with the first page of the domain listing and looks every zone
/// up.
#[tokio::test]
async fn desec_check_reports_zones() {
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
    assert_eq!(probe[0].query.as_deref(), Some("cursor="));
    assert_eq!(mock.log().count(Some("GET"), DOMAIN), 2);
    let report = client.check(&[]).await.unwrap();
    assert!(report.credentials_verified);
    let wrong = client_with(&mock, "wrong-token", &context());
    let e = wrong.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
}

/// Every domain, all pages, by the cursor of the `next` link.
#[tokio::test]
async fn desec_list_zones_reads_every_page() {
    let (mock, client) = setup().await;
    for i in 0..4 {
        mock.control().insert_zone(&format!("z{i}.example.net"));
    }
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
    let cursors: Vec<String> = mock
        .log()
        .matching(Some("GET"), DOMAINS)
        .iter()
        .map(|r| r.query.clone().unwrap_or_default())
        .collect();
    assert_eq!(cursors, ["cursor=", "cursor=p2", "cursor=p4"]);
}

/// The rrset listing reads every page, also with the `Link` header split into one field line per
/// link, and ends at the page without a `next` link. A server that pages oddly is `Protocol`,
/// never an endless loop or a shorter result: one that ignores the cursor and answers the same
/// page again, one whose `next` link repeats the cursor just used, one whose `next` link has no
/// cursor, an empty page with a `next` link, and a `Link` field that is not readable text.
#[tokio::test]
async fn desec_listing_ends_under_every_paging_reading() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for i in 0..5 {
        control.insert_rrset(
            "example.org",
            &format!("h{i}.example.org"),
            "A",
            3600,
            &["192.0.2.1"],
        );
    }
    control.set_page_size(2);
    // Five rrsets and the apex NS: three pages.
    assert_eq!(client.list_rrsets(&zone()).await.unwrap().rrsets.len(), 6);
    let cursors: Vec<String> = mock
        .log()
        .matching(Some("GET"), RRSETS)
        .iter()
        .map(|r| r.query.clone().unwrap_or_default())
        .collect();
    assert_eq!(cursors, ["cursor=", "cursor=p2", "cursor=p4"]);

    for i in 0..4 {
        control.insert_zone(&format!("z{i}.example.net"));
    }
    for (paging, text) in [
        (Paging::IgnoreCursor, "repeated"),
        (Paging::RepeatCursor, "did not advance"),
        (Paging::NoCursorInLink, "Link header"),
    ] {
        control.set_paging(paging);
        let errors = [
            client.list_rrsets(&zone()).await.unwrap_err(),
            client.list_zones().await.unwrap_err(),
        ];
        for e in errors {
            assert_eq!(e.kind(), ErrorKind::Protocol, "{paging:?}: {e:?}");
            assert!(e.to_string().contains(text), "{paging:?}: {e}");
        }
    }
    control.set_paging(Paging::Documented);

    // The links as one field line each: every line is read, and the listing is whole.
    control.set_paging(Paging::SplitLinkFields);
    mock.log().clear();
    assert_eq!(client.list_rrsets(&zone()).await.unwrap().rrsets.len(), 6);
    assert_eq!(client.list_zones().await.unwrap().len(), 5);
    let pages = mock.log().matching(Some("GET"), RRSETS);
    assert_eq!(pages.len(), 3);
    control.set_paging(Paging::Documented);

    // An empty page that still names a next page, and a `Link` field that is not readable
    // text, are `Protocol`: neither is taken for the last page.
    let next = "<http://127.0.0.1/api/v1/domains/example.org/rrsets/?cursor=p2>; rel=\"next\"";
    mock.faults().push(
        Fault::on("GET", RRSETS)
            .respond(200, "[]")
            .header("link", next),
    );
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(e.to_string().contains("empty page"), "{e}");
    mock.faults().push(
        Fault::on("GET", RRSETS)
            .respond(
                200,
                r#"[{"subname":"a","type":"A","ttl":3600,"records":["192.0.2.1"]}]"#,
            )
            .header("link", "<http://127.0.0.1/?cursor=\u{e9}>; rel=\"next\""),
    );
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    // An empty page without a `next` link is the end.
    mock.faults()
        .push(Fault::on("GET", RRSETS).respond(200, "[]"));
    assert!(client.list_rrsets(&zone()).await.unwrap().rrsets.is_empty());
}

/// The answer to a read of one rrset may leave out `subname`, `name` and `type`, which the path
/// states; a stated owner or type other than the one asked for is `Protocol`. In a listing, an
/// item without its owner or type is `Protocol`.
#[tokio::test]
async fn desec_single_rrset_answer_may_omit_name_and_type() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).respond(200, r#"{"ttl":3600,"records":["\"v1\""]}"#));
    assert_eq!(
        add(&client, "v1").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    for body in [
        r#"{"subname":"other","ttl":3600,"records":[]}"#,
        r#"{"name":"other.example.org.","ttl":3600,"records":[]}"#,
        r#"{"type":"A","ttl":3600,"records":[]}"#,
        r#"{"subname":"_acme-challenge","type":"TXT","ttl":3600}"#,
    ] {
        mock.faults()
            .push(Fault::on("GET", TXT_RRSET).respond(200, body));
        let e = add(&client, "v1").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
    }
    for body in [
        r#"[{"subname":"a","ttl":3600,"records":["192.0.2.1"]}]"#,
        r#"[{"type":"A","ttl":3600,"records":["192.0.2.1"]}]"#,
        r#"{"detail":"not a list"}"#,
    ] {
        mock.faults()
            .push(Fault::on("GET", RRSETS).respond(200, body));
        let e = client.list_rrsets(&zone()).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
    }
    // A listing item with `subname` only.
    mock.faults().push(Fault::on("GET", RRSETS).respond(
        200,
        r#"[{"subname":"a","type":"A","ttl":3600,"records":["192.0.2.1"]}]"#,
    ));
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(
        listing.rrsets,
        [rrset(
            "a.example.org",
            RecordType::A,
            Some(3600),
            &["192.0.2.1"]
        )]
    );
    assert_eq!(writes(&mock), 0);
}

/// A zone the account does not own is `ZoneNotFound` for reads and writes, after the rrset
/// read answered 404 and the domain read confirmed it; nothing is written.
#[tokio::test]
async fn desec_zone_not_found() {
    let (mock, client) = setup().await;
    let zone = dn("missing.example.net");
    let name = dn("_acme-challenge.missing.example.net");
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
    ];
    for e in errors {
        assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    }
    assert_eq!(writes(&mock), 0);
}

// ---- Transport ---------------------------------------------------------------------------------

/// The provider's throttling (`429` with `Retry-After`): a read with a short wait is repeated
/// after it and succeeds; a read with a wait beyond the transport's inline limit and a throttled
/// write end with `RateLimited` carrying the wait, the write sent once.
#[tokio::test]
async fn desec_throttled_requests() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).rate_limited("0"));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.log().count(Some("GET"), TXT_RRSET), 2);

    mock.log().clear();
    mock.control().set_throttled(Some(120));
    let e = add(&client, "BBB").await.unwrap_err();
    assert!(
        matches!(e, Error::RateLimited { retry_after: Some(wait), .. } if wait == Duration::from_secs(120)),
        "{e:?}"
    );
    assert_eq!(mock.log().count(Some("GET"), TXT_RRSET), 1);
    assert_eq!(writes(&mock), 0);
    mock.control().set_throttled(None);

    mock.faults()
        .push(Fault::on("PATCH", TXT_RRSET).rate_limited("7"));
    let e = add(&client, "BBB").await.unwrap_err();
    assert!(
        matches!(e, Error::RateLimited { retry_after: Some(wait), .. } if wait == Duration::from_secs(7)),
        "{e:?}"
    );
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!(mock.log().count(Some("PATCH"), TXT_RRSET), 1);
    assert_eq!(stored_txt(&mock), [quoted("AAA")]);
}

/// A 5xx on a read is retried, then `Transient`.
#[tokio::test]
async fn desec_server_errors_are_retried_then_transient() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).times(3).status(503));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), TXT_RRSET), 3);
    assert_eq!(writes(&mock), 0);
}

/// Refusals: a 400 is `Rejected` with the provider's message (`detail`, or the strings of a
/// body keyed by field); a 403 is `Forbidden`; another status is `Protocol`.
#[tokio::test]
async fn desec_refusals_are_classified() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).respond(400, r#"{"detail":"subname is not valid"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert!(
        matches!(
            e,
            Error::Rejected {
                status: Some(400),
                code: None,
                ..
            }
        ),
        "{e:?}"
    );
    assert!(e.to_string().contains("subname is not valid"), "{e}");
    mock.faults().push(
        Fault::on("POST", RRSETS).respond(400, r#"{"records":["Record content is malformed."]}"#),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(
        e.to_string().contains("Record content is malformed."),
        "{e}"
    );
    mock.faults().push(Fault::on("GET", TXT_RRSET).respond(
        403,
        r#"{"detail":"You do not have permission to perform this action."}"#,
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).respond(409, r#"{"detail":"odd"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 1);
}

/// The pacing of writes: by default 5000 ms between two writes of one client to one domain, as
/// settings and metadata say; writes to one domain are spaced by the interval, writes to another
/// domain and reads are not; 0 turns the pacing off.
#[tokio::test]
async fn desec_writes_are_paced() {
    assert_eq!(DesecConfig::default().min_write_interval_ms, 5000);
    let parsed: DesecConfig = serde_json::from_str("{}").unwrap();
    assert_eq!(parsed.min_write_interval_ms, 5000);
    let field = ID.meta().field("min_write_interval_ms").unwrap();
    assert_eq!(field.default, Some("5000"));
    assert!(!field.secret && !field.required);

    let mock = DesecMock::start(Seed::standard()).await;
    mock.control().insert_zone("example.net");
    let mut config = DesecConfig::default();
    config.base_url = mock.base_url();
    config.min_write_interval_ms = 300;
    let client = Desec::new(
        config,
        DesecCredentials::new(SecretString::from(TOKEN)),
        &context(),
    )
    .unwrap();
    // Four adds to one name: a create and three changes, each a read and a write.
    let start = std::time::Instant::now();
    for value in ["a", "b", "c", "d"] {
        add(&client, value).await.unwrap();
    }
    let paced = start.elapsed();
    assert!(paced >= Duration::from_millis(900), "{paced:?}");
    assert_eq!(writes(&mock), 4);
    let times: Vec<_> = mock
        .log()
        .entries()
        .into_iter()
        .filter(|e| e.method != Method::GET)
        .map(|e| e.received)
        .collect();
    // The gate lets write `k` pass no earlier than `k` intervals after the first, which passes
    // no earlier than `start`, and a write arrives after it passed: write `k` arrives at least
    // `k` intervals after `start`, however late a write before it arrived (the gap between two
    // arrivals is narrowed by a late earlier one, so it is not what is checked).
    for (k, at) in times.iter().enumerate() {
        let since = at.duration_since(start);
        let floor = Duration::from_millis(300) * u32::try_from(k).unwrap();
        assert!(
            since >= floor,
            "write {k} arrived {since:?} after the start"
        );
    }
    // Reads are not spaced, and a write to another domain does not wait for this one's. With
    // a minute between writes to one domain, a wait would be a minute: the bound of half of it
    // is not one a loaded machine reaches.
    let wide = paced_client(&mock, 60_000);
    add(&wide, "w").await.unwrap();
    let start = std::time::Instant::now();
    for _ in 0..4 {
        wide.get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap();
    }
    let other = dn("_acme-challenge.example.net");
    wide.add_txt_value(&dn("example.net"), &other, &txt("x"), None)
        .await
        .unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(30),
        "{:?}",
        start.elapsed()
    );

    // 0: no spacing. The default (5000 ms) would space the four writes by 15 s at least.
    let client = client_with(&mock, TOKEN, &context());
    let start = std::time::Instant::now();
    for value in ["e", "f", "g", "h"] {
        add(&client, value).await.unwrap();
    }
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );
}

/// Against the mock's per-domain write limit (scaled down from the documented 15 a minute to 3
/// in 1.5 s): a client without pacing is refused at the fourth write, with `RateLimited`
/// carrying the stated wait, `maybe_applied` false, the write sent once and nothing changed; a
/// client paced at the window divided by the limit writes on without a refusal.
#[tokio::test]
async fn desec_write_limit_is_kept_by_pacing_and_reported_when_exceeded() {
    use zonewright_mock::desec::WriteLimit;
    let limit = WriteLimit {
        writes: 3,
        window: Duration::from_millis(1500),
    };
    let (mock, client) = setup().await;
    mock.control().set_write_limit(Some(limit));
    for value in ["a", "b", "c"] {
        add(&client, value).await.unwrap();
    }
    let before = mock.log().count(Some("PATCH"), TXT_RRSET);
    let e = add(&client, "d").await.unwrap_err();
    assert!(
        matches!(e, Error::RateLimited { retry_after: Some(wait), .. } if wait == Duration::from_secs(2)),
        "{e:?}"
    );
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!(mock.log().count(Some("PATCH"), TXT_RRSET), before + 1);
    assert_eq!(stored_txt(&mock).len(), 3);

    // Paced at 600 ms, more than the window's share of one write (500 ms): five writes, no
    // refusal.
    mock.control().reset();
    mock.control().set_write_limit(Some(limit));
    let mut config = DesecConfig::default();
    config.base_url = mock.base_url();
    config.min_write_interval_ms = 600;
    let client = Desec::new(
        config,
        DesecCredentials::new(SecretString::from(TOKEN)),
        &context(),
    )
    .unwrap();
    for value in ["a", "b", "c", "d"] {
        add(&client, value).await.unwrap();
    }
    remove(&client, "a").await.unwrap();
    assert_eq!(stored_txt(&mock).len(), 3);
}

/// A stop ends a wait for the pacing of writes: `Stopped` at the pacing, nothing sent, nothing
/// applied.
#[tokio::test]
async fn desec_a_stop_ends_a_pacing_wait() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use zonewright::{StopCause, StopSignal, Stoppable};
    let mock = DesecMock::start(Seed::standard()).await;
    let mut config = DesecConfig::default();
    config.base_url = mock.base_url();
    config.min_write_interval_ms = 30_000;
    let client = Desec::new(
        config,
        DesecCredentials::new(SecretString::from(TOKEN)),
        &context(),
    )
    .unwrap();
    add(&client, "a").await.unwrap();
    // The stop fires after the operation's read, in the wait that follows it, however long the
    // read takes. The transport's event of the read, emitted in the call once the answer is
    // read, spawns the task that fires it; on this current-thread runtime that task runs only
    // when the call yields, and after the read the call first yields in the pacing wait (the
    // gate, then the 30 s until the next write may pass), past the check before the write.
    let stop = StopSignal::new();
    let fire = stop.clone();
    let armed = AtomicBool::new(true);
    let (_capture, _guard) = LogCapture::install_with(move |event| {
        if event.target == "zonewright::http"
            && event.field("method") == Some("GET")
            && event.field("path").is_some_and(|p| p.ends_with("/TXT/"))
            && event.field("status").is_some()
            && armed.swap(false, Ordering::SeqCst)
        {
            let fire = fire.clone();
            tokio::spawn(async move { fire.stop() });
        }
    });
    let start = std::time::Instant::now();
    let view = Stoppable::new(&client, stop.clone());
    let e = view
        .add_txt_value(&zone(), &name(), &txt("b"), None)
        .await
        .unwrap_err();
    assert!(stop.is_stopped(), "the read was never answered: {e:?}");
    assert_eq!(e.kind(), ErrorKind::Stopped, "{e:?}");
    assert_eq!(e.stop_cause(), Some(StopCause::Signal));
    assert!(e.detail().unwrap().as_str().contains("pacing"), "{e}");
    assert!(!e.maybe_applied());
    // Well before the 30 s of the wait, also on a loaded machine.
    assert!(
        start.elapsed() < Duration::from_secs(20),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(writes(&mock), 1);
    assert_eq!(stored_txt(&mock), [quoted("a")]);
}

/// A client of the mock whose writes to one domain are spaced by `interval_ms`.
fn paced_client(mock: &DesecMock, interval_ms: u64) -> Desec {
    let mut config = DesecConfig::default();
    config.base_url = mock.base_url();
    config.min_write_interval_ms = interval_ms;
    Desec::new(
        config,
        DesecCredentials::new(SecretString::from(TOKEN)),
        &context(),
    )
    .unwrap()
}

/// Deletes of rrsets are paced like the other writes, and a delete that waited reads its rrset
/// again after the wait: the read the delete rests on is the one after the wait, not the one
/// before it.
#[tokio::test]
async fn desec_rrset_deletes_are_paced() {
    let mock = DesecMock::start(Seed::standard()).await;
    let other = "_acme-challenge.b.example.org";
    mock.control()
        .insert_rrset("example.org", NAME, "TXT", 3600, &["\"one\""]);
    mock.control()
        .insert_rrset("example.org", other, "TXT", 3600, &["\"two\""]);
    let client = paced_client(&mock, 300);
    for owner in [NAME, other] {
        let outcome = client
            .delete_rrset(&zone(), &dn(owner), RecordType::TXT, Expect::Any)
            .await
            .unwrap();
        assert_eq!(outcome, DeleteOutcome::Deleted);
    }
    assert!(mock.control().rrset(NAME, "TXT").is_none());
    assert!(mock.control().rrset(other, "TXT").is_none());
    let entries = mock.log().entries();
    let deletes: Vec<_> = entries
        .iter()
        .filter(|e| e.method == Method::DELETE)
        .collect();
    assert_eq!(deletes.len(), 2);
    // The gate spaces the sends; the arrivals may be a little closer.
    let gap = deletes[1].received.duration_since(deletes[0].received);
    assert!(gap >= Duration::from_millis(250), "{gap:?}");
    // The second delete is preceded by its operation's read and, after the wait, a second read.
    let reads: Vec<_> = entries
        .iter()
        .filter(|e| e.method == Method::GET && e.path.contains("/rrsets/_acme-challenge.b/"))
        .collect();
    assert_eq!(reads.len(), 2, "{entries:?}");
    let after_wait = reads[1].received.duration_since(deletes[0].received);
    assert!(after_wait >= Duration::from_millis(250), "{after_wait:?}");
    assert!(reads[1].received <= deletes[1].received);
}

/// A write that waits at the pacing reads the rrset again after the wait. A value another
/// writer added during the wait is not overwritten: the operation ends with `Conflict`, nothing
/// written, and a repeat keeps that value.
#[tokio::test]
async fn desec_a_change_during_the_pacing_wait_is_not_overwritten() {
    let mock = DesecMock::start(Seed::standard()).await;
    let client = paced_client(&mock, 300);
    add(&client, "a").await.unwrap();
    // Before the read after the wait, another writer adds its value.
    let control = mock.control().clone();
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).skip(1).run(move || {
            control.insert_rrset("example.org", NAME, "TXT", 3600, &["\"a\"", "\"foreign\""]);
        }));
    let e = add(&client, "b").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!(writes(&mock), 1);
    let mut stored = stored_txt(&mock);
    stored.sort();
    assert_eq!(stored, [quoted("a"), quoted("foreign")]);
    // The repeat reads afresh and keeps the other writer's value.
    assert_eq!(add(&client, "b").await.unwrap(), AddOutcome::Appended);
    let mut stored = stored_txt(&mock);
    stored.sort();
    assert_eq!(stored, [quoted("a"), quoted("b"), quoted("foreign")]);
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn desec_from_json_builds_the_client() {
    let (mock, _) = setup().await;
    let settings =
        json!({ "base_url": mock.base_url(), "ttl": 7200, "min_write_interval_ms": 0 }).to_string();
    let client = AnyProvider::from_json(
        ProviderId::Desec,
        &settings,
        &SecretString::from(format!(r#"{{"api_token":"{TOKEN}"}}"#)),
        &context(),
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::Desec);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.control().rrset(NAME, "TXT").unwrap().ttl, 7200);
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = AnyProvider::from_json(
        ProviderId::Desec,
        "{}",
        &SecretString::from(format!(r#"{{"api_token":"{TOKEN}"}}"#)),
        &ctx,
    )
    .unwrap();
    assert!(format!("{client:?}").contains("https://desec.io/api/v1"));
}

/// Configuration errors name the key and never the value.
#[test]
fn desec_config_errors_name_no_value() {
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let canary = "canary-Value-9d1e";
    for (settings, credentials, key) in [
        (json!({"ttl": 0}), json!({"api_token": canary}), "ttl"),
        (json!({"ttl": 86401}), json!({"api_token": canary}), "ttl"),
        (
            json!({"ttl": "provider_default"}),
            json!({"api_token": canary}),
            "ttl",
        ),
        (
            json!({"base_url": format!("https://user:{canary}@example.net/api/v1")}),
            json!({"api_token": canary}),
            "base_url",
        ),
        (
            json!({"min_write_interval_ms": 60_001}),
            json!({"api_token": canary}),
            "min_write_interval_ms",
        ),
        (json!({}), json!({"api_token": "  "}), "api_token"),
        (json!({}), json!({"token": canary}), "api_token"),
        (json!({"zz": canary}), json!({"api_token": canary}), "line"),
    ] {
        let e = AnyProvider::from_json(
            ProviderId::Desec,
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
        ProviderId::Desec,
        "{}",
        &SecretString::from(json!({ "api_token": format!("{canary}\nx") }).to_string()),
        &ctx,
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config);
    assert!(!format!("{e} | {e:?}").contains(canary));
}

// ---- Record level ------------------------------------------------------------------------------

/// Every record type of the capabilities is written in presentation format, read back
/// canonical, and an identical repeat is `Unchanged` without a write; the TTL is the rrset's.
#[tokio::test]
async fn desec_record_round_trips() {
    let (mock, client) = setup().await;
    for (owner, rtype, texts) in [
        (
            "a.example.org",
            RecordType::A,
            vec!["192.0.2.1", "192.0.2.2"],
        ),
        ("a.example.org", RecordType::AAAA, vec!["2001:db8::1"]),
        (
            "www.example.org",
            RecordType::CNAME,
            vec!["target.example.net."],
        ),
        (
            "d.example.org",
            RecordType::DNAME,
            vec!["target.example.net."],
        ),
        (
            "sub.example.org",
            RecordType::NS,
            vec!["ns1.example.net.", "ns2.example.net."],
        ),
        ("p.example.org", RecordType::PTR, vec!["host.example.net."]),
        (
            "example.org",
            RecordType::MX,
            vec!["10 mx1.example.org.", "20 mx2.example.org."],
        ),
        (
            "_sip._tcp.example.org",
            RecordType::SRV,
            vec!["10 20 5060 sip.example.org."],
        ),
        (
            "example.org",
            RecordType::CAA,
            vec![
                "0 issue \"letsencrypt.org\"",
                "128 iodef \"mailto:sec@example.org\"",
            ],
        ),
        (
            "_443._tcp.www.example.org",
            RecordType::TLSA,
            vec!["3 1 1 0a1b2c3d"],
        ),
        ("s.example.org", RecordType::SSHFP, vec!["4 2 0a1b2c3d"]),
        ("example.org", RecordType::HTTPS, vec!["1 . alpn=\"h2,h3\""]),
        (
            "_x.example.org",
            RecordType::SVCB,
            vec!["1 svc.example.net. port=8443"],
        ),
        (
            "t.example.org",
            RecordType::TXT,
            vec!["\"v=spf1 include:example.net -all\""],
        ),
    ] {
        let set = rrset(owner, rtype, Some(7200), &texts);
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{owner} {rtype}"
        );
        let expected: Vec<String> = set
            .records()
            .iter()
            .map(|r| r.as_str().to_owned())
            .collect();
        assert_eq!(
            mock.control().records(owner, &rtype.to_string()),
            expected,
            "{owner} {rtype}"
        );
        let read = client
            .get_rrset(&zone(), &dn(owner), rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, set, "{owner} {rtype}");
        let before = writes(&mock);
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Matches(&read))
                .await
                .unwrap(),
            SetOutcome::Unchanged
        );
        assert_eq!(writes(&mock), before);
        let longer = set
            .clone()
            .with_ttl(Some(RrsetTtl::from_secs(86400).unwrap()));
        assert_eq!(
            client
                .set_rrset(&zone(), &longer, Expect::Any)
                .await
                .unwrap(),
            SetOutcome::Replaced
        );
        assert_eq!(
            mock.control().rrset(owner, &rtype.to_string()).unwrap().ttl,
            86400
        );
        let first = rd(rtype, texts[0]);
        let fewer = RrSet::new(dn(owner), rtype, None, [first]).unwrap();
        assert_eq!(
            client
                .set_rrset(&zone(), &fewer, Expect::Any)
                .await
                .unwrap(),
            if texts.len() > 1 {
                SetOutcome::Replaced
            } else {
                SetOutcome::Unchanged
            }
        );
        assert_eq!(
            mock.control().rrset(owner, &rtype.to_string()).unwrap().ttl,
            86400
        );
        assert_eq!(
            client
                .delete_rrset(&zone(), &dn(owner), rtype, Expect::Any)
                .await
                .unwrap(),
            DeleteOutcome::Deleted
        );
        assert!(mock.control().rrset(owner, &rtype.to_string()).is_none());
        assert_eq!(
            client
                .delete_rrset(&zone(), &dn(owner), rtype, Expect::Any)
                .await
                .unwrap(),
            DeleteOutcome::NotPresent
        );
    }
}

/// The API's canonical forms read as the same value: an IPv6 address the API rewrote, names in
/// upper case. A set equal to them is `Unchanged`.
#[tokio::test]
async fn desec_reads_provider_spellings() {
    let (mock, client) = setup().await;
    mock.control()
        .insert_rrset("example.org", REC, "AAAA", 3600, &["2001:DB8:0:0::1"]);
    mock.control().insert_rrset(
        "example.org",
        "example.org",
        "MX",
        3600,
        &["10 MX1.Example.org."],
    );
    for (owner, rtype, text) in [
        (REC, RecordType::AAAA, "2001:db8::1"),
        ("example.org", RecordType::MX, "10 mx1.example.org."),
    ] {
        let wanted = rrset(owner, rtype, Some(3600), &[text]);
        let read = client
            .get_rrset(&zone(), &dn(owner), rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, wanted);
        assert_eq!(
            client
                .set_rrset(&zone(), &wanted, Expect::Any)
                .await
                .unwrap(),
            SetOutcome::Unchanged
        );
    }
    assert_eq!(writes(&mock), 0);
}

/// Quoted strings with nothing between them, in the provider's answer: read as the strings
/// joined, as up to 0.2.3, at both levels. `RecordData::parse` refuses the same text, but its
/// rule is for text an application passes in.
#[tokio::test]
async fn desec_reads_quoted_strings_with_nothing_between_them() {
    let (mock, client) = setup().await;
    let glued = "\"ab\"\"c\"";
    assert!(RecordData::parse(RecordType::TXT, glued).is_err());
    mock.control()
        .insert_rrset("example.org", NAME, "TXT", 3600, &[glued]);
    let read = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, rrset(NAME, RecordType::TXT, Some(3600), &["\"abc\""]));
    assert_eq!(
        add(&client, "abc").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(writes(&mock), 0);

    // The same for the parameters of an HTTPS record.
    let https = "1 . alpn=\"h2\"port=443";
    assert!(RecordData::parse(RecordType::HTTPS, https).is_err());
    mock.control()
        .insert_rrset("example.org", REC, "HTTPS", 3600, &[https]);
    let read = client
        .get_rrset(&zone(), &dn(REC), RecordType::HTTPS)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        read,
        rrset(
            REC,
            RecordType::HTTPS,
            Some(3600),
            &["1 . alpn=\"h2\" port=443"]
        )
    );
}

/// Values of another type than TXT whose canonical text needs an escape are not sent
/// (`InvalidInput` after the read, nothing written); a foreign record the client cannot read is
/// non-canonical and replaced, never matched.
#[tokio::test]
async fn desec_escapes_and_non_canonical_data() {
    let (mock, client) = setup().await;
    let set = rrset(REC, RecordType::CAA, None, &["0 issue \"a\\\\b\""]);
    let e = client
        .set_rrset(&zone(), &set, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), 0);

    mock.control().insert_rrset(
        "example.org",
        REC,
        "MX",
        3600,
        &["10 mail.example.org.", "20 mail"],
    );
    let read = client
        .get_rrset(&zone(), &dn(REC), RecordType::MX)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        read.records().iter().filter(|r| r.is_canonical()).count(),
        1
    );
    let wanted = rrset(REC, RecordType::MX, None, &["10 mail.example.org."]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(mock.control().records(REC, "MX"), ["10 mail.example.org."]);
}

/// The apex NS set is refused before any request; types outside the capabilities (SOA, which
/// the API does not show, the DNSSEC types the provider manages, ALIAS) are
/// `UnsupportedRecordType`, and nothing is sent.
#[tokio::test]
async fn desec_protected_sets_send_nothing() {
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
    for (rtype, text) in [
        (
            RecordType::SOA,
            "ns1.example.net. hostmaster.example.org. 1 7200 3600 1209600 300",
        ),
        (RecordType::ALIAS, "target.example.net."),
        (RecordType::DS, "2371 13 2 0a000001"),
    ] {
        let set = rrset(REC, rtype, None, &[text]);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{rtype}: {e:?}");
        let e = client
            .get_rrset(&zone(), &dn(REC), rtype)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{rtype}: {e:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

/// The limits of the records of one rrset are checked before the write: at most 4091 elements and
/// 64,000 characters in the compact JSON encoding. A set over either is `InvalidInput` and the
/// mock sees no write; an rrset that already holds 4091 values is read, and the value that would
/// make it 4092 is refused after the read and with no write.
#[tokio::test]
async fn desec_refuses_a_record_list_over_its_limits_before_the_write() {
    let (mock, client) = setup().await;
    // 4092 elements, each short: over the count, far under the size.
    let many: Vec<String> = (0..4092)
        .map(|i| format!("10.{}.{}.1", i / 256, i % 256))
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let set = rrset(REC, RecordType::A, None, &many);
    let e = client
        .set_rrset(&zone(), &set, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), 0);

    // 300 elements of about 260 characters: under the count, over 64,000 characters.
    let long: Vec<String> = (0..300)
        .map(|i| format!("\"{i:03}{}\"", "x".repeat(250)))
        .collect();
    let long: Vec<&str> = long.iter().map(String::as_str).collect();
    let set = rrset(REC, RecordType::TXT, None, &long);
    let e = client
        .set_rrset(&zone(), &set, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), 0);

    // An rrset of 4091 values: one more is refused after the read, nothing is written.
    let held: Vec<String> = (0..4091).map(|i| format!("\"v{i}\"")).collect();
    let held: Vec<&str> = held.iter().map(String::as_str).collect();
    mock.control()
        .insert_rrset("example.org", NAME, "TXT", 3600, &held);
    mock.log().clear();
    let e = add(&client, "one-too-many").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), TXT_RRSET), 1);
    assert_eq!(writes(&mock), 0);

    // An rrset whose values are long: the value that crosses 64,000 characters is refused too.
    let long: Vec<String> = (0..255)
        .map(|i| format!("\"{i:03}{}\"", "y".repeat(250)))
        .collect();
    let long: Vec<&str> = long.iter().map(String::as_str).collect();
    mock.control()
        .insert_rrset("example.org", NAME, "TXT", 3600, &long);
    let e = add(&client, &"z".repeat(250)).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// A TTL below the zone's minimum is the provider's refusal (`Rejected`), after the read and with
/// one write; the client's own range (1 to 86400) is refused before any request.
#[tokio::test]
async fn desec_record_ttl_bounds() {
    let (mock, client) = setup().await;
    let set = rrset(REC, RecordType::A, Some(300), &["192.0.2.1"]);
    let e = client
        .set_rrset(&zone(), &set, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(writes(&mock), 1);
    mock.control().set_minimum_ttl(60);
    client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
    for ttl in [0, 86_401] {
        let bad = RrSet::new(
            dn(REC),
            RecordType::A,
            Some(RrsetTtl::from_secs(ttl).unwrap()),
            [rd(RecordType::A, "192.0.2.1")],
        )
        .unwrap();
        let e = client
            .set_rrset(&zone(), &bad, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{ttl}: {e:?}");
    }
    assert_eq!(writes(&mock), 2);
}

/// Two `set_rrset` calls on one name from two clients sharing a `Context` do not interleave.
#[tokio::test]
async fn desec_concurrent_sets_are_serialized() {
    let mock = DesecMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, TOKEN, &ctx);
    let b = client_with(&mock, TOKEN, &ctx);
    mock.faults()
        .push(Fault::on("POST", RRSETS).delay(Duration::from_millis(300)));
    let first = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    let second = rrset(REC, RecordType::A, None, &["192.0.2.2"]);
    let zone = zone();
    let (ra, rb) = tokio::join!(
        a.set_rrset(&zone, &first, Expect::Absent),
        b.set_rrset(&zone, &second, Expect::Any),
    );
    let mut outcomes = [format!("{:?}", ra.unwrap()), format!("{:?}", rb.unwrap())];
    outcomes.sort();
    assert_eq!(outcomes, ["Created", "Replaced"]);
    assert_eq!(mock.control().records(REC, "A"), ["192.0.2.2"]);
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
    async fn desec_txt_value_is_served_over_dns() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        txt_round_trip(&mock, &client, &dns).await;
    }

    /// Names inside values are published fully qualified.
    #[tokio::test]
    async fn desec_names_in_values_are_served() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        let zone = crate::common::dn("example.org");
        let set = rrset(
            "example.org",
            RecordType::MX,
            Some(3600),
            &["10 mail.example.org."],
        );
        client.set_rrset(&zone, &set, Expect::Any).await.unwrap();
        link.settled().await;
        assert_eq!(link.skipped(), 0);
        assert_eq!(
            values(ask(dns.addr(), "example.org", RecordType::MX).await),
            [rd(RecordType::MX, "10 mail.example.org.")]
        );
        assert!(mock.published().zones.contains(&"example.org".to_owned()));
    }

    /// `reset` returns the mock to its seed: the record is gone from the mock and from DNS, the
    /// request log is empty, and the client works again.
    #[tokio::test]
    async fn desec_reset_returns_the_mock_to_its_seed() {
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
        assert!(mock.control().rrset(NAME, "TXT").is_none());
        assert_eq!(mock.control().rrsets().len(), 1, "the apex NS of the seed");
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

// ---- Live (design section 12.5, TESTING_PROVIDERS.md; run only by the maintainer) --------------
//
// The five tests of the standard, by their fixed names. The provider's documented limits
// (https://desec.readthedocs.io/en/latest/rate-limits.html): writes 2 per second, 15 per minute,
// 100 per hour and 300 per day per domain; reads 10 per second and 50 per minute per account. The
// tests neither space their requests nor wait out a throttle: pacing lives in the client
// (TESTING_PROVIDERS.md, section 2.1, item 6). After a request was refused for the rate and the
// client did not repeat it, a test sends nothing more, its cleanup included, and prints every
// name and type it may have left (section 4, rule 5).
//
// Every TTL a test writes with is `live_ttl`: the `ttl` of the settings, which the operator sets
// to the zone's `minimum_ttl` (the provider sets it per domain and refuses a smaller TTL).

/// The provider of the live tests.
const ID: ProviderId = ProviderId::Desec;

/// The TTL of a new rrset when the settings state none: the client's default
/// (`DesecConfig::ttl`).
const LIVE_DEFAULT_TTL: u32 = 3600;

/// What the changes of the TTL alone add to [`live_ttl`].
const LIVE_TTL_STEP: u32 = 60;

/// The TTL the live tests write every set with, and the one the client gives a set written
/// without a TTL: the `ttl` of `ZONEWRIGHT_LIVE_DESEC_SETTINGS`, else 3600. A changed or deleted
/// set can be served from caches for the TTL it had, so the operator sets it to the smallest the
/// zone takes, its `minimum_ttl`.
fn live_ttl() -> u32 {
    let settings: Value =
        serde_json::from_str(&common::live::env("ZONEWRIGHT_LIVE_DESEC_SETTINGS")).unwrap();
    let ttl = settings
        .get("ttl")
        .and_then(Value::as_u64)
        .map_or(LIVE_DEFAULT_TTL, |ttl| u32::try_from(ttl).unwrap());
    assert!(
        ttl + LIVE_TTL_STEP <= 86_400,
        "the ttl of the settings leaves no room for a change of the TTL"
    );
    ttl
}

/// A TTL from seconds that are known to be valid.
fn secs(ttl: u32) -> Option<RrsetTtl> {
    Some(RrsetTtl::from_secs(ttl).unwrap())
}

/// An rrset of `rtype` at `name` with `ttl` and the records of `texts`.
fn live_set(name: &DomainName, rtype: RecordType, ttl: Option<u32>, texts: &[String]) -> RrSet {
    RrSet::new(
        name.clone(),
        rtype,
        ttl.and_then(secs),
        texts.iter().map(|t| rd(rtype, t)),
    )
    .unwrap()
}

/// A generated label below `zone`: `<prefix>-<16 hex digits>`.
fn label(zone: &DomainName, prefix: &str) -> DomainName {
    zone.prepend(&format!("{prefix}-{:016x}", common::live::random_u64()))
        .unwrap()
}

/// The prefix of the generated labels, from `ZONEWRIGHT_LIVE_DESEC_PREFIX`.
fn live_prefix() -> String {
    common::live::env("ZONEWRIGHT_LIVE_DESEC_PREFIX")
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

    /// True when a request since `mark` was a write (anything but a `GET`).
    fn wrote(&self, mark: usize) -> bool {
        self.since(mark)
            .iter()
            .any(|(method, _, _)| method != "GET")
    }

    /// True when a request since `mark` was answered `429` and the client did not repeat it (no
    /// later request with the same method and path): a rate refusal, after which nothing more is
    /// sent (TESTING_PROVIDERS.md, section 4, rule 5). A throttled read the client waited out and
    /// repeated is not one.
    fn rate_refused(&self, mark: usize) -> bool {
        let sent = self.since(mark);
        sent.iter().enumerate().any(|(at, (method, path, status))| {
            *status == Some(429)
                && !sent
                    .iter()
                    .skip(at + 1)
                    .any(|(m, p, _)| m == method && p == path)
        })
    }
}

/// After a rate refusal since `start`: prints that nothing more is sent, the cleanup included, and
/// every pair of `pairs` for removal by hand once the refusal has ended, and returns true.
fn live_rate_stop(test: &str, start: usize, pairs: &[(DomainName, RecordType)]) -> bool {
    if !Requests::Live.rate_refused(start) {
        return false;
    }
    eprintln!(
        "live: {test}: RATE REFUSED: a request was refused for the rate; nothing more is sent, \
         the cleanup included"
    );
    for (name, rtype) in pairs {
        eprintln!(
            "live: {test}: RATE REFUSED: once the refusal has ended, remove by hand: {name} {rtype}"
        );
    }
    true
}

/// Whether the cleanup of a live test may send its next request: not after a rate refusal since
/// `start` (`Requests::rate_refused`; `TESTING_PROVIDERS.md`, section 4, rule 5). When it may
/// not, `what` is added to `left` as not sent. deSEC's counterpart of
/// `common::live::cleanup_may_send`, which takes every `429` for a refusal.
fn live_cleanup_may_send(start: usize, left: &mut Vec<String>, what: &str) -> bool {
    if Requests::Live.rate_refused(start) {
        left.push(format!("{what}: not sent after a rate refusal"));
        return false;
    }
    true
}

/// Deletes every pair by name and type, and returns what it could not remove. After a rate
/// refusal since `start` it sends nothing more and lists what it did not get to.
async fn live_cleanup(
    start: usize,
    client: &AnyProvider,
    zone: &DomainName,
    pairs: &[(DomainName, RecordType)],
) -> Vec<String> {
    let mut left = Vec::new();
    for (name, rtype) in pairs {
        if !live_cleanup_may_send(start, &mut left, &format!("{name} {rtype}")) {
            continue;
        }
        if let Err(e) = client.delete_rrset(zone, name, *rtype, Expect::Any).await {
            left.push(format!("{name} {rtype}: {e}"));
        }
    }
    left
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

/// Prints that the name servers are not asked for a delegation, which they answer with a
/// referral and not with the set (TESTING_PROVIDERS.md, section 5, item 4).
fn live_delegation_skipped(test: &str, name: &DomainName) {
    eprintln!(
        "live: {test}: NOT APPLICABLE: the name servers for {name} NS: a delegation is answered \
         with a referral; it is read through the API only"
    );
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

/// The connection check and the listings; writes nothing (`common::live::read_only`).
///
/// Requests: the first page of the domain listing and one read of the domain (the check), the
/// domain listing, the rrset listing (one request per 500 rrsets). No name-server wait. Expected
/// duration a few seconds (estimate: no run has happened). Leaves nothing behind.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_desec_read_only() {
    common::live::read_only(ID).await;
}

/// Two TXT values at `_zw-live-<16 hex digits>` with the value operations: `Created`,
/// `Appended`, `AlreadyPresent`; the name servers serve exactly both; `Removed`, `NotPresent`,
/// `RrsetDeleted`; the name servers serve no TXT set there. Every write goes through
/// `common::live::settle_value`.
///
/// Requests: the check (two reads), six value operations, each a read of the TXT rrset and, for
/// four of them, one write (`POST`, `PATCH`, `PATCH`, `DELETE`); about 12 requests, 4 of them
/// writes. Two name-server waits of at most 120 s (the provider's propagation timeout). Expected
/// duration under a minute (estimate: no run has happened). The cleanup removes exactly the two
/// values with the value operations, also when the body failed; it leaves nothing behind by
/// design. Not applicable and not covered: nothing.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_desec_add_and_remove() {
    const TEST: &str = "add_and_remove";
    let (client, zone) = common::live::client(ID);
    let start = Requests::Live.mark();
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
            let [a, b] = &values;
            let add = |value: &Txt, expected: AddOutcome| {
                let (client, zone, name, value) =
                    (client.clone(), zone.clone(), name.clone(), value.clone());
                async move {
                    common::live::settle_value(
                        TEST,
                        "add",
                        &client,
                        &zone,
                        &name,
                        &value,
                        true,
                        expected,
                        || client.add_txt_value(&zone, &name, &value, None),
                    )
                    .await
                }
            };
            let remove = |value: &Txt, expected: RemoveOutcome| {
                let (client, zone, name, value) =
                    (client.clone(), zone.clone(), name.clone(), value.clone());
                async move {
                    common::live::settle_value(
                        TEST,
                        "removal",
                        &client,
                        &zone,
                        &name,
                        &value,
                        false,
                        expected,
                        || client.remove_txt_value(&zone, &name, &value),
                    )
                    .await
                }
            };
            assert_eq!(
                add(a, AddOutcome::Created).await.unwrap(),
                AddOutcome::Created
            );
            assert_eq!(
                add(b, AddOutcome::Appended).await.unwrap(),
                AddOutcome::Appended
            );
            assert_eq!(
                add(b, AddOutcome::AlreadyPresent).await.unwrap(),
                AddOutcome::AlreadyPresent
            );
            let served = vec![a.to_data().unwrap(), b.to_data().unwrap()];
            common::live::dns(ID, &zone, &name, RecordType::TXT, Dns::Exact(served)).await;
            assert_eq!(
                remove(a, RemoveOutcome::Removed).await.unwrap(),
                RemoveOutcome::Removed
            );
            assert_eq!(
                remove(a, RemoveOutcome::NotPresent).await.unwrap(),
                RemoveOutcome::NotPresent
            );
            assert_eq!(
                remove(b, RemoveOutcome::RrsetDeleted).await.unwrap(),
                RemoveOutcome::RrsetDeleted
            );
            common::live::dns(ID, &zone, &name, RecordType::TXT, Dns::Exact(Vec::new())).await;
        })
    };
    let outcome = body.await;
    if live_rate_stop(TEST, start, &[(name.clone(), RecordType::TXT)]) {
        if let Err(e) = outcome {
            std::panic::resume_unwind(e.into_panic());
        }
        panic!("a request was refused for the rate; the cleanup was not sent");
    }
    // Cleanup: exactly the values this test added, with the value operations.
    let mut left = Vec::new();
    for value in &values {
        if !live_cleanup_may_send(start, &mut left, &format!("{name} TXT {value:?}")) {
            continue;
        }
        if let Err(e) = client.remove_txt_value(&zone, &name, value).await {
            left.push(format!("{name} TXT {value:?}: {e}"));
        }
    }
    common::live::report_cleanup(TEST, &left);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// A record-level round trip on an A rrset at `<prefix>-<16 hex digits>`: create with two
/// records and the TTL of [`live_ttl`] (`Expect::Absent`), read back equal, found in the listing,
/// served; a replacement without a TTL that keeps one record and loses one (`Expect::Matches`),
/// read back with the TTL kept, an unchanged repeat that sends no write, served; a change of the
/// TTL alone (60 more), read back with the records as they were, served; a delete with
/// `Expect::Matches`, a read at once finds nothing, the name servers serve no A set there. Every
/// write goes through `common::live::settle_set` or `settle_delete`.
///
/// Requests: about 20, 4 of them writes (`POST`, `PATCH`, `PATCH`, `DELETE`), and the listing
/// (one request per 500 rrsets). Four name-server waits of at most 120 s. Expected duration
/// under a minute (estimate: no run has happened). The cleanup deletes that rrset, the only one
/// the test wrote, also when the body failed; it leaves nothing behind by design. Not applicable
/// and not covered: nothing.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_desec_record_round_trip() {
    const TEST: &str = "record_round_trip";
    let (client, zone) = common::live::client(ID);
    let start = Requests::Live.mark();
    let ttl = live_ttl();
    let name = label(&zone, &live_prefix());
    let first = live_set(
        &name,
        RecordType::A,
        Some(ttl),
        &["192.0.2.10".to_owned(), "192.0.2.11".to_owned()],
    );
    let second = live_set(
        &name,
        RecordType::A,
        None,
        &["192.0.2.11".to_owned(), "192.0.2.12".to_owned()],
    );
    let third = second.clone().with_ttl(secs(ttl + LIVE_TTL_STEP));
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
            let mark = Requests::Live.mark();
            common::live::stop_if_rate_refused(TEST);
            assert_eq!(
                client.set_rrset(&zone, &second, Expect::Any).await.unwrap(),
                SetOutcome::Unchanged
            );
            assert!(
                !Requests::Live.wrote(mark),
                "the unchanged repeat sent {}",
                Requests::Live.sent(mark)
            );
            served(second.records()).await;
            // The TTL alone.
            let now = second.clone().with_ttl(first.ttl());
            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "TTL change",
                    &client,
                    &zone,
                    &third,
                    SetOutcome::Replaced,
                    || client.set_rrset(&zone, &third, Expect::Matches(&now))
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
                    || client.delete_rrset(&zone, &name, RecordType::A, Expect::Matches(&third))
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
    let pairs = [(name.clone(), RecordType::A)];
    if live_rate_stop(TEST, start, &pairs) {
        if let Err(e) = body {
            std::panic::resume_unwind(e.into_panic());
        }
        panic!("a request was refused for the rate; the cleanup was not sent");
    }
    common::live::stop_if_rate_refused(TEST);
    let left = live_cleanup(start, &client, &zone, &pairs).await;
    common::live::report_cleanup(TEST, &left);
    if let Err(e) = body {
        std::panic::resume_unwind(e.into_panic());
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// The probes of the standard (`common::live::probes`), under `<prefix>-<16 hex digits>`:
///
/// - `check` of a zone the account does not hold (`zw-live-<random>.invalid`) reports it as not
///   found, and a read in it finds nothing; the statuses are printed;
/// - an AAAA set and an NS set (a delegation to a name outside the zone), each without a TTL (the
///   configured one), created and read back equal;
/// - A sets with the smallest TTL the client accepts (1) and the largest (86400): each is printed
///   as written or refused; a refusal must be `Rejected` or `InvalidInput`. The provider refuses
///   a TTL below the zone's `minimum_ttl` with `400` (documented; `Rejected`), so 1 is expected
///   to be refused unless the zone's minimum is 1.
///
/// It asks no name server (TESTING_PROVIDERS.md, section 4, rule 7). Requests: about 20, up to 8
/// of them writes (four creates, four deletes of the cleanup), spaced by the client's 5 s
/// (`min_write_interval_ms`). Expected duration under a minute (estimate: no run has happened). Everything it created is deleted afterwards by
/// name and type, also when a step failed; it leaves nothing behind by design. Not applicable and
/// not covered: nothing.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_desec_probes() {
    common::live::probes(ID).await;
}

/// Findings of one run of the assumptions, the name-server questions it asked, and whether it
/// stopped at a rate refusal.
struct Findings {
    /// What did not hold.
    failed: Vec<String>,
    /// Name-server waits that failed: each lasts the whole propagation timeout.
    dns_failures: usize,
    /// Whether the name servers are asked.
    dns: bool,
}

impl Findings {
    const TEST: &'static str = "assumptions";

    /// Name-server waits that may fail before the rest are not asked (TESTING_PROVIDERS.md,
    /// section 5, item 10).
    const DNS_FAILURES: usize = 2;

    /// Records `what` as `FAILED` unless `ok`; returns `ok`.
    fn note(&mut self, ok: bool, what: String) -> bool {
        if !ok {
            eprintln!("live: {}: FAILED: {what}", Self::TEST);
            self.failed.push(what);
        }
        ok
    }

    /// True, with a printed line and a failure, when a request since `start` was refused for the
    /// rate: the run then sends nothing more (TESTING_PROVIDERS.md, section 4, rule 5).
    fn halted(&mut self, requests: &Requests, start: usize) -> bool {
        if !requests.rate_refused(start) {
            return false;
        }
        eprintln!(
            "live: {}: RATE REFUSED: a request was refused for the rate; the run stops here",
            Self::TEST
        );
        self.failed
            .push("a request was refused for the rate; the run stopped".to_owned());
        true
    }

    /// Asks the name servers for exactly `expected` at `name` and `rtype` (TESTING_PROVIDERS.md,
    /// section 5): a delegation is NOT APPLICABLE; against the mock, or after two failed waits,
    /// the question is printed as not asked (the latter as a failure); a wait that fails is
    /// `FAILED` with `what`.
    async fn served(
        &mut self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        expected: Vec<RecordData>,
        what: &str,
    ) {
        if rtype == RecordType::NS && name != zone {
            live_delegation_skipped(Self::TEST, name);
            return;
        }
        if !self.dns {
            eprintln!("live: dns: NOT ASKED for {name} {rtype} (a run against the mock)");
            return;
        }
        if self.dns_failures >= Self::DNS_FAILURES {
            eprintln!("live: dns: NOT ASKED for {name} {rtype} (two waits failed already)");
            self.note(false, format!("{what}: not asked at the name servers"));
            return;
        }
        if !live_served(zone, name, rtype, expected).await {
            self.dns_failures += 1;
            self.note(false, format!("{what}: not served so at every name server"));
        }
    }

    /// [`live_observe`] when the name servers are asked; otherwise nothing is asked.
    async fn observe(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        expected: Vec<RecordData>,
        timeout: Duration,
    ) {
        if self.dns {
            live_observe(zone, name, rtype, expected, timeout).await;
        } else {
            eprintln!("live: observe: NOT ASKED for {name} {rtype} (a run against the mock)");
        }
    }
}

/// What a run of the assumptions writes, built once for the run and for its cleanup.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    base: DomainName,
    host: DomainName,
    /// The TTL every set is written with, and the one a set written without gets.
    ttl: u32,
    /// Sets whose create and read-back are checks.
    sets: Vec<RrSet>,
    /// Sets with the zone itself as the target of a host name: no source says how the API takes
    /// it, so a refusal (`Rejected`) is an observation; a set it took is checked like the others.
    observed: Vec<RrSet>,
    txt_name: DomainName,
    race_value_name: DomainName,
    raced: DomainName,
    scoped_name: DomainName,
    experiment: [RrSet; 2],
}

impl Plan {
    /// The plan of a run in `zone` under labels that begin with `prefix`, with every set written
    /// with `ttl` but one, written without. Checks that every type the capabilities call writable
    /// has a set and that nothing is written at the zone itself.
    #[allow(clippy::too_many_lines)]
    fn new(zone: &DomainName, prefix: &str, ttl: u32) -> Plan {
        let capabilities = ID.meta().capabilities;
        let base = label(zone, prefix);
        assert_ne!(&base, zone);
        // `prepend` takes one label, and some of the names below have two.
        let owner = |labels: &str| {
            labels
                .rsplit('.')
                .fold(base.clone(), |name, label| name.prepend(label).unwrap())
        };
        let t = Some(ttl);
        let host = owner("host");
        let s = |texts: &[&str]| texts.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>();
        let experiment_base = label(zone, prefix);
        assert_ne!(experiment_base, base);
        let experiment = [
            live_set(
                &experiment_base.prepend("asked-first").unwrap(),
                RecordType::A,
                t,
                &s(&["192.0.2.30"]),
            ),
            live_set(
                &experiment_base.prepend("*").unwrap(),
                RecordType::A,
                t,
                &s(&["192.0.2.31"]),
            ),
        ];
        let txt_name = owner("txt");
        let txt_values = [
            "zw-live-plain".to_owned(),
            "v=spf1 a; zw-live=1".to_owned(),
            "zw-live say \"hi\"".to_owned(),
            "\"zw-live in quotes\"".to_owned(),
            "zw-live back\\slash".to_owned(),
            "zw-live-café-юникод".to_owned(),
            "zw-live\ttab".to_owned(),
            "zw-live\u{1}soh\u{7f}del".to_owned(),
            "x".repeat(255),
            "y".repeat(300),
        ];
        let hex = |n: usize| "0a1b2c3d".repeat(n / 8);
        let sets: Vec<RrSet> = vec![
            // The address of the name the targets inside the zone point at; written first.
            live_set(&host, RecordType::A, t, &s(&["192.0.2.1", "192.0.2.2"])),
            live_set(&owner("*"), RecordType::A, t, &s(&["192.0.2.20"])),
            live_set(
                &owner("v6"),
                RecordType::AAAA,
                t,
                &s(&["2001:db8::10", "2001:db8::11"]),
            ),
            live_set(
                &base,
                RecordType::CAA,
                t,
                &s(&[
                    "0 issue \"ca.example.net\"",
                    "0 issuewild \"ca.example.net\"",
                    "128 iodef \"mailto:security@example.net\"",
                ]),
            ),
            live_set(
                &owner("alias"),
                RecordType::CNAME,
                t,
                &s(&["target.example.net."]),
            ),
            live_set(
                &owner("alias-in"),
                RecordType::CNAME,
                t,
                &[host.to_string()],
            ),
            live_set(
                &owner("dn"),
                RecordType::DNAME,
                t,
                &s(&["target.example.net."]),
            ),
            live_set(&owner("dn-in"), RecordType::DNAME, t, &[host.to_string()]),
            live_set(
                &owner("mx"),
                RecordType::MX,
                t,
                &[format!("10 {host}"), "20 mx.example.net.".to_owned()],
            ),
            live_set(
                &owner("sub"),
                RecordType::NS,
                t,
                &[host.to_string(), "ns.zw-live.example.net.".to_owned()],
            ),
            live_set(
                &owner("ptr"),
                RecordType::PTR,
                t,
                &[host.to_string(), "host.example.net.".to_owned()],
            ),
            live_set(
                &owner("_sip._tcp"),
                RecordType::SRV,
                t,
                &[
                    format!("10 20 5060 {host}"),
                    "20 0 5061 sip.example.net.".to_owned(),
                ],
            ),
            live_set(
                &owner("https"),
                RecordType::HTTPS,
                t,
                &[
                    "1 . alpn=h2".to_owned(),
                    format!("2 {host} alpn=h2,h3"),
                    "3 svc.example.net. port=8443".to_owned(),
                ],
            ),
            live_set(
                &owner("svcb"),
                RecordType::SVCB,
                t,
                &[
                    format!("1 {host} alpn=h2"),
                    "2 svc.example.net. port=8443".to_owned(),
                ],
            ),
            // The one set written without a TTL: the configured one.
            live_set(
                &owner("sshfp"),
                RecordType::SSHFP,
                None,
                &[format!("4 2 {}", hex(64)), format!("1 1 {}", hex(40))],
            ),
            live_set(
                &owner("_443._tcp"),
                RecordType::TLSA,
                t,
                &[format!("3 1 1 {}", hex(64)), format!("2 0 1 {}", hex(64))],
            ),
            RrSet::new(
                txt_name.clone(),
                RecordType::TXT,
                secs(ttl),
                txt_values.iter().map(|v| txt(v).to_data().unwrap()),
            )
            .unwrap(),
        ];
        let observed = vec![
            live_set(
                &owner("alias-apex"),
                RecordType::CNAME,
                t,
                &[zone.to_string()],
            ),
            live_set(&owner("dn-apex"), RecordType::DNAME, t, &[zone.to_string()]),
            live_set(
                &owner("mx-apex"),
                RecordType::MX,
                t,
                &[format!("10 {zone}")],
            ),
            live_set(&owner("sub-apex"), RecordType::NS, t, &[zone.to_string()]),
            live_set(&owner("ptr-apex"), RecordType::PTR, t, &[zone.to_string()]),
            live_set(
                &owner("_apex._tcp"),
                RecordType::SRV,
                t,
                &[format!("10 20 5060 {zone}")],
            ),
            live_set(
                &owner("https-apex"),
                RecordType::HTTPS,
                t,
                &[format!("1 {zone} alpn=h2")],
            ),
            live_set(
                &owner("svcb-apex"),
                RecordType::SVCB,
                t,
                &[format!("1 {zone} alpn=h2")],
            ),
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
        for s in sets.iter().chain(&observed).chain(&experiment) {
            assert!(capabilities.can_write(s.rtype()), "{}", s.rtype());
            assert!(s.name() != zone, "a set at the zone itself");
        }
        Plan {
            zone: zone.clone(),
            race_value_name: owner("txt-race"),
            raced: owner("race"),
            scoped_name: owner("scoped"),
            base,
            host,
            ttl,
            sets,
            observed,
            txt_name,
            experiment,
        }
    }

    /// Every name and type a run may write at, for the announcement and the cleanup. The inputs
    /// of the refusals (item 7) are not in it: the client refuses them before any write.
    fn created(&self) -> Vec<(DomainName, RecordType)> {
        let mut created: Vec<(DomainName, RecordType)> = self
            .sets
            .iter()
            .chain(&self.observed)
            .map(|s| (s.name().clone(), s.rtype()))
            .collect();
        created.push((self.raced.clone(), RecordType::A));
        created.push((self.race_value_name.clone(), RecordType::TXT));
        created.push((self.scoped_name.clone(), RecordType::TXT));
        created.extend(
            self.experiment
                .iter()
                .map(|s| (s.name().clone(), s.rtype())),
        );
        created
    }
}

/// The items of the assumptions (`TESTING_PROVIDERS.md`, section 6), run by
/// `live_desec_assumptions` against the live API and by
/// `desec_assumptions_steps_hold_against_the_mock` against the mock. Returns what did not hold.
/// `dns` asks the zone's name servers; without it every question is printed as not asked.
/// `scoped` is the client of the restricted token, or the reason there is none. The
/// documentation of the live test says what each item does.
// The output of a run is its record.
#[allow(clippy::too_many_lines)]
async fn assumptions_steps(
    plan: Plan,
    client: Arc<AnyProvider>,
    other: Arc<AnyProvider>,
    scoped: Result<Arc<AnyProvider>, &'static str>,
    requests: Requests,
    dns: bool,
) -> Vec<String> {
    const TEST: &str = Findings::TEST;
    let capabilities = ID.meta().capabilities;
    let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
        panic!("the client's record types are not a list");
    };
    let Plan {
        zone,
        base,
        host,
        ttl,
        sets,
        observed,
        txt_name,
        race_value_name,
        raced,
        scoped_name,
        experiment,
    } = plan;
    let start = requests.mark();
    let mut f = Findings {
        failed: Vec::new(),
        dns_failures: 0,
        dns,
    };
    let owner = |labels: &str| {
        labels
            .rsplit('.')
            .fold(base.clone(), |name, label| name.prepend(label).unwrap())
    };
    let below = |name: &DomainName| name.is_within(&base);
    eprintln!("live: {TEST}: works below {base}");

    // 1. The zone itself, read only.
    let report = client.check([&zone]).await;
    eprintln!("live: {TEST}: check of the zone: {report:?}");
    f.note(
        matches!(&report, Ok(r) if r.credentials_verified && r.zones[0].found),
        format!("the check of the zone: {report:?}"),
    );
    // SOA "cannot be read or written through this interface" (the client's `records.rs`): it is
    // not a type of the client, refused before any request.
    let mark = requests.mark();
    let soa = client.get_rrset(&zone, &zone, RecordType::SOA).await;
    eprintln!(
        "live: {TEST}: the zone's SOA is not read: the API offers none (the client answers {:?}, \
         sent {})",
        soa.as_ref().map_err(Error::kind),
        requests.sent(mark)
    );
    f.note(
        matches!(&soa, Err(e) if e.kind() == ErrorKind::UnsupportedRecordType)
            && requests.since(mark).is_empty(),
        format!("a read of the zone's SOA is not refused before any request: {soa:?}"),
    );
    let apex_ns = client.get_rrset(&zone, &zone, RecordType::NS).await;
    eprintln!("live: {TEST}: the zone's NS rrset reads as {apex_ns:?}");
    match &apex_ns {
        Ok(Some(apex_ns)) => {
            f.note(
                apex_ns.records().iter().all(RecordData::is_canonical),
                "the zone's NS rrset holds non-canonical data".to_owned(),
            );
            eprintln!("live: {TEST}: the zone's NS rrset at the name servers, an observation");
            f.observe(
                &zone,
                &zone,
                RecordType::NS,
                apex_ns.records().to_vec(),
                Duration::from_secs(10),
            )
            .await;
        }
        _ => {
            f.note(false, "the zone's NS rrset cannot be read".to_owned());
        }
    }

    // 2. Every set: created, read back equal and canonical, unchanged on a repeat.
    let mut written: Vec<RrSet> = Vec::new();
    for (set, checked) in sets
        .iter()
        .map(|s| (s, true))
        .chain(observed.iter().map(|s| (s, false)))
    {
        if f.halted(&requests, start) {
            return f.failed;
        }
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
        if !checked {
            if let Err(e) = &outcome
                && e.kind() == ErrorKind::Rejected
            {
                eprintln!(
                    "live: {TEST}: OBSERVED: the API refuses {name} {rtype} with the zone itself \
                     as the target: {e}"
                );
                continue;
            }
            eprintln!(
                "live: {TEST}: OBSERVED: {name} {rtype} with the zone itself as the target: \
                 {outcome:?}"
            );
        }
        if !f.note(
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
        // The set as it stands, with the TTL the API states.
        let stands = match &read {
            Ok(Some(read)) => set.clone().with_ttl(read.ttl()),
            _ => set.clone(),
        };
        written.push(stands);
        let equal = matches!(&read, Ok(Some(read)) if read.same_records(set)
            && read.records().iter().all(RecordData::is_canonical));
        f.note(
            equal,
            format!("{name} {rtype} does not read back as written: {read:?}"),
        );
        if let Ok(Some(read)) = &read {
            // A set written without a TTL gets the configured one.
            let asked = set.ttl().or(secs(ttl));
            f.note(
                read.ttl() == asked,
                format!(
                    "{name} {rtype} written with TTL {:?} reads {:?}",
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
        f.note(
            matches!(repeat, Ok(SetOutcome::Unchanged)) && !requests.wrote(mark),
            format!("a repeat of {name} {rtype} is not unchanged without a write: {repeat:?}"),
        );
    }
    if f.halted(&requests, start) {
        return f.failed;
    }
    // Two creates of one name and type by clients that do not share a lock. The API answers a
    // create of an rrset that exists with `400` (documented), which the client follows with a
    // new read: `Created`, `Replaced` or `Conflict`, never `Rejected`.
    let first = live_set(&raced, RecordType::A, Some(ttl), &["192.0.2.21".to_owned()]);
    let second = live_set(&raced, RecordType::A, Some(ttl), &["192.0.2.22".to_owned()]);
    let mark = requests.mark();
    let (a, b) = tokio::join!(
        client.set_rrset(&zone, &first, Expect::Any),
        other.set_rrset(&zone, &second, Expect::Any),
    );
    eprintln!(
        "live: {TEST}: two creates of {raced} A at once gave {a:?} and {b:?}, sent {}",
        requests.sent(mark)
    );
    for outcome in [&a, &b] {
        f.note(
            matches!(outcome, Ok(SetOutcome::Created | SetOutcome::Replaced))
                || matches!(outcome, Err(e) if e.kind() == ErrorKind::Conflict),
            format!("a racing create of {raced} A: {outcome:?}"),
        );
    }
    if let Ok(Some(raced_set)) = client.get_rrset(&zone, &raced, RecordType::A).await {
        eprintln!("live: {TEST}: after the race {raced} A reads {raced_set:?}");
        written.push(raced_set);
    }

    // 3. The listing of the zone.
    if f.halted(&requests, start) {
        return f.failed;
    }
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
            let soa_listed = listing.rrsets.iter().any(|l| l.rtype() == RecordType::SOA);
            f.note(
                !soa_listed,
                "the listing holds an SOA rrset, which the API does not show".to_owned(),
            );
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
                f.note(
                    listed.contains(&set),
                    format!(
                        "{} {} is not in the listing as written, with its TTL",
                        set.name(),
                        set.rtype()
                    ),
                );
            }
            f.note(
                listed.len() == written.len(),
                format!(
                    "the listing holds {} rrsets under the label, {} were written",
                    listed.len(),
                    written.len()
                ),
            );
        }
        Err(e) => {
            f.note(false, format!("the listing failed: {e:?}"));
        }
    }

    // 4. The name servers serve exactly each set; the wildcard is asked by its own name.
    for set in &written {
        let (name, rtype) = (set.name(), set.rtype());
        f.served(
            &zone,
            name,
            rtype,
            set.records().to_vec(),
            &format!("{name} {rtype} as written"),
        )
        .await;
    }

    // 5. Replacements without a TTL, which keep the set's, each read back and asked at the name
    // servers. A replacement that held takes the place of its set in `written`.
    let txt_now = written
        .iter()
        .find(|w| w.name() == &txt_name && w.rtype() == RecordType::TXT)
        .cloned();
    let mut replacements = vec![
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
            &owner("_sip._tcp"),
            RecordType::SRV,
            None,
            &[
                format!("10 20 5070 {host}"),
                "20 0 5061 sip.example.net.".to_owned(),
            ],
        ),
    ];
    if let Some(txt_now) = &txt_now {
        let mut records: Vec<RecordData> = txt_now.records().iter().skip(1).cloned().collect();
        records.push(txt("zw-live-changed").to_data().unwrap());
        replacements.push(RrSet::new(txt_name.clone(), RecordType::TXT, None, records).unwrap());
    }
    for after in &replacements {
        if f.halted(&requests, start) {
            return f.failed;
        }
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
        f.note(
            ok,
            format!("the replacement of {name} {rtype} did not hold"),
        );
        if let Ok(Some(read)) = &read {
            f.note(
                read.ttl() == secs(ttl),
                format!(
                    "{name} {rtype} replaced without a TTL reads {:?}, the set had {ttl}",
                    read.ttl()
                ),
            );
        }
        if !ok {
            continue;
        }
        let now = after.clone().with_ttl(secs(ttl));
        if let Some(slot) = written.get_mut(position) {
            *slot = now.clone();
        }
        f.served(
            &zone,
            name,
            rtype,
            now.records().to_vec(),
            &format!("{name} {rtype} as replaced"),
        )
        .await;
    }

    // 6. A change of the TTL alone, on one set of every writable type.
    let raised = secs(ttl + LIVE_TTL_STEP);
    let mut retuned_types = Vec::new();
    for (name, rtype) in [
        (host.clone(), RecordType::A),
        (owner("v6"), RecordType::AAAA),
        (base.clone(), RecordType::CAA),
        (owner("alias-in"), RecordType::CNAME),
        (owner("dn"), RecordType::DNAME),
        (owner("https"), RecordType::HTTPS),
        (owner("mx"), RecordType::MX),
        (owner("sub"), RecordType::NS),
        (owner("ptr"), RecordType::PTR),
        (owner("_sip._tcp"), RecordType::SRV),
        (owner("sshfp"), RecordType::SSHFP),
        (owner("svcb"), RecordType::SVCB),
        (owner("_443._tcp"), RecordType::TLSA),
        (txt_name.clone(), RecordType::TXT),
    ] {
        if f.halted(&requests, start) {
            return f.failed;
        }
        let Some(position) = written
            .iter()
            .position(|w| w.name() == &name && w.rtype() == rtype)
        else {
            continue;
        };
        let Some(retuned) = written.get(position).map(|w| w.clone().with_ttl(raised)) else {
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
        f.note(
            ok,
            format!("a TTL change of {name} {rtype} did not leave the set with the new TTL"),
        );
        if !ok {
            continue;
        }
        retuned_types.push(rtype);
        if let Some(slot) = written.get_mut(position) {
            *slot = retuned.clone();
        }
        f.served(
            &zone,
            &name,
            rtype,
            retuned.records().to_vec(),
            &format!("{name} {rtype} after the TTL change"),
        )
        .await;
    }
    for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
        f.note(
            retuned_types.contains(rtype),
            format!("no TTL change of a set of type {rtype} held"),
        );
    }
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a change from the provider's default TTL to a number and \
         back: the provider has no default TTL of its own (`ttl` is mandatory on every rrset)"
    );

    // 7. What the client refuses before any write.
    if f.halted(&requests, start) {
        return f.failed;
    }
    let refused = owner("refused");
    let outside = dn("zw-live.example.net");
    let refused_ok = |outcome: &Result<(), Error>| {
        matches!(outcome, Err(e) if matches!(
            e.kind(),
            ErrorKind::InvalidInput | ErrorKind::UnsupportedRecordType | ErrorKind::NameOutsideZone
        ))
    };
    let a_with = |name: &DomainName, ttl: Option<RrsetTtl>| {
        RrSet::new(
            name.clone(),
            RecordType::A,
            ttl,
            [rd(RecordType::A, "192.0.2.40")],
        )
        .unwrap()
    };
    let many: Vec<RecordData> = (0..4092)
        .map(|i| rd(RecordType::A, &format!("10.{}.{}.1", i / 256, i % 256)))
        .collect();
    let huge = txt(&"z".repeat(64_001));
    let set_refusals = [
        ("a name outside the zone", a_with(&outside, secs(ttl))),
        ("TTL 0", a_with(&refused, secs(0))),
        ("TTL 86401", a_with(&refused, secs(86_401))),
        (
            "the provider's default TTL",
            a_with(&refused, Some(RrsetTtl::ProviderDefault)),
        ),
        (
            "a CAA value with a backslash escape",
            live_set(
                &refused,
                RecordType::CAA,
                Some(ttl),
                &["0 issue \"ca\\\\example.net\"".to_owned()],
            ),
        ),
        (
            "a DS set (a type the provider manages)",
            live_set(
                &refused,
                RecordType::from_code(43),
                Some(ttl),
                &[
                    "\\# 36 3039 0d 02 2bb183af5f22588179a53b0a98631fad1a292118bd0b6e4c3e3ac58e0f2c42b0"
                        .to_owned(),
                ],
            ),
        ),
        (
            "an A set of 4092 records",
            RrSet::new(refused.clone(), RecordType::A, secs(ttl), many).unwrap(),
        ),
        (
            "a TXT set over 64,000 characters in JSON",
            RrSet::new(
                refused.clone(),
                RecordType::TXT,
                secs(ttl),
                [huge.to_data().unwrap()],
            )
            .unwrap(),
        ),
    ];
    for (what, set) in &set_refusals {
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(&zone, set, Expect::Any).await.map(|_| ());
        eprintln!(
            "live: {TEST}: {what} through set_rrset: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        f.note(
            refused_ok(&outcome) && !requests.wrote(mark),
            format!("{what} was not refused by set_rrset before a write: {outcome:?}"),
        );
    }
    let value = txt("zw-live-refused");
    let value_refusals = [
        ("a name outside the zone", &outside, &value, secs(ttl)),
        ("TTL 0", &refused, &value, secs(0)),
        ("TTL 86401", &refused, &value, secs(86_401)),
        (
            "the provider's default TTL",
            &refused,
            &value,
            Some(RrsetTtl::ProviderDefault),
        ),
        (
            "a TXT value over 64,000 characters in JSON",
            &refused,
            &huge,
            secs(ttl),
        ),
    ];
    for (what, name, value, ttl) in value_refusals {
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client
            .add_txt_value(&zone, name, value, ttl)
            .await
            .map(|_| ());
        eprintln!(
            "live: {TEST}: {what} through add_txt_value: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        f.note(
            refused_ok(&outcome) && !requests.wrote(mark),
            format!("{what} was not refused by add_txt_value before a write: {outcome:?}"),
        );
    }

    // 8. TXT value operations. A value joins the set the record level wrote and leaves.
    let txt_now = written
        .iter()
        .find(|w| w.name() == &txt_name && w.rtype() == RecordType::TXT)
        .cloned();
    if let Some(txt_now) = txt_now {
        if f.halted(&requests, start) {
            return f.failed;
        }
        let joined = txt("zw-live joined \"value\" \\ ü");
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
        f.note(
            matches!(added, Ok(AddOutcome::Appended)),
            format!("a value added to the TXT set: {added:?}"),
        );
        let mut with: Vec<RecordData> = txt_now.records().to_vec();
        with.push(joined.to_data().unwrap());
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: with the value {txt_name} TXT reads {read:?}");
        f.note(
            matches!(&read, Ok(Some(read)) if read.records().len() == with.len()
                && with.iter().all(|r| read.contains(r))
                && read.ttl() == txt_now.ttl()),
            "the TXT set does not hold its values and the added one".to_owned(),
        );
        f.served(
            &zone,
            &txt_name,
            RecordType::TXT,
            with,
            "the TXT set with the added value",
        )
        .await;
        if f.halted(&requests, start) {
            return f.failed;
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
        f.note(
            matches!(removed, Ok(RemoveOutcome::Removed)),
            format!("the value removed from the TXT set: {removed:?}"),
        );
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        f.note(
            matches!(&read, Ok(Some(read)) if read == &txt_now),
            format!("after the removal the TXT set reads {read:?}"),
        );
        f.served(
            &zone,
            &txt_name,
            RecordType::TXT,
            txt_now.records().to_vec(),
            "the TXT set after the removal",
        )
        .await;
    }
    // Two clients of different contexts add one value at once. Both read no rrset and create
    // it; the slower meets the documented `400` and reads again: `Created`, `AlreadyPresent` or
    // `Conflict`.
    {
        if f.halted(&requests, start) {
            return f.failed;
        }
        let value = txt("zw-live raced \"value\"");
        let mark = requests.mark();
        let (a, b) = tokio::join!(
            client.add_txt_value(&zone, &race_value_name, &value, secs(ttl)),
            other.add_txt_value(&zone, &race_value_name, &value, secs(ttl)),
        );
        eprintln!(
            "live: {TEST}: two adds of one value at {race_value_name} at once gave {a:?} and \
             {b:?}, sent {}",
            requests.sent(mark)
        );
        for outcome in [&a, &b] {
            f.note(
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
        eprintln!(
            "live: {TEST}: after the race {race_value_name} TXT reads {read:?} ({} copies of the \
             value)",
            read.as_ref().ok().and_then(Option::as_ref).map_or(0, |r| r
                .records()
                .iter()
                .filter(|d| **d == data)
                .count())
        );
        f.note(
            matches!(&read, Ok(Some(read)) if read.records() == [data.clone()]),
            format!("after the race {race_value_name} does not hold the value once"),
        );
        f.served(
            &zone,
            &race_value_name,
            RecordType::TXT,
            vec![data],
            &format!("the value at {race_value_name}"),
        )
        .await;
        if f.halted(&requests, start) {
            return f.failed;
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
        f.note(
            matches!(removed, Ok(RemoveOutcome::RrsetDeleted)),
            format!("the raced value removed: {removed:?}"),
        );
        f.served(
            &zone,
            &race_value_name,
            RecordType::TXT,
            Vec::new(),
            &format!("no value at {race_value_name}"),
        )
        .await;
    }

    // 10. The client's assumptions that the items above do not check.
    // `api.rs`, `probe`: a token restricted by policies may list the domains, which `check`
    // reads. The token's policies must not allow a write at the test's names: a write there is
    // `Forbidden` (`403`, the transport's mapping) and leaves nothing.
    match &scoped {
        Ok(scoped) => {
            if f.halted(&requests, start) {
                return f.failed;
            }
            let mark = requests.mark();
            let report = scoped.check([&zone]).await;
            eprintln!(
                "live: {TEST}: the check with the restricted token: {report:?}, sent {}",
                requests.sent(mark)
            );
            f.note(
                matches!(&report, Ok(r) if r.credentials_verified && r.zones[0].found),
                format!("the check with the restricted token: {report:?}"),
            );
            let value = txt("zw-live-scoped");
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            let added = scoped
                .add_txt_value(&zone, &scoped_name, &value, secs(ttl))
                .await;
            eprintln!(
                "live: {TEST}: a value added at {scoped_name} with the restricted token: \
                 {added:?}, sent {}",
                requests.sent(mark)
            );
            let read = client.get_rrset(&zone, &scoped_name, RecordType::TXT).await;
            f.note(
                matches!(&added, Err(e) if e.kind() == ErrorKind::Forbidden)
                    && matches!(read, Ok(None)),
                format!(
                    "a write the restricted token may not make: {added:?}, then {scoped_name} \
                     TXT reads {read:?}"
                ),
            );
        }
        Err(reason) => eprintln!(
            "live: {TEST}: NOT COVERED: a token restricted by policies lists the domains and is \
             refused a write it may not make: {reason}"
        ),
    }
    eprintln!(
        "live: {TEST}: NOT COVERED: the answer to a PATCH of an rrset that does not exist (the \
         client takes 404 as gone since the read): the crate's public API cannot place another \
         writer's delete between a change's read and its write"
    );
    eprintln!(
        "live: {TEST}: NOT COVERED: how the API reads a backslash escape in a value of a type \
         other than TXT: the client never sends one (refused in item 7)"
    );

    // 9. Deletes, and a read at once after each.
    for set in &written {
        if f.halted(&requests, start) {
            return f.failed;
        }
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        if name == &txt_name {
            // Two clients that do not share a lock: both read the rrset and both delete it; the
            // API answers `204` also for an rrset that is not there (documented).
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
            f.note(
                done(&a) && done(&b) && (a.is_ok() || b.is_ok()),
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
                requests.sent(mark)
            );
            f.note(
                matches!(outcome, Ok(DeleteOutcome::Deleted)),
                format!("delete {name} {rtype}: {outcome:?}"),
            );
        }
        let read = client.get_rrset(&zone, name, rtype).await;
        f.note(
            matches!(read, Ok(None)),
            format!("a read at once after the delete of {name} {rtype}: {read:?}"),
        );
    }
    eprintln!("live: {TEST}: a read at once after each delete found nothing, unless noted above");
    for set in &written {
        let (name, rtype) = (set.name(), set.rtype());
        f.served(
            &zone,
            name,
            rtype,
            Vec::new(),
            &format!("{name} {rtype} after its delete"),
        )
        .await;
    }

    // 11. The experiment, under its own label: only what the API answers can fail the test here.
    {
        if f.halted(&requests, start) {
            return f.failed;
        }
        let [asked_first, wildcard] = &experiment;
        let name = asked_first.name();
        eprintln!("live: {TEST}: experiment: {name} A asked for before it exists");
        f.observe(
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
            f.note(
                matches!(outcome, Ok(SetOutcome::Created)),
                format!("experiment: create {} A: {outcome:?}", set.name()),
            );
        }
        let wait = ID
            .meta()
            .default_propagation_timeout
            .unwrap_or(Duration::from_secs(300));
        eprintln!("live: {TEST}: experiment: {name} A, asked for before it existed");
        f.observe(
            &zone,
            name,
            RecordType::A,
            asked_first.records().to_vec(),
            wait,
        )
        .await;
        let name = wildcard.name();
        eprintln!("live: {TEST}: experiment: {name} A, never asked for, next to the name that was");
        f.observe(
            &zone,
            name,
            RecordType::A,
            wildcard.records().to_vec(),
            wait,
        )
        .await;
        for set in &experiment {
            if f.halted(&requests, start) {
                return f.failed;
            }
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
            f.note(
                matches!(outcome, Ok(DeleteOutcome::Deleted)),
                format!("experiment: delete {} A: {outcome:?}", set.name()),
            );
        }
    }
    f.halted(&requests, start);
    f.failed
}

/// The client of the restricted token of the assumptions test: the credentials JSON of
/// `ZONEWRIGHT_LIVE_DESEC_SCOPED_CREDENTIALS` with the settings of
/// `ZONEWRIGHT_LIVE_DESEC_SETTINGS`, or the reason there is none.
fn live_scoped_client() -> Result<Arc<AnyProvider>, &'static str> {
    common::live::log();
    let Ok(credentials) = std::env::var("ZONEWRIGHT_LIVE_DESEC_SCOPED_CREDENTIALS") else {
        return Err("ZONEWRIGHT_LIVE_DESEC_SCOPED_CREDENTIALS is not set");
    };
    let settings = common::live::env("ZONEWRIGHT_LIVE_DESEC_SETTINGS");
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client =
        AnyProvider::from_json(ID, &settings, &SecretString::from(credentials), &ctx).unwrap();
    Ok(Arc::new(client))
}

/// Exercises everything the client assumes (TESTING_PROVIDERS.md, section 6) in the zone
/// `ZONEWRIGHT_LIVE_DESEC_ZONE` under one generated label `<ZONEWRIGHT_LIVE_DESEC_PREFIX>-<16 hex
/// digits>` (the experiment under a second one); it writes nothing at the zone itself. Every item
/// prints what it met (`live: assumptions: ...`); a check that does not hold is printed as
/// `FAILED` and the run goes on, and the test fails at its end with the list. Its items are
/// `assumptions_steps`, which `desec_assumptions_steps_hold_against_the_mock` runs against the
/// mock in the default test run; a write that ends in an error of unknown outcome is settled by a
/// read (`common::live::settle`).
///
/// Every set is written with the TTL of [`live_ttl`] (the `ttl` of the settings, which the
/// operator sets to the zone's `minimum_ttl`), but one, written without a TTL, which gets that
/// same configured TTL.
///
/// 1. The zone itself, read only: `check`; the SOA, which the API does not offer, refused by the
///    client before any request and absent from the listing; the NS rrset as the client reads it,
///    and at the name servers as an observation (one wait of 10 s).
/// 2. One rrset or more of every writable type (A, AAAA, CAA, CNAME, DNAME, HTTPS, MX, NS, PTR,
///    SRV, SSHFP, SVCB, TLSA, TXT), each created with `Expect::Absent`, read back equal and
///    canonical with its TTL, and `Unchanged` without a write when set again:
///    - names: the label itself (CAA), names below it, a wildcard (`*` sent as `%2A`),
///      `_sip._tcp` and `_443._tcp`;
///    - two members or more in every set of a type that takes several;
///    - CNAME, DNAME, MX, NS, PTR, SRV, HTTPS and SVCB targets outside the zone and inside it
///      (a name given an address first); with the zone itself as the target, one set of each
///      of those types as an observation: no source says how the API takes it, so a refusal
///      (`Rejected`) is printed as `OBSERVED` and the set is not written; a set it took is
///      checked like the others;
///    - CAA with the tags `issue`, `issuewild` and `iodef`, the flags 0 and 128;
///    - HTTPS with `.` and host-name targets, `alpn` with one and two identifiers and `port`;
///      SVCB in service mode;
///    - TXT values: plain; a space and `;` and `=`; a double quote inside; wrapped in double
///      quotes; a backslash; text outside ASCII; a tab and control octets (`\DDD`, which the
///      documentation gives for binary data); exactly 255 octets; 300 octets (the documentation:
///      longer strings are split);
///    - two creates of one A set at once by two clients of different contexts: the API answers a
///      create of an existing rrset with `400` (documented), which the client follows with a
///      new read, so each must give `Created`, `Replaced` or `Conflict`, never `Rejected`.
/// 3. `list_rrsets` holds every one of those sets with the same records and TTL, nothing else
///    under the label, and no SOA; the number of listing requests and what it skipped are
///    printed.
/// 4. Every authoritative name server serves exactly each set (`common::live::dns`), the
///    wildcard asked by its own name.
/// 5. Replacements without a TTL, which keep the set's: an A set that keeps one member and loses
///    one, a CNAME target, an MX priority alone, an SRV port alone, a TXT set in which one value
///    changes; each read back, its TTL checked, and asked at the name servers.
/// 6. A change of the TTL alone (60 more) on a set of every writable type: read back with the
///    records as they were, and served.
/// 7. What the client refuses before any write (`InvalidInput`, `UnsupportedRecordType` or
///    `NameOutsideZone`, and no write in the request record): through `set_rrset`, a name outside
///    the zone, TTL 0 and 86401, the provider's default TTL, a CAA value with a backslash escape
///    (the client sends escapes in TXT only), a DS set (a type the provider manages), an A set of
///    4092 records and a TXT set over 64,000 characters in JSON (the documented limits); through
///    `add_txt_value`, a name outside the zone, TTL 0 and 86401, the provider's default TTL, and
///    a value over 64,000 characters in JSON. The SOA and the apex NS set are refused before any
///    request too, but a test never writes at the apex: the mock tests
///    (`desec_protected_sets_send_nothing`) cover them.
/// 8. TXT value operations: a value joins the TXT set the record level wrote and leaves it, the
///    other values staying (asked at the name servers each time); two clients of different
///    contexts adding one value at once (each `Created`, `AlreadyPresent` or `Conflict`), after
///    which the name holds the value once, served, then removed and no longer served.
/// 9. Deletes: the TXT set by two clients of different contexts at once, every other set by one
///    with `Expect::Matches`; a read at once afterwards finds nothing, and then no name server
///    serves any of them.
/// 10. The client's assumptions (the hits of `grep -rniE 'assum|not (been )?observed|not
///     seen|not tried|infer|unverified|not verified' src/providers/desec/`): that `*` in a path
///     is taken as `%2A` (item 2, the wildcard); that the API's canonical text of CAA, DNAME,
///     HTTPS, PTR, SRV, SSHFP and SVCB reads back equal to the crate's and a set written back is a
///     no-op (items 2 and 3); that a token restricted by policies may list the domains, which
///     `check` reads: with `ZONEWRIGHT_LIVE_DESEC_SCOPED_CREDENTIALS` (the credentials JSON of a
///     second token of the account whose policies allow no write at the test's names, such as a
///     default policy with `perm_write` false), `check` with that token must find the zone, and a
///     value added with it at a generated name must be refused as `Forbidden` and leave nothing.
///     The hit about the zone's `minimum_ttl` ("3600 is what lego and dns-update assume") is
///     about other clients: this client leaves the zone's floor to the API, and
///     `live_desec_probes` shows the refusal of TTL 1.
/// 11. Last, an experiment that only prints and cannot fail the test (only the API's answers can),
///     under a second generated label: the name servers are asked for an A set at `asked-first`
///     before it exists; then it and a wildcard next to it are created, and each is waited for at
///     the name servers for up to 120 s (the provider's propagation timeout), with the time every
///     server took printed; both are deleted and their removal is not waited for.
///
/// Not applicable: a change from the provider's default TTL to a number and back (the provider
/// has no default TTL: `ttl` is mandatory on every rrset); the name servers for the NS sets
/// (delegations, answered with a referral: read through the API only).
///
/// Not covered: a token restricted by policies, when `ZONEWRIGHT_LIVE_DESEC_SCOPED_CREDENTIALS`
/// is not set (printed); the answer to a `PATCH` of an rrset that does not exist, which the
/// client takes as `404`, "gone since the read" (the crate's public API cannot place another
/// writer's delete between a change's read and its write; a probe of plain requests settles it);
/// how the API reads a backslash escape in a value of a type other than TXT (the client never
/// sends one); the empty TXT value (probe P1).
///
/// About 85 writes (26 creates, 2 racing creates, 5 replacements, 14 TTL changes, 6 value
/// operations that write, 27 deletes, 4 in the experiment, 1 refused write of the restricted
/// token) and about 200 reads; about 75 waits at the name servers, each usually answered within
/// seconds and waited for at most 120 s. The provider allows 15 writes a minute and 100 an hour
/// per domain, and 50 reads a minute per account; the client spaces its writes by 5 s
/// (`min_write_interval_ms`), so the run lasts at least seven minutes, and it must have an hour
/// of its own; it stops at the first rate refusal the client does not wait out (estimate: no run
/// has happened). Everything it created is deleted afterwards by name and type,
/// also when an item failed, unless a rate refusal stopped it: then every name and type it may
/// have written is printed for removal by hand. It leaves nothing behind by design and touches
/// nothing else.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_desec_assumptions() {
    const TEST: &str = "assumptions";
    let (client, zone) = common::live::client(ID);
    let start = Requests::Live.mark();
    // A second client with a context, and so with name locks, of its own.
    let (other, _) = common::live::client(ID);
    let scoped = live_scoped_client();
    let plan = Plan::new(&zone, &live_prefix(), live_ttl());
    let created = plan.created();
    common::live::announce(
        TEST,
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
    );
    let body = tokio::spawn(assumptions_steps(
        plan,
        client.clone(),
        other,
        scoped,
        Requests::Live,
        true,
    ));
    let outcome = body.await;
    if live_rate_stop(TEST, start, &created) {
        if let Err(e) = outcome {
            std::panic::resume_unwind(e.into_panic());
        }
        panic!("a request was refused for the rate; the cleanup was not sent");
    }
    // Cleanup: every name and type the test may have written at, all below its own labels.
    let left = live_cleanup(start, &client, &zone, &created).await;
    common::live::report_cleanup(TEST, &left);
    let failed = match outcome {
        Ok(failed) => failed,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    };
    assert!(left.is_empty(), "cleanup failed: {left:?}");
    assert!(
        failed.is_empty(),
        "{} assumptions did not hold:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

/// The twin of `live_desec_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2): the same
/// items against the mock, without the name servers and without the restricted token (the mock
/// does not model token policies; printed as not covered). Every item holds, and after the
/// cleanup no rrset is left under the labels.
#[tokio::test]
async fn desec_assumptions_steps_hold_against_the_mock() {
    let mock = DesecMock::start(Seed::standard()).await;
    let ttl = Seed::standard().minimum_ttl;
    let build = || {
        Arc::new(
            AnyProvider::from_json(
                ID,
                &json!({ "base_url": mock.base_url(), "ttl": ttl, "min_write_interval_ms": 0 })
                    .to_string(),
                &SecretString::from(json!({ "api_token": TOKEN }).to_string()),
                // A context each, as two processes would have: the clients share no name
                // locks, so the items of two clients at once race as in the live run.
                &context(),
            )
            .unwrap(),
        )
    };
    let client = build();
    let zone = zone();
    let plan = Plan::new(&zone, "zwlive", ttl);
    let failed = assumptions_steps(
        plan.clone(),
        client.clone(),
        build(),
        Err("the mock does not model token policies"),
        Requests::Mock(mock.log().clone()),
        false,
    )
    .await;
    assert!(failed.is_empty(), "{failed:#?}");
    for (name, rtype) in plan.created() {
        client
            .delete_rrset(&zone, &name, rtype, Expect::Any)
            .await
            .unwrap();
    }
    let labels = [
        plan.base.clone(),
        plan.experiment[0].name().parent().unwrap(),
    ];
    let left: Vec<String> = mock
        .control()
        .rrsets()
        .into_iter()
        .map(|r| format!("{}.{}", r.subname, r.zone))
        .filter(|name| !name.starts_with('.'))
        .filter(|name| labels.iter().any(|label| dn(name).is_within(label)))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

// ---- What is not offered ------------------------------------------------------------------------

/// What deSEC does not offer is `Unsupported` before any request (the kept reading was never
/// observed there, and the SOA "cannot be read or written through this interface"): the kept
/// reading of TXT (with the part `TxtBoundariesKept` where the operation itself is offered),
/// `get_soa`, `update_soa`, and a write of the NS rrset at the zone apex (with the part `ApexNs`
/// where NS can be written, `UnsupportedRecordType` where it cannot).
#[tokio::test]
async fn desec_extras_not_offered_send_nothing() {
    use zonewright::{Operation, OperationPart, TxtBoundaries};
    let (mock, client) = setup().await;
    let caps = &zonewright::ProviderId::Desec.meta().capabilities;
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
