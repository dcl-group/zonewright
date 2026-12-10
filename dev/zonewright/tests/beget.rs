//! Tests of the Beget client (`beget`) against its mock.
#![cfg(feature = "beget")]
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
use zonewright::providers::beget::{Beget, BegetConfig, BegetCredentials};
use zonewright::{
    AddOutcome, AnyProvider, Context, DomainName, Error, ErrorKind, Expect, Operation, Provider,
    ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, TtlSupport, Txt,
    ValueGuarantee,
};
use zonewright_mock::Fault;
use zonewright_mock::axum;
use zonewright_mock::axum::http::StatusCode;
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::beget::{BegetMock, Seed, TxtField, input_of, params_of};
use zonewright_mock::echo::{EchoServer, Echoed, Render};

use common::echo::{CANARY_KEY, CANARY_PASSWORD, CANARY_TOKEN, LogCapture, REDACTED};
use common::echo::{Dialect, assert_clean, dialects};
use common::live::Dns;
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The login and the API password of the standard seed.
const LOGIN: &str = "test-only-login";
const PASSWORD: &str = "test-only-password";

/// The owner name most tests write to.
const NAME: &str = "_acme-challenge.example.org";

/// Fault patterns of the mock's paths.
const LIST: &str = "/api/domain/getList";
const DATA: &str = "/api/dns/getData";
const CHANGE: &str = "/api/dns/changeRecords";

fn zone() -> DomainName {
    dn("example.org")
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// Settings pointed at the mock, without request pacing.
fn settings(mock: &BegetMock) -> BegetConfig {
    let mut config = BegetConfig::new(LOGIN.to_owned());
    config.base_url = mock.base_url();
    config.min_request_interval_ms = 0;
    config
}

fn credentials(password: &str) -> BegetCredentials {
    BegetCredentials::new(SecretString::from(password.to_owned()))
}

fn client_with(mock: &BegetMock, password: &str, ctx: &Context) -> Beget {
    Beget::new(settings(mock), credentials(password), ctx).unwrap()
}

async fn setup() -> (BegetMock, Beget) {
    let mock = BegetMock::start(Seed::standard()).await;
    let client = client_with(&mock, PASSWORD, &context());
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

/// Number of `changeRecords` requests the mock received.
fn writes(mock: &BegetMock) -> usize {
    mock.log().count(Some("POST"), CHANGE)
}

/// The `input_data` of the last `changeRecords` request.
fn last_change(mock: &BegetMock) -> Value {
    let request = mock.log().matching(Some("POST"), CHANGE).pop().unwrap();
    input_of(&request).unwrap()
}

/// The settings JSON of `from_json` for `mock`.
fn settings_json(mock: &BegetMock) -> String {
    json!({ "login": LOGIN, "base_url": mock.base_url(), "min_request_interval_ms": 0 }).to_string()
}

/// The answer of a successful call.
fn success_body(result: &Value) -> String {
    json!({"status": "success", "answer": {"status": "success", "result": result}}).to_string()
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

assert_not_impl!(Beget: std::fmt::Display, serde::Serialize);
assert_not_impl!(BegetCredentials: std::fmt::Display, serde::Serialize);

/// What the echo's reads answer: no record, a record with a foreign value, or a record with
/// the value `v1`.
#[derive(Clone, Copy)]
enum Existing {
    Nothing,
    Foreign,
    Ours,
}

fn ok_json(result: &Value) -> axum::response::Response {
    let body = json!({"status": "success", "answer": {"status": "success", "result": result}});
    (StatusCode::OK, axum::Json(body)).into_response()
}

/// A renderer that answers the domain list like the API and every other request with `errors`.
fn list_then(errors: Render) -> Render {
    Arc::new(move |e: &Echoed| {
        if e.path.ends_with("/domain/getList") {
            return ok_json(&json!([{"id": "1", "fqdn": "example.org"}]));
        }
        errors(e)
    })
}

/// A renderer that answers both reads like the API and every other request with `errors`.
fn reads_then(errors: Render, existing: Existing) -> Render {
    let list = list_then(errors);
    Arc::new(move |e: &Echoed| {
        if !e.path.ends_with("/dns/getData") {
            return list(e);
        }
        // The form body of a read of `NAME` repeats the name unencoded (its characters are all
        // unreserved).
        let fqdn = if e.body.contains(NAME) {
            NAME
        } else {
            "example.org"
        };
        let records = match existing {
            Existing::Nothing => json!([]),
            Existing::Foreign => {
                json!({"TXT": [{"txtdata": "foreign", "priority": 10, "ttl": 300}]})
            }
            Existing::Ours => json!({"TXT": [{"txtdata": "v1", "priority": 10, "ttl": 300}]}),
        };
        ok_json(&json!({
            "is_under_control": 1, "is_beget_dns": 1, "is_subdomain": 0,
            "fqdn": fqdn, "records": records, "set_type": 1
        }))
    })
}

/// The API's error envelope with the echoed request text as the error text, on the call's level
/// (`top`) or on the method's.
fn envelope(top: bool, code: &'static str) -> Render {
    Arc::new(move |e: &Echoed| {
        let body = if top {
            json!({"status": "error", "error_code": code, "error_text": e.text})
        } else {
            json!({"status": "success", "answer": {"status": "error",
                "errors": [{"error_code": code, "error_text": e.text}]}})
        };
        (StatusCode::OK, axum::Json(body)).into_response()
    })
}

/// The envelopes every echo round runs with: HTTP 200 and the error in the body.
fn envelopes() -> Vec<(&'static str, Render)> {
    vec![
        ("200 top AUTH_ERROR", envelope(true, "AUTH_ERROR")),
        (
            "200 top INCORRECT_REQUEST",
            envelope(true, "INCORRECT_REQUEST"),
        ),
        ("200 answer INVALID_DATA", envelope(false, "INVALID_DATA")),
        ("200 answer METHOD_FAILED", envelope(false, "METHOD_FAILED")),
    ]
}

fn echo_client(echo: &EchoServer, ctx: &Context) -> Beget {
    let mut config = BegetConfig::new(CANARY_KEY.to_owned());
    config.base_url = echo.url("/api");
    config.min_request_interval_ms = 0;
    Beget::new(config, credentials(CANARY_PASSWORD), ctx).unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Write {
    Add,
    Remove,
}

/// `check` and a write against an echo that quotes every request back: no canary in any error,
/// `ZoneCheck::detail` or `Debug`, and the write's error shows the redaction.
async fn echo_round(label: &str, client: &Beget, write: Write) {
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
        assert_clean(label, text, &[CANARY_PASSWORD, CANARY_KEY]);
    }
}

/// `check` and the writes against an echo, for every dialect. Four kinds of request reach it:
/// the domain list, the read of a name, and the change; the credentials travel in the form body
/// of every one of them, so the echo repeats them in every error body. Both levels of the
/// API's error envelope are covered, besides the HTTP statuses.
///
/// Reads that the echo answers with a 5xx are left out: the transport repeats an idempotent
/// request with real back-off sleeps, which would add seconds per dialect without coverage (the
/// 5xx body is covered by the change's 500).
///
/// The dialects run in parallel, each on its own echo servers: hundreds of rounds, none of
/// which waits for a timer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn beget_secret_echo() {
    let mut tasks = tokio::task::JoinSet::new();
    for dialect in dialects() {
        tasks.spawn(echo_dialect(dialect));
    }
    while let Some(result) = tasks.join_next().await {
        if let Err(e) = result {
            std::panic::resume_unwind(e.into_panic());
        }
    }
}

/// The rounds of [`beget_secret_echo`] for one dialect.
async fn echo_dialect(dialect: Dialect) {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    {
        // Everything is the echo: the domain list is the first request of `check`, and the
        // read of the name the first of a write.
        let mut variants: Vec<(String, Render, u16)> = [400u16, 401, 403]
            .iter()
            .map(|&s| (format!("{s}"), dialect.render.clone(), s))
            .collect();
        variants.extend(envelopes().into_iter().map(|(n, r)| (n.to_owned(), r, 200)));
        for (what, render, status) in &variants {
            let label = format!("{} {:?} {what} list", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(*status).render(render.clone()));
            let client = echo_client(&echo, &ctx);
            echo_round(&label, &client, Write::Add).await;
            assert!(echo.api_requests() > 0, "{label}: the API was not reached");
            assert!(
                echo.log().count(Some("POST"), LIST) > 0
                    && echo.log().count(Some("POST"), DATA) > 0,
                "{label}: a request kind did not reach the echo"
            );
        }
        // The domain list is answered; the read of a name is the echo.
        for (what, render, status) in &variants {
            let label = format!("{} {:?} {what} read", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(*status).render(list_then(render.clone())));
            let client = echo_client(&echo, &ctx);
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
            let e = add(&client, "v1").await.unwrap_err();
            texts.push(format!("{e} | {e:?}"));
            for text in &texts {
                assert_clean(&label, text, &[CANARY_PASSWORD, CANARY_KEY]);
            }
            assert!(
                echo.log().count(Some("POST"), DATA) > 0,
                "{label}: the read did not reach the echo"
            );
        }
        // The reads are answered, so the write itself reaches the echo: a change with and
        // without a foreign record at the name, and a removal.
        let mut changes: Vec<(String, Render, u16)> = [400u16, 401, 403, 422, 500]
            .iter()
            .map(|&s| (format!("{s}"), dialect.render.clone(), s))
            .collect();
        changes.extend(envelopes().into_iter().map(|(n, r)| (n.to_owned(), r, 200)));
        // The cases with a foreign record and the removal differ from the first only in what the
        // read answers, so a lighter set of answers is enough there.
        let light = |what: &str| {
            matches!(
                what,
                "400" | "500" | "200 top AUTH_ERROR" | "200 answer INVALID_DATA"
            )
        };
        for (existing, write) in [
            (Existing::Nothing, Write::Add),
            (Existing::Foreign, Write::Add),
            (Existing::Ours, Write::Remove),
        ] {
            for (what, render, status) in &changes {
                if !matches!(existing, Existing::Nothing) && !light(what) {
                    continue;
                }
                let label = format!("{} {:?} {what} {write:?}", dialect.name, dialect.spelling);
                echo.reset(
                    dialect
                        .echo(*status)
                        .render(reads_then(render.clone(), existing)),
                );
                let client = echo_client(&echo, &ctx);
                echo_round(&label, &client, write).await;
                assert_eq!(
                    echo.log().count(Some("POST"), CHANGE),
                    1,
                    "{label}: the change did not reach the echo exactly once"
                );
            }
        }
    }
}

/// A `TRACE` capture over a success, a wrong password, a 500 and a 401: the transport's events
/// are there, and no canary is.
#[tokio::test(flavor = "current_thread")]
async fn beget_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.login = CANARY_KEY.into();
    seed.password = CANARY_PASSWORD.into();
    let mock = BegetMock::start(seed).await;
    let mut config = settings(&mock);
    config.login = CANARY_KEY.into();
    let client = Beget::new(config.clone(), credentials(CANARY_PASSWORD), &context()).unwrap();
    let mut texts = Vec::new();

    add(&client, "v1").await.unwrap();
    remove(&client, "v1").await.unwrap();
    client.check(&[zone()]).await.unwrap();

    mock.faults().push(Fault::on("POST", CHANGE).status(500));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    mock.faults().push(Fault::on("POST", CHANGE).status(401));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    // A wrong password is answered by the API's own envelope, HTTP 200.
    let wrong = Beget::new(config, credentials(CANARY_TOKEN), &context()).unwrap();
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
            "beget logs and errors",
            text,
            &[CANARY_PASSWORD, CANARY_TOKEN, CANARY_KEY],
        );
    }
}

/// The credentials are in the form body of every request and in no URL: no query string, no
/// credential in the path, no header that carries them.
#[tokio::test]
async fn beget_credentials_only_in_the_form_body() {
    let (mock, client) = setup().await;
    client.check(&[zone()]).await.unwrap();
    client.list_zones().await.unwrap();
    add(&client, "AAA").await.unwrap();
    remove(&client, "AAA").await.unwrap();
    let entries = mock.log().entries();
    assert_eq!(entries.len(), 7, "{entries:?}");
    for request in entries {
        assert_eq!(request.method.as_str(), "POST");
        assert_eq!(request.query, None, "{}", request.path);
        assert!(!request.path.contains(LOGIN) && !request.path.contains(PASSWORD));
        assert!(
            request
                .header("content-type")
                .is_some_and(|ct| ct.starts_with("application/x-www-form-urlencoded")),
            "{:?}",
            request.headers
        );
        for (name, value) in &request.headers {
            let value = value.to_str().unwrap_or_default();
            assert!(
                !value.contains(PASSWORD) && !value.contains(LOGIN),
                "{name}: {value}"
            );
        }
        let params = params_of(&request);
        let field = |key: &str| {
            params
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(field("login"), Some(LOGIN));
        assert_eq!(field("passwd"), Some(PASSWORD));
        assert_eq!(field("output_format"), Some("json"));
        if request.path == LIST {
            // As the documentation's example call: no arguments.
            assert_eq!(field("input_data"), None);
        } else {
            assert_eq!(field("input_format"), Some("json"));
        }
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request: another zone, a name that merely ends
/// with the zone's text, the zone's text inside another name, and a sibling zone.
#[tokio::test]
async fn beget_name_outside_zone_sends_nothing() {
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

/// A value the capabilities do not accept and a TTL outside the range are refused before any
/// request.
#[tokio::test]
async fn beget_invalid_input_sends_nothing() {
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
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

/// `Created`, `Appended` for a second value (the apex and the wildcard of one certificate share
/// a name), then `AlreadyPresent` without a write.
#[tokio::test]
async fn beget_add_is_idempotent() {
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
/// leaves the foreign records, their TTLs and their priorities as they were.
#[tokio::test]
async fn beget_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_txt(NAME, "foreign-1", 600);
    control.insert(NAME, "TXT", "foreign-2", json!("20"), Some(json!(900)));
    let foreign = control.records(NAME);

    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 0);

    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    let held = control.records(NAME);
    assert_eq!(held[..2], foreign[..], "{held:?}");
    assert_eq!(held[2].value, "ours");
    // The value joins the set with the set's TTL (design section 3.6).
    assert_eq!(held[2].ttl, Some(json!(600)));

    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.records(NAME), foreign);

    // A single foreign value is never a reason to delete anything.
    control.remove_type(NAME, "TXT");
    control.insert_txt(NAME, "only-foreign", 600);
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(control.txt_values(NAME), ["only-foreign"]);
}

/// Foreign values go back byte for byte: quotes, spaces and split strings are not normalized.
#[tokio::test]
async fn beget_foreign_values_are_written_back_verbatim() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let foreign = [
        "\"quoted string\"",
        "v=spf1 include:_spf.example.org ~all",
        "\"part one\" \"part two\"",
        "\"unterminated",
    ];
    for value in foreign {
        control.insert_txt(NAME, value, 300);
    }
    add(&client, "ours").await.unwrap();
    remove(&client, "ours").await.unwrap();
    assert_eq!(control.txt_values(NAME), foreign);
}

/// Other record types at the same name are untouched. The API deletes the A and MX records a
/// `changeRecords` request leaves out (the mock does the same), and the A and MX records it
/// returns cannot be written back as they were, so a name that holds any is refused for both
/// operations and nothing is written: A only (the first TXT value), TXT with A, TXT with MX and
/// their priorities, A with MX, in the documented and in the observed answer shape.
#[tokio::test]
async fn beget_other_types_at_the_name_are_untouched() {
    let states: [&[(&str, &str, Value)]; 4] = [
        &[("A", "192.0.2.1", json!("0"))],
        &[
            ("A", "192.0.2.1", json!("0")),
            ("TXT", "foreign", json!(10)),
        ],
        &[
            ("MX", "mx1.example.org", json!("10")),
            ("MX", "mx2.example.org", json!(20)),
            ("TXT", "foreign", json!(10)),
        ],
        &[
            ("A", "192.0.2.1", json!(0)),
            ("MX", "mx1.example.org", json!(10)),
        ],
    ];
    for observed in [false, true] {
        for state in states {
            let (mock, client) = setup().await;
            mock.control().set_observed(observed);
            for (rtype, value, priority) in state {
                mock.control()
                    .insert(NAME, rtype, value, priority.clone(), Some(json!(300)));
            }
            let before = mock.control().records(NAME);
            let what = format!("observed {observed}: {state:?}");
            for e in [
                add(&client, "ours").await.unwrap_err(),
                remove(&client, "foreign").await.unwrap_err(),
            ] {
                assert_eq!(e.kind(), ErrorKind::Rejected, "{what}: {e:?}");
            }
            assert_eq!(writes(&mock), 0, "{what}");
            assert_eq!(mock.control().records(NAME), before, "{what}");
        }
    }
}

/// The name server settings of a domain (`DNS`, `DNS_IP`) are listed at its apex. Nothing says
/// that a write of the A, MX and TXT group leaves them alone, so a name with them is refused
/// and nothing is written, in both answer shapes; `check` only reads it.
#[tokio::test]
async fn beget_apex_name_server_settings_are_refused() {
    for observed in [false, true] {
        let (mock, client) = setup().await;
        mock.control().set_observed(observed);
        mock.control()
            .insert_txt("example.org", "site-verification=abc", 300);
        let apex = zone();
        let value = txt("v1");
        let e = client
            .add_txt_value(&apex, &apex, &value, None)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{observed}: {e:?}");
        let e = client
            .remove_txt_value(&apex, &apex, &txt("site-verification=abc"))
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{observed}: {e:?}");
        let read = mock.log().matching(Some("POST"), DATA).pop().unwrap();
        assert_eq!(input_of(&read).unwrap(), json!({"fqdn": "example.org"}));
        assert!(client.check(&[apex]).await.unwrap().zones[0].found);
        assert_eq!(writes(&mock), 0, "{observed}");
        assert_eq!(
            mock.control().txt_values("example.org"),
            ["site-verification=abc"]
        );
    }
}

/// The DNS page's example answer for a name without TXT records holds a placeholder entry
/// (empty value, priority 0), and unused name server slots with a `null` value: neither is a
/// record, so the first value is written alone, and a removal finds nothing.
#[tokio::test]
async fn beget_documented_placeholders_are_not_records() {
    let (mock, client) = setup().await;
    let body = success_body(&json!({
        "is_under_control": 1, "is_beget_dns": 1, "is_subdomain": 1, "fqdn": NAME,
        "records": {
            "DNS": [], "DNS_IP": [{"value": null, "priority": 10}],
            "TXT": [{"value": "", "priority": 0}]
        },
        "set_type": 1
    }));
    mock.faults()
        .push(Fault::on("POST", DATA).respond(200, body.clone()));
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        last_change(&mock),
        json!({"fqdn": NAME, "records": {"TXT": [{"value": "ours", "priority": 10, "ttl": 300}]}})
    );
    mock.faults()
        .push(Fault::on("POST", DATA).respond(200, body));
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 1);
}

/// The answer shape lego observed from the live API: TXT records as `{ttl, txtdata}`, the
/// flags as booleans. Foreign values survive an add and a remove, and are written back with
/// their text and TTL. An empty name answered without `records` is not taken for "no
/// records": nothing is written.
#[tokio::test]
async fn beget_observed_answer_shape() {
    let (mock, client) = setup().await;
    mock.control().set_observed(true);
    mock.control().insert_txt(NAME, "foreign", 600);
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    let sent = last_change(&mock);
    assert_eq!(
        sent["records"],
        json!({"TXT": [
            {"value": "foreign", "priority": 10, "ttl": 600},
            {"value": "ours", "priority": 10, "ttl": 600}
        ]}),
        "{sent}"
    );
    assert_eq!(
        add(&client, "ours").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(mock.control().txt_values(NAME), ["foreign"]);
    assert_eq!(mock.control().records(NAME)[0].ttl, Some(json!(600)));

    mock.control().remove_type(NAME, "TXT");
    let before = writes(&mock);
    let e = add(&client, "ours").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), before);
}

/// A name that holds records a TXT write cannot carry is refused for both operations, and
/// nothing is written: NS, CNAME, a name server setting and any other type; a TXT record with
/// an empty text (it may be a record of its own), without a TTL (writing it back without one
/// could change it) or with an attribute the write cannot carry; and a `set_type` other than 1.
#[tokio::test]
async fn beget_refuses_names_with_unwritable_records() {
    for (rtype, value, ttl) in [
        ("NS", "ns.example.net", Some(json!(300))),
        ("CNAME", "target.example.net", Some(json!(300))),
        ("CAA", "0 issue ca.example.net", Some(json!(300))),
        ("DNS", "ns1.example.net", None),
        ("DNS_IP", "192.0.2.53", None),
        ("TXT", "", Some(json!(300))),
        ("TXT", "no-ttl", None),
    ] {
        for observed in [false, true] {
            if observed && ttl.is_none() && rtype == "TXT" {
                // The observed shape always states a TTL.
                continue;
            }
            let (mock, client) = setup().await;
            mock.control().set_observed(observed);
            mock.control()
                .insert(NAME, rtype, value, json!(10), ttl.clone());
            mock.control().insert_txt(NAME, "v1", 300);
            let before = mock.control().records(NAME);
            let what = format!("{rtype} {value:?} observed {observed}");
            for e in [
                add(&client, "v2").await.unwrap_err(),
                remove(&client, "v1").await.unwrap_err(),
            ] {
                assert_eq!(e.kind(), ErrorKind::Rejected, "{what}: {e:?}");
            }
            assert_eq!(writes(&mock), 0, "{what}");
            assert_eq!(mock.control().records(NAME), before, "{what}");
        }
    }
    let answers = [
        json!({"fqdn": NAME, "records": {"TXT": []}, "set_type": 2}),
        json!({"fqdn": NAME, "records": {"TXT": []}, "set_type": 3}),
        json!({"fqdn": NAME, "records": {"TXT": []}, "set_type": "3"}),
        json!({"fqdn": NAME, "records": {"TXT": []}, "set_type": 7}),
        json!({"fqdn": NAME, "records": {"TXT": [
            {"txtdata": "v1", "ttl": 300, "comment": "kept by someone"}
        ]}, "set_type": 1}),
        // An empty TXT entry with a TTL is not the documented placeholder.
        json!({"fqdn": NAME, "records": {"TXT": [
            {"value": "", "priority": 0, "ttl": 300}
        ]}, "set_type": 1}),
    ];
    for answer in answers {
        let (mock, client) = setup().await;
        let body = success_body(&answer);
        mock.faults()
            .push(Fault::on("POST", DATA).respond(200, body.clone()));
        let e = add(&client, "v2").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{answer}: {e:?}");
        mock.faults()
            .push(Fault::on("POST", DATA).respond(200, body));
        let e = remove(&client, "v1").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{answer}: {e:?}");
        assert_eq!(writes(&mock), 0);
    }
}

/// A write happens only after a complete read of the requested name. A read that fails, is cut
/// short or is about something else is an error and nothing is written.
#[tokio::test]
async fn beget_incomplete_get_data_never_overwrites() {
    let envelope = |result: Value| success_body(&result);
    let bodies: Vec<(&str, u16, String, ErrorKind)> = vec![
        (
            "result is true",
            200,
            envelope(json!(true)),
            ErrorKind::Protocol,
        ),
        (
            "result is a list",
            200,
            envelope(json!([])),
            ErrorKind::Protocol,
        ),
        (
            "no fqdn",
            200,
            envelope(json!({"records": {"TXT": []}})),
            ErrorKind::Protocol,
        ),
        (
            "another fqdn",
            200,
            envelope(json!({"fqdn": "other.example.org", "records": []})),
            ErrorKind::Protocol,
        ),
        (
            "no records",
            200,
            envelope(json!({"fqdn": NAME})),
            ErrorKind::Protocol,
        ),
        (
            "records null",
            200,
            envelope(json!({"fqdn": NAME, "records": null})),
            ErrorKind::Protocol,
        ),
        (
            "records not a map",
            200,
            envelope(json!({"fqdn": NAME, "records": "x"})),
            ErrorKind::Protocol,
        ),
        (
            "TXT not a list",
            200,
            envelope(json!({"fqdn": NAME, "records": {"TXT": "x"}})),
            ErrorKind::Protocol,
        ),
        (
            "TXT entry without text",
            200,
            envelope(json!({"fqdn": NAME, "records": {"TXT": [{"priority": 10}]}})),
            ErrorKind::Protocol,
        ),
        (
            "TXT text not a string",
            200,
            envelope(json!({"fqdn": NAME, "records": {"TXT": [{"value": 7, "ttl": 300}]}})),
            ErrorKind::Protocol,
        ),
        (
            "TXT entry not an object",
            200,
            envelope(json!({"fqdn": NAME, "records": {"TXT": ["foreign"]}})),
            ErrorKind::Protocol,
        ),
        (
            "not JSON",
            200,
            "<html>maintenance</html>".to_owned(),
            ErrorKind::Protocol,
        ),
        ("empty body", 200, String::new(), ErrorKind::Protocol),
        (
            "no answer",
            200,
            json!({"status": "success"}).to_string(),
            ErrorKind::Protocol,
        ),
        (
            "no result",
            200,
            json!({"status": "success", "answer": {"status": "success"}}).to_string(),
            ErrorKind::Protocol,
        ),
        (
            "no status",
            200,
            json!({"answer": {"status": "success", "result": {}}}).to_string(),
            ErrorKind::Protocol,
        ),
        ("HTTP 400", 400, "{}".to_owned(), ErrorKind::Rejected),
        ("HTTP 404", 404, "{}".to_owned(), ErrorKind::Rejected),
    ];
    for (what, status, body, kind) in bodies {
        let (mock, client) = setup().await;
        mock.control().insert_txt(NAME, "foreign", 300);
        let before = mock.control().records(NAME);
        for write in [Write::Add, Write::Remove] {
            mock.faults()
                .push(Fault::on("POST", DATA).respond(status, body.clone()));
            let e = match write {
                Write::Add => add(&client, "ours").await,
                Write::Remove => remove(&client, "foreign")
                    .await
                    .map(|_| AddOutcome::Created),
            }
            .unwrap_err();
            assert_eq!(e.kind(), kind, "{what} {write:?}: {e:?}");
        }
        assert_eq!(writes(&mock), 0, "{what}");
        assert_eq!(mock.control().records(NAME), before, "{what}");
    }
}

/// The read of a name is answered with an error of the API, on either level: no write.
#[tokio::test]
async fn beget_failed_read_never_writes() {
    let (mock, client) = setup().await;
    mock.control().insert_txt(NAME, "foreign", 300);
    for body in [
        json!({"status": "error", "error_code": "AUTH_ERROR", "error_text": "x"}),
        json!({"status": "success", "answer": {"status": "error",
            "errors": [{"error_code": "METHOD_FAILED", "error_text": "x"}]}}),
    ] {
        mock.faults()
            .push(Fault::on("POST", DATA).respond(200, body.to_string()));
        assert!(add(&client, "ours").await.is_err());
        mock.faults()
            .push(Fault::on("POST", DATA).respond(200, body.to_string()));
        assert!(remove(&client, "foreign").await.is_err());
    }
    // A read that fails with a 5xx after its retries: `beget_reads_are_retried`.
    assert_eq!(writes(&mock), 0);
    assert_eq!(mock.control().txt_values(NAME), ["foreign"]);
}

/// Removing the last value writes the group with an empty TXT list; a second removal finds
/// nothing and writes nothing.
#[tokio::test]
async fn beget_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().records(NAME).is_empty());
    let sent = last_change(&mock);
    assert_eq!(sent, json!({"fqdn": NAME, "records": {"TXT": []}}));
}

/// Removing twice: `Removed` or `RrsetDeleted`, then `NotPresent` without a write.
#[tokio::test]
async fn beget_remove_is_idempotent() {
    let (mock, client) = setup().await;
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
    assert_eq!(writes(&mock), before + 1);
}

/// Two clients sharing a `Context` add to one name at once, the first write delayed: the second
/// waits for the lock and sees the first one's value. Without the name lock both would read "no
/// record" and the second write would replace the first.
#[tokio::test]
async fn beget_concurrent_adds_are_serialized() {
    let mock = BegetMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, PASSWORD, &ctx);
    let b = client_with(&mock, PASSWORD, &ctx);
    mock.faults()
        .push(Fault::on("POST", CHANGE).delay(Duration::from_millis(300)));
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

/// The record-level operations are not offered: `Unsupported`, and nothing is sent.
#[tokio::test]
async fn beget_unsupported_operations_send_nothing() {
    let (mock, client) = setup().await;
    let set = RrSet::new(name(), RecordType::TXT, None, [txt("v").to_data().unwrap()]).unwrap();
    let errors = [
        client.list_rrsets(&zone()).await.unwrap_err(),
        client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap_err(),
        client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err(),
        client
            .delete_rrset(&zone(), &name(), RecordType::TXT, Expect::Any)
            .await
            .unwrap_err(),
    ];
    for e in errors {
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
    }
    assert!(mock.log().is_empty());
}

/// What a failed call says about its write (`Error::maybe_applied`). Every request of this API
/// is a `POST`, the reads included: a failed read, by status or by the API's own
/// `METHOD_FAILED`, leaves nothing that may have been applied, and the same failures of the
/// change leave its outcome unknown.
#[tokio::test]
async fn beget_failed_call_says_whether_the_write_may_have_been_applied() {
    let (mock, client) = setup().await;
    let method_failed = json!({"status": "success", "answer": {"status": "error",
        "errors": [{"error_code": "METHOD_FAILED", "error_text": "x"}]}})
    .to_string();

    // The read fails with all its attempts, or the API reports an internal error for it.
    for fault in [
        Fault::on("POST", DATA).times(3).status(502),
        Fault::on("POST", DATA).respond(200, method_failed.clone()),
    ] {
        mock.faults().push(fault);
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
        assert!(!e.maybe_applied(), "{e:?}");
    }
    assert_eq!(writes(&mock), 0);

    // The same two failures of the change.
    for fault in [
        Fault::on("POST", CHANGE).status(502),
        Fault::on("POST", CHANGE).respond(200, method_failed.clone()),
    ] {
        mock.faults().push(fault);
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
        assert!(e.maybe_applied(), "{e:?}");
    }

    // A change the provider refuses.
    mock.faults().push(Fault::on("POST", CHANGE).status(403));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");

    // A change the API refuses in the body of a 200 answer. The status says that the request
    // was carried out, as far as the transport can tell, and the transport reads no body: the
    // error keeps the kind the client gives it and says that the outcome is unknown.
    let invalid_data = json!({"status": "success", "answer": {"status": "error",
        "errors": [{"error_code": "INVALID_DATA", "error_text": "x"}]}})
    .to_string();
    mock.faults()
        .push(Fault::on("POST", CHANGE).respond(200, invalid_data));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
}

/// Retry behavior (design section 5.3): a change is sent once whatever happens (a 502, a 429, a
/// 401, and the API's own `LIMIT_ERROR` and `METHOD_FAILED` are the operation's error, and the
/// repeat starts with a read); a repeated change could replace what someone wrote in between.
#[tokio::test]
async fn beget_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let changes = || mock.log().count(Some("POST"), CHANGE);

    mock.faults().push(Fault::on("POST", CHANGE).status(502));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(changes(), 1);
    assert!(mock.control().records(NAME).is_empty());

    mock.faults()
        .push(Fault::on("POST", CHANGE).rate_limited("1"));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(changes(), 2);

    mock.faults().push(Fault::on("POST", CHANGE).status(401));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert_eq!(changes(), 3);

    let limit = json!({"status": "success", "answer": {"status": "error",
        "errors": [{"error_code": "LIMIT_ERROR", "error_text": "slow down"}]}});
    mock.faults()
        .push(Fault::on("POST", CHANGE).respond(200, limit.to_string()));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(changes(), 4);

    let failed = json!({"status": "success", "answer": {"status": "error",
        "errors": [{"error_code": "METHOD_FAILED", "error_text": "internal"}]}});
    mock.faults()
        .push(Fault::on("POST", CHANGE).respond(200, failed.to_string()));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(changes(), 5);
    assert!(mock.control().records(NAME).is_empty());

    // The change is answered 502 but was applied: the repeat finds the value instead of adding
    // a second copy.
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("POST", CHANGE)
            .run(move || hook.insert_txt(NAME, "AAA", 300))
            .status(502),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(changes(), 6);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(changes(), 6);
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);

    // The same for a removal: a 502, a 429 and a 401 each send one request.
    for (fault, kind) in [
        (Fault::on("POST", CHANGE).status(502), ErrorKind::Transient),
        (
            Fault::on("POST", CHANGE).rate_limited("1"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("POST", CHANGE).status(401), ErrorKind::Auth),
    ] {
        let before = changes();
        mock.faults().push(fault);
        let e = remove(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(changes(), before + 1);
    }
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);

    // A change refused by the provider is not repeated either.
    let refused = json!({"status": "success", "answer": {"status": "error",
        "errors": [{"error_code": "INVALID_DATA", "error_text": "bad priority"}]}});
    let before = changes();
    mock.faults()
        .push(Fault::on("POST", CHANGE).respond(200, refused.to_string()));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(changes(), before + 1);

    // A success answer whose result says the change was not made is a refusal, not a success.
    mock.faults()
        .push(Fault::on("POST", CHANGE).respond(200, success_body(&json!(false))));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    mock.faults()
        .push(Fault::on("POST", CHANGE).respond(200, success_body(&json!("ok"))));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

/// Reads are the requests that are repeated: a 502 on a read is retried, the retries count
/// toward three attempts in all, and a read that fails after them writes nothing. The
/// transport's back-off sleeps for real (1.5 s in this test), so each case runs once.
#[tokio::test]
async fn beget_reads_are_retried() {
    let (mock, client) = setup().await;
    mock.control().insert_txt(NAME, "foreign", 300);
    mock.faults().push(Fault::on("POST", LIST).status(502));
    client.list_zones().await.unwrap();
    assert_eq!(mock.log().count(Some("POST"), LIST), 2);

    mock.faults()
        .push(Fault::on("POST", DATA).always().status(503));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(mock.log().count(Some("POST"), DATA), 3);
    assert_eq!(writes(&mock), 0);
    assert_eq!(mock.control().txt_values(NAME), ["foreign"]);
}

// ---- Answers and errors ------------------------------------------------------------------------

/// Both levels of the envelope and the HTTP statuses map to the error kinds of design section 2.9.
#[tokio::test]
async fn beget_errors_are_mapped() {
    let (mock, client) = setup().await;
    let top = |code: &str| {
        json!({"status": "error", "error_code": code, "error_text": "text of the error"})
            .to_string()
    };
    let inner = |codes: &[&str]| {
        let errors: Vec<Value> = codes
            .iter()
            .map(|c| json!({"error_code": c, "error_text": "text of the error"}))
            .collect();
        json!({"status": "success", "answer": {"status": "error", "errors": errors}}).to_string()
    };
    let cases: Vec<(u16, String, ErrorKind)> = vec![
        (200, top("AUTH_ERROR"), ErrorKind::Auth),
        (200, top("INCORRECT_REQUEST"), ErrorKind::Rejected),
        (200, top("NO_SUCH_METHOD"), ErrorKind::Rejected),
        (200, top("SOMETHING_NEW"), ErrorKind::Rejected),
        (
            200,
            json!({"status": "error"}).to_string(),
            ErrorKind::Rejected,
        ),
        (200, inner(&["AUTH_ERROR"]), ErrorKind::Auth),
        (200, inner(&["LIMIT_ERROR"]), ErrorKind::RateLimited),
        (200, inner(&["METHOD_FAILED"]), ErrorKind::Transient),
        (200, inner(&["INVALID_DATA"]), ErrorKind::Rejected),
        (
            200,
            inner(&["INVALID_DATA", "LIMIT_ERROR"]),
            ErrorKind::RateLimited,
        ),
        (200, inner(&["INVALID_DATA", "AUTH_ERROR"]), ErrorKind::Auth),
        (200, inner(&[]), ErrorKind::Rejected),
        (401, "{}".to_owned(), ErrorKind::Auth),
        (403, "{}".to_owned(), ErrorKind::Forbidden),
        (400, top("INCORRECT_REQUEST"), ErrorKind::Rejected),
        (418, "teapot".to_owned(), ErrorKind::Rejected),
    ];
    for (status, body, kind) in cases {
        mock.faults()
            .push(Fault::on("POST", LIST).respond(status, body.clone()));
        let e = client.list_zones().await.unwrap_err();
        assert_eq!(e.kind(), kind, "{status} {body}: {e:?}");
        if status == 200 && body.contains("text of the error") && kind != ErrorKind::RateLimited {
            // The provider's text reaches the error.
            assert!(e.to_string().contains("text of the error"), "{e}");
        }
        if let Error::Rejected { status: s, .. } = &e {
            assert_eq!(*s, (status != 200).then_some(status), "{status} {body}");
        }
    }
    // A wrong password is the API's own AUTH_ERROR.
    let wrong = client_with(&mock, "wrong-password", &context());
    for e in [
        wrong.check(&[]).await.unwrap_err(),
        wrong.list_zones().await.unwrap_err(),
        add(&wrong, "AAA").await.unwrap_err(),
    ] {
        assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
        assert!(!e.to_string().contains("wrong-password"));
    }
    assert_eq!(writes(&mock), 0);
}

/// A refusal stated in the envelope carries the first `error_code` of the envelope, the call's own
/// before the method's; the kind does not change.
#[tokio::test]
async fn beget_refusal_carries_the_provider_code() {
    let (mock, client) = setup().await;
    let cases = [
        (
            json!({"status": "success", "answer": {"status": "error", "errors": [
                {"error_code": "INVALID_DATA", "error_text": "bad priority"},
                {"error_code": "INCORRECT_REQUEST", "error_text": "x"}]}}),
            Some("INVALID_DATA"),
        ),
        (
            json!({"status": "error", "error_code": "NO_SUCH_METHOD", "error_text": "x",
                "answer": {"errors": [{"error_code": "INVALID_DATA"}]}}),
            Some("NO_SUCH_METHOD"),
        ),
        (
            json!({"status": "success", "answer": {"status": "error", "errors": [
                {"error_text": "no code"}, {"error_code": "INVALID_DATA"}]}}),
            Some("INVALID_DATA"),
        ),
        (
            json!({"status": "success", "answer": {"status": "error", "errors": [
                {"error_text": "no code"}]}}),
            None,
        ),
    ];
    for (body, code) in cases {
        mock.faults()
            .push(Fault::on("POST", LIST).respond(200, body.to_string()));
        let e = client.list_zones().await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{body}: {e:?}");
        assert_eq!(e.provider_code().map(|c| c.as_str()), code, "{body}");
    }
    // A refusal by something in front of the API (an HTTP status) carries none.
    mock.faults().push(Fault::on("POST", LIST).respond(
        400,
        json!({"status": "error", "error_code": "INCORRECT_REQUEST"}).to_string(),
    ));
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code(), None);
}

/// A code that echoes the login or the password is not carried, and neither appears in the
/// error. Both fit the code's alphabet, so only the scrubber keeps them out.
#[tokio::test]
async fn beget_provider_code_never_carries_a_credential() {
    let (mock, client) = setup().await;
    for secret in [LOGIN, PASSWORD] {
        let body = json!({"status": "success", "answer": {"status": "error", "errors": [
            {"error_code": secret, "error_text": "x"}]}});
        mock.faults()
            .push(Fault::on("POST", LIST).respond(200, body.to_string()));
        let e = client.list_zones().await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
        assert_eq!(e.provider_code(), None, "{secret}");
        let text = format!("{e} | {e:?}");
        assert!(!text.contains(secret), "{text}");
    }
}

/// The domain list must be a list of objects with names; names that are not names are skipped.
#[tokio::test]
async fn beget_list_zones() {
    let mock = BegetMock::start(Seed::standard()).await;
    mock.control().insert_domain("example.net", true);
    mock.control().insert_domain("example.com", false);
    let client = client_with(&mock, PASSWORD, &context());
    let zones: Vec<String> = client
        .list_zones()
        .await
        .unwrap()
        .into_iter()
        .map(|z| z.name.as_str().to_owned())
        .collect();
    assert_eq!(zones, ["example.com.", "example.net.", "example.org."]);

    let body = |result: Value| success_body(&result);
    mock.faults().push(Fault::on("POST", LIST).respond(
        200,
        body(json!([{"id": "1", "fqdn": "example.org"}, {"id": "2", "fqdn": "not a name"}])),
    ));
    let zones = client.list_zones().await.unwrap();
    assert_eq!(zones.len(), 1);

    // An answer that is not a list, or an item without a name, is not a listing.
    for result in [
        json!({"fqdn": "example.org"}),
        json!(true),
        json!([{"id": "1"}]),
        json!(["example.org"]),
    ] {
        mock.faults()
            .push(Fault::on("POST", LIST).respond(200, body(result.clone())));
        let e = client.list_zones().await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{result}: {e:?}");
    }
    mock.faults()
        .push(Fault::on("POST", LIST).respond(200, body(json!([]))));
    assert!(client.list_zones().await.unwrap().is_empty());
}

/// `check` lists the domains, which tests the credentials on every call, and reads each zone.
#[tokio::test]
async fn beget_check_exercises_the_credentials() {
    let mock = BegetMock::start(Seed::standard()).await;
    mock.control().insert_domain("elsewhere.example", false);
    let client = client_with(&mock, PASSWORD, &context());
    let report = client
        .check(&[zone(), dn("missing.test"), dn("elsewhere.example")])
        .await
        .unwrap();
    assert!(report.credentials_verified);
    assert!(report.zones[0].found && report.zones[0].detail.is_none());
    assert!(!report.zones[1].found && report.zones[1].detail.is_none());
    // A domain that Beget's name servers do not serve cannot be changed through them.
    assert!(!report.zones[2].found);
    let detail = report.zones[2].detail.as_ref().unwrap();
    assert!(detail.as_str().contains("name servers"), "{detail}");
    assert_eq!(mock.log().count(Some("POST"), LIST), 1);
    // Only the zones that the account has are read.
    assert_eq!(mock.log().count(Some("POST"), DATA), 2);

    // With no zone the credentials are still tested, on every call.
    let report = client.check(&[]).await.unwrap();
    assert!(report.credentials_verified && report.zones.is_empty());
    assert_eq!(mock.log().count(Some("POST"), LIST), 2);
    let report = client.check(&[]).await.unwrap();
    assert!(report.credentials_verified);
    assert_eq!(mock.log().count(Some("POST"), LIST), 3);

    // A refusal of the credentials is an error, never a report.
    let wrong = client_with(&mock, "wrong-password", &context());
    let e = wrong.check(&[]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    let e = wrong.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    mock.faults().push(Fault::on("POST", LIST).status(401));
    let e = client.check(&[]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");

    // The provider refuses to describe a domain of the list: its reason is the detail.
    let refused = json!({"status": "success", "answer": {"status": "error",
        "errors": [{"error_code": "INVALID_DATA", "error_text": "no such domain"}]}});
    mock.faults()
        .push(Fault::on("POST", DATA).respond(200, refused.to_string()));
    let report = client.check(&[zone()]).await.unwrap();
    assert!(!report.zones[0].found);
    assert!(
        report.zones[0]
            .detail
            .as_ref()
            .unwrap()
            .as_str()
            .contains("no such domain")
    );
    // A read that does not say whether the domain is served is not a guess.
    let body = success_body(&json!({"fqdn": "example.org", "records": []}));
    mock.faults()
        .push(Fault::on("POST", DATA).respond(200, body));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

/// The text of a TXT record is in `txtdata` (as lego reads it), in `value` (as the
/// documentation's example shows) or in both.
#[tokio::test]
async fn beget_txt_text_in_either_field() {
    for field in [TxtField::Txtdata, TxtField::Value, TxtField::Both] {
        let (mock, client) = setup().await;
        mock.control().set_txt_field(field);
        mock.control().insert_txt(NAME, "foreign", 300);
        assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
        assert_eq!(
            add(&client, "ours").await.unwrap(),
            AddOutcome::AlreadyPresent
        );
        assert_eq!(
            remove(&client, "ours").await.unwrap(),
            RemoveOutcome::Removed
        );
        assert_eq!(mock.control().txt_values(NAME), ["foreign"], "{field:?}");
    }
}

/// The TTL policy (design section 3.6, a TTL per record): a new set takes the caller's TTL or
/// the configured one; a value that joins a set takes the set's, the smallest of its records';
/// kept records keep theirs; a record whose TTL the API does not state is not written back.
#[tokio::test]
async fn beget_ttl_policy() {
    let mock = BegetMock::start(Seed::standard()).await;
    let mut config = settings(&mock);
    config.ttl = RrsetTtl::from_secs(120).unwrap();
    let client = Beget::new(config, credentials(PASSWORD), &context()).unwrap();
    let ttl_of = |mock: &BegetMock| {
        mock.control()
            .records(NAME)
            .into_iter()
            .map(|r| r.ttl)
            .collect::<Vec<_>>()
    };

    add(&client, "AAA").await.unwrap();
    assert_eq!(ttl_of(&mock), [Some(json!(120))]);
    mock.control().remove_type(NAME, "TXT");

    client
        .add_txt_value(
            &zone(),
            &name(),
            &txt("AAA"),
            Some(RrsetTtl::from_secs(900).unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(ttl_of(&mock), [Some(json!(900))]);

    // Joining the set: the set's TTL, not the configured one and not the caller's.
    client
        .add_txt_value(
            &zone(),
            &name(),
            &txt("BBB"),
            Some(RrsetTtl::from_secs(600).unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(ttl_of(&mock), [Some(json!(900)), Some(json!(900))]);
    mock.control().remove_type(NAME, "TXT");

    // Records with different TTLs: ours takes the smallest, theirs keep their own.
    mock.control().insert_txt(NAME, "foreign-a", 900);
    mock.control().insert_txt(NAME, "foreign-b", 600);
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        ttl_of(&mock),
        [Some(json!(900)), Some(json!(600)), Some(json!(600))]
    );
    mock.control().remove_type(NAME, "TXT");

    // The API states no TTL for a record: it is not written back without one.
    mock.control()
        .insert(NAME, "TXT", "foreign", json!(10), None);
    let before = writes(&mock);
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(writes(&mock), before);
    assert_eq!(ttl_of(&mock), [None]);
}

/// Names are sent in Unicode form and compared in their canonical form.
#[tokio::test]
async fn beget_internationalized_names_are_sent_in_unicode() {
    let mut seed = Seed::standard();
    seed.domains = vec!["пример.рф".into()];
    let mock = BegetMock::start(seed).await;
    let client = client_with(&mock, PASSWORD, &context());
    let zone = dn("пример.рф");
    let name = dn("_acme-challenge.пример.рф");
    assert_eq!(
        client
            .add_txt_value(&zone, &name, &txt("AAA"), None)
            .await
            .unwrap(),
        AddOutcome::Created
    );
    let read = mock.log().matching(Some("POST"), DATA).pop().unwrap();
    assert_eq!(
        input_of(&read).unwrap(),
        json!({"fqdn": "_acme-challenge.пример.рф"})
    );
    assert_eq!(
        mock.control().txt_values("_acme-challenge.пример.рф"),
        ["AAA"]
    );
    assert_eq!(
        client
            .remove_txt_value(&zone, &name, &txt("AAA"))
            .await
            .unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    let report = client.check(&[zone]).await.unwrap();
    assert!(report.zones[0].found);
}

/// More than ten TXT values is refused before the write, with the set as it was.
#[tokio::test]
async fn beget_record_limit() {
    let (mock, client) = setup().await;
    for i in 0..10 {
        mock.control()
            .insert_txt(NAME, &format!("foreign-{i}"), 300);
    }
    let e = add(&client, "one-too-many").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), 0);
    assert_eq!(mock.control().txt_values(NAME).len(), 10);
    // Removing one still works.
    assert_eq!(
        remove(&client, "foreign-3").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(mock.control().txt_values(NAME).len(), 9);
}

/// Requests are spaced by `min_request_interval_ms` (the API allows 60 requests a minute).
#[tokio::test]
async fn beget_requests_are_paced() {
    let mock = BegetMock::start(Seed::standard()).await;
    let mut config = settings(&mock);
    config.min_request_interval_ms = 250;
    let client = Beget::new(config, credentials(PASSWORD), &context()).unwrap();
    let start = Instant::now();
    client.check(&[]).await.unwrap();
    client.check(&[]).await.unwrap();
    client.check(&[]).await.unwrap();
    assert!(
        start.elapsed() >= Duration::from_millis(500),
        "{:?}",
        start.elapsed()
    );
}

/// The API allows concurrent writers outside the process to lose a change; the capability says so.
#[test]
fn beget_capabilities_state_the_value_guarantee() {
    let caps = &ProviderId::Beget.meta().capabilities;
    assert_eq!(caps.txt_values, ValueGuarantee::ReadThenWrite);
    assert!(caps.list_zones && caps.add_txt_value && caps.remove_txt_value);
    assert!(!caps.list_rrsets && !caps.get_rrset && !caps.set_rrset && !caps.delete_rrset);
    assert!(caps.txt_plain_only);
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn beget_from_json_builds_the_client() {
    let mock = BegetMock::start(Seed::standard()).await;
    let ctx = context();
    let client = AnyProvider::from_json(
        ProviderId::Beget,
        &settings_json(&mock),
        &SecretString::from(format!("{{\"password\": \"{PASSWORD}\", \"other\": 1}}")),
        &ctx,
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::Beget);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

/// The smallest configuration the shared test support uses to build a client without a request.
#[test]
fn beget_minimal_configuration_builds() {
    let client = AnyProvider::from_json(
        ProviderId::Beget,
        r#"{"login":"zw-test-login","base_url":"http://127.0.0.1:9/api"}"#,
        &SecretString::from(r#"{"password":"test-only-password"}"#.to_owned()),
        &context(),
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::Beget);
    AnyProvider::from_json(
        ProviderId::Beget,
        "{}",
        &SecretString::from(r#"{"password":"test-only-password"}"#.to_owned()),
        &context(),
    )
    .unwrap_err();
}

/// Configuration errors are `Config`, name the key and never repeat a value.
#[test]
fn beget_config_errors_name_no_value() {
    let ctx = context();
    let canary = "cfg-canary-91d2";
    let base = || json!({ "login": "zw-login", "base_url": "http://127.0.0.1:1/api" });
    let with = |key: &str, value: Value| {
        let mut settings = base();
        settings[key] = value;
        settings
    };
    let password = json!({"password": "pw"}).to_string();
    let cases = [
        (with("ttl", json!(59)), password.clone(), "ttl"),
        (with("ttl", json!(86_401)), password.clone(), "ttl"),
        (
            with("min_request_interval_ms", json!(60_001)),
            password.clone(),
            "min_request_interval_ms",
        ),
        (with("login", json!("")), password.clone(), "login"),
        (
            with("login", json!("bad\nlogin")),
            password.clone(),
            "login",
        ),
        (
            json!({"base_url": "http://127.0.0.1:1/api"}),
            password.clone(),
            "login",
        ),
        (
            with(canary, json!(canary)),
            password.clone(),
            "unknown keys",
        ),
        (
            with("propagation_timeout_s", json!(30)),
            password.clone(),
            "unknown keys",
        ),
        (
            with("base_url", json!(format!("http://example.com/{canary}"))),
            password.clone(),
            "base_url",
        ),
        (
            with(
                "base_url",
                json!(format!("https://u:{canary}@api.example.org")),
            ),
            password.clone(),
            "base_url",
        ),
        (
            base(),
            json!({"password": 5, canary: canary}).to_string(),
            "password",
        ),
        (base(), json!({"passwd": canary}).to_string(), "password"),
        (base(), json!({"password": ""}).to_string(), "password"),
    ];
    for (settings, credentials, key) in cases {
        let e = AnyProvider::from_json(
            ProviderId::Beget,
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
}

/// Every key of the metadata is a key of the settings or of the credentials, and the other way
/// round; the defaults of the metadata are those of the settings type.
#[test]
fn beget_config_keys_match_metadata() {
    let meta = ProviderId::Beget.meta();
    let settings = serde_json::to_value(BegetConfig::new("login".to_owned())).unwrap();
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
    assert_eq!(secret, ["password"]);
    for field in meta.fields.iter().filter(|f| f.default.is_some()) {
        let value = &settings[field.key];
        let text = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        assert_eq!(Some(text.as_str()), field.default, "{}", field.key);
    }
}

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------
//
// The client writes TXT values only (`add_txt_value`, `remove_txt_value`), with the TXT set of a
// name read and written whole (`ValueGuarantee::ReadThenWrite`); it offers no record read. So
// `common::live::settle_value`, which settles an unknown outcome by `get_rrset`, cannot read the
// set here: the helpers below settle it the same way through the value operation itself, which
// reads the set before it decides and answers `AlreadyPresent` or `NotPresent` when the first
// attempt was applied.

/// The provider of these tests.
const ID: ProviderId = ProviderId::Beget;

/// The variable of the generated labels' prefix (`TESTING_PROVIDERS.md`, section 3).
const PREFIX_VAR: &str = "ZONEWRIGHT_LIVE_BEGET_PREFIX";

/// The prefix of generated labels: `ZONEWRIGHT_LIVE_BEGET_PREFIX`, or `zw-live`.
fn live_prefix() -> String {
    std::env::var(PREFIX_VAR).unwrap_or_else(|_| "zw-live".to_owned())
}

/// A generated label below `zone`: `<prefix>-<16 hex digits>`.
fn live_label(zone: &DomainName, prefix: &str) -> DomainName {
    let label = zone
        .prepend(&format!("{prefix}-{:016x}", common::live::random_u64()))
        .unwrap();
    assert_ne!(&label, zone);
    label
}

/// Stops the test at a rate refusal: the refusal is noted (`common::live::note`; the provider
/// answers one with a `200`, which the request log does not show as a refusal), which keeps the
/// cleanup from sending anything (`TESTING_PROVIDERS.md`, section 4, rule 5), and the panic
/// ends the body.
fn stop_at_rate_refusal<T: std::fmt::Debug>(test: &str, result: &Result<T, Error>) {
    if let Err(e) = result
        && e.kind() == ErrorKind::RateLimited
    {
        common::live::note(e);
        eprintln!(
            "live: {test}: RATE REFUSED ({e}): nothing more is sent; the announced names are \
             removed by hand once the refusal has ended"
        );
        panic!("the provider refused the request rate: {e}");
    }
}

/// `add_txt_value`, with an unknown outcome settled (section 4, rule 6): an error with
/// `maybe_applied` (a rate refusal excepted) is printed as a `NOTE` and the add is sent once
/// more; its own read of the set settles it. Under the mock the error is returned as it is, as
/// `common::live::settle` does. `AlreadyPresent` then means the first attempt was
/// applied, and `applied` is returned; any other answer is returned as it is.
async fn add_settled(
    test: &str,
    client: &AnyProvider,
    zone: &DomainName,
    name: &DomainName,
    value: &Txt,
    ttl: Option<RrsetTtl>,
    applied: AddOutcome,
) -> Result<AddOutcome, Error> {
    let first = client.add_txt_value(zone, name, value, ttl).await;
    stop_at_rate_refusal(test, &first);
    let e = match first {
        Err(e) if e.maybe_applied() => e,
        other => return other,
    };
    let kind = e.kind().as_str();
    // Under the mock an unknown outcome is a defect of the client: it is not settled
    // (`common::live::settle`).
    if !common::live::is_live() {
        eprintln!(
            "live: {test}: FAILED: the add at {name} TXT ended in {kind} ({e}) with \
             nothing injected"
        );
        return Err(e);
    }
    eprintln!(
        "live: {test}: NOTE: the add of a value at {name} TXT ended in {kind} ({e}): an unknown \
         outcome; the add is sent once more, and its read of the set settles it"
    );
    let again = client.add_txt_value(zone, name, value, ttl).await;
    stop_at_rate_refusal(test, &again);
    match again {
        Ok(AddOutcome::AlreadyPresent) => {
            eprintln!("live: {test}: NOTE: the add at {name} TXT ended in {kind} and was applied");
            Ok(applied)
        }
        other => {
            eprintln!(
                "live: {test}: NOTE: the add at {name} TXT ended in {kind} and was not applied; \
                 the repeat answered {other:?}"
            );
            other
        }
    }
}

/// `remove_txt_value`, settled as [`add_settled`] settles an add: `NotPresent` after an unknown
/// outcome means the first attempt was applied, and `applied` is returned.
async fn remove_settled(
    test: &str,
    client: &AnyProvider,
    zone: &DomainName,
    name: &DomainName,
    value: &Txt,
    applied: RemoveOutcome,
) -> Result<RemoveOutcome, Error> {
    let first = client.remove_txt_value(zone, name, value).await;
    stop_at_rate_refusal(test, &first);
    let e = match first {
        Err(e) if e.maybe_applied() => e,
        other => return other,
    };
    let kind = e.kind().as_str();
    // Under the mock an unknown outcome is a defect of the client: it is not settled
    // (`common::live::settle`).
    if !common::live::is_live() {
        eprintln!(
            "live: {test}: FAILED: the removal at {name} TXT ended in {kind} ({e}) with \
             nothing injected"
        );
        return Err(e);
    }
    eprintln!(
        "live: {test}: NOTE: the removal of a value at {name} TXT ended in {kind} ({e}): an \
         unknown outcome; the removal is sent once more, and its read of the set settles it"
    );
    let again = client.remove_txt_value(zone, name, value).await;
    stop_at_rate_refusal(test, &again);
    match again {
        Ok(RemoveOutcome::NotPresent) => {
            eprintln!(
                "live: {test}: NOTE: the removal at {name} TXT ended in {kind} and was applied"
            );
            Ok(applied)
        }
        other => {
            eprintln!(
                "live: {test}: NOTE: the removal at {name} TXT ended in {kind} and was not \
                 applied; the repeat answered {other:?}"
            );
            other
        }
    }
}

/// Removes the values a test may have written, by name and value, and returns what it could not
/// remove. After a rate refusal it sends nothing and lists every value for removal by hand.
async fn live_cleanup(
    test: &str,
    client: &AnyProvider,
    zone: &DomainName,
    written: &[(DomainName, Txt)],
) -> Vec<String> {
    let mut left = Vec::new();
    for (name, value) in written {
        let text = String::from_utf8_lossy(value.as_bytes());
        if !common::live::cleanup_may_send(&mut left, &format!("{name} TXT {text:?}")) {
            continue;
        }
        match client.remove_txt_value(zone, name, value).await {
            Ok(outcome) => eprintln!("live: {test}: cleanup: {name} TXT: {outcome:?}"),
            Err(e) => {
                common::live::note(&e);
                left.push(format!("{name} TXT {text:?}: {e}"));
            }
        }
    }
    left
}

/// The records of TXT `values`, as the name servers serve them.
fn txt_records(values: &[Txt]) -> Vec<RecordData> {
    values.iter().map(|v| v.to_data().unwrap()).collect()
}

/// Prints a NOT APPLICABLE line (`TESTING_PROVIDERS.md`, section 1).
fn not_applicable(test: &str, what: &str, reason: &str) {
    eprintln!("live: {test}: NOT APPLICABLE: {what}: {reason}");
}

/// Prints a NOT COVERED line (`TESTING_PROVIDERS.md`, section 1).
fn not_covered(test: &str, what: &str, reason: &str) {
    eprintln!("live: {test}: NOT COVERED: {what}: {reason}");
}

/// `common::live::dns` with `Dns::Exact` for a TXT set, in a task of its own, so that a failed
/// wait is a result and not the end of the test.
async fn live_served(zone: &DomainName, name: &DomainName, records: Vec<RecordData>) -> bool {
    let (zone, name) = (zone.clone(), name.clone());
    tokio::spawn(async move {
        common::live::dns(ID, &zone, &name, RecordType::TXT, Dns::Exact(records)).await;
    })
    .await
    .is_ok()
}

/// Asks every authoritative name server of `zone` once for `name` and `rtype` and prints each
/// answer. An observation: it fails nothing. `ZONEWRIGHT_LIVE_DNS=off` skips it.
#[cfg(feature = "inspector")]
async fn live_once(zone: &DomainName, name: &DomainName, rtype: RecordType) {
    use zonewright::inspector::{Inspector, InspectorConfig, Question};

    if std::env::var("ZONEWRIGHT_LIVE_DNS").is_ok_and(|v| v == "off") {
        eprintln!("live: observe: SKIPPED for {name} {rtype} (ZONEWRIGHT_LIVE_DNS=off)");
        return;
    }
    let inspector = match Inspector::new(InspectorConfig::default()) {
        Ok(inspector) => inspector,
        Err(e) => {
            eprintln!("live: observe: {name} {rtype}: no inspector: {e:?}");
            return;
        }
    };
    match inspector
        .observe(zone, &[Question::new(name.clone(), rtype)])
        .await
    {
        Ok(rows) => {
            for (server, answers) in rows {
                eprintln!(
                    "live: observe: {name} {rtype} at {:?} {:?}: {answers:?} not_asked={:?}",
                    server.name, server.addr, server.not_asked
                );
            }
        }
        Err(e) => {
            eprintln!("live: observe: {name} {rtype}: the name servers were not asked: {e:?}")
        }
    }
}

/// Without the `inspector` feature nothing is asked; the skip is printed.
#[cfg(not(feature = "inspector"))]
async fn live_once(_zone: &DomainName, name: &DomainName, rtype: RecordType) {
    eprintln!("live: observe: SKIPPED for {name} {rtype} (built without the inspector feature)");
}

/// Asks every authoritative name server of `zone` for `name` TXT until each answers exactly
/// `expected` or `timeout` has passed, and prints what each server answered last and when it
/// first answered as expected. An observation: it fails nothing. `ZONEWRIGHT_LIVE_DNS=off` skips
/// it.
#[cfg(feature = "inspector")]
async fn live_observe(
    zone: &DomainName,
    name: &DomainName,
    expected: Vec<RecordData>,
    timeout: Duration,
) {
    use zonewright::inspector::{
        Condition, Expectation, Inspector, InspectorConfig, InspectorError, Question, Report,
        WaitOptions,
    };

    if std::env::var("ZONEWRIGHT_LIVE_DNS").is_ok_and(|v| v == "off") {
        eprintln!("live: observe: SKIPPED for {name} TXT (ZONEWRIGHT_LIVE_DNS=off)");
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
            eprintln!("live: observe: {name} TXT: no inspector: {e:?}");
            return;
        }
    };
    let what = format!("{expected:?}");
    let expectation = Expectation::new(
        Question::new(name.clone(), RecordType::TXT),
        Condition::Exact(expected),
    );
    match inspector
        .wait(zone, &[expectation], &WaitOptions::new(timeout))
        .await
    {
        Ok(report) => {
            eprintln!(
                "live: observe: {name} TXT is {what} at every name server after {:?} ({} rounds)",
                report.elapsed, report.rounds
            );
            rows(&report);
        }
        Err(InspectorError::Timeout { report, .. }) => {
            eprintln!(
                "live: observe: {name} TXT is NOT {what} at every name server within {timeout:?}"
            );
            rows(&report);
        }
        Err(e) => eprintln!("live: observe: {name} TXT: the name servers were not asked: {e:?}"),
    }
}

/// Without the `inspector` feature nothing is asked; the skip is printed.
#[cfg(not(feature = "inspector"))]
async fn live_observe(
    _zone: &DomainName,
    name: &DomainName,
    _expected: Vec<RecordData>,
    _timeout: Duration,
) {
    eprintln!("live: observe: SKIPPED for {name} TXT (built without the inspector feature)");
}

/// The wait for the name servers: the provider's propagation timeout, five minutes where it
/// states none (`TESTING_PROVIDERS.md`, section 5, item 6).
fn propagation_timeout() -> Duration {
    ID.meta()
        .default_propagation_timeout
        .unwrap_or(Duration::from_secs(300))
}

/// The smallest and the largest TTL the client accepts.
fn ttl_bounds() -> (u32, u32) {
    match ID.meta().capabilities.ttl {
        TtlSupport::PerRecord { min, max } | TtlSupport::PerRrset { min, max } => (min, max),
        other => panic!("the client's TTL support changed: {other:?}"),
    }
}

/// The connection check and the zone listing; writes nothing (`common::live::read_only`).
///
/// Requests: `domain/getList` and `dns/getData` for the check, `domain/getList` for the listing
/// (about 3, spaced by `min_request_interval_ms`). No name-server wait. Expected duration under
/// 10 s (estimate; no run has happened). Leaves nothing behind. NOT APPLICABLE: the record
/// listing (the client offers none; the count of step 3 is taken in the provider's panel). NOT
/// COVERED: nothing.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_beget_read_only() {
    common::live::read_only(ID).await;
}

/// A zone the account does not hold (`common::live::probes`): its check, which must report it
/// as not found (one `domain/getList`).
///
/// Writes nothing: the client has no record-level writes, so the AAAA and NS sets and the TTL
/// bounds of `common::live::probes` are NOT APPLICABLE here (the test prints that it has no
/// record-level writes); the read in the missing zone is NOT APPLICABLE (no record read). The
/// TTL bounds are asked through the value operations by `live_beget_assumptions`. No name-server
/// wait. Expected duration under 5 s (estimate; no run has happened). Leaves nothing behind. NOT
/// COVERED: nothing.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_beget_probes() {
    common::live::probes(ID).await;
}

/// Two TXT values at one generated name `<prefix>-<16 hex digits>` with the value operations:
/// `check`; add a with the smallest TTL the client accepts (60) `Created`; add b `Appended`; add
/// b again `AlreadyPresent`; the name servers serve exactly a and b; remove a `Removed`; remove a
/// again `NotPresent`; remove b `RrsetDeleted`; the name servers serve no TXT set there.
///
/// It also settles what no source does (`src/providers/beget/api.rs`): that the API takes `POST`
/// with the login and the password in the form body, that a name below a domain is taken as
/// `fqdn`, the answer of `getData` for a name without records, and that `"TXT": []` clears the
/// set.
///
/// Requests: about 12 (`check` 2; each add and removal that writes 2, `dns/getData` and
/// `dns/changeRecords`; each that does not 1), spaced by `min_request_interval_ms`. Two
/// name-server waits, each of at most 300 s (the provider states no propagation timeout).
/// Expected duration 1 to 11 minutes (estimate; no run has happened). Every write is settled
/// through the value operations (`add_settled`, `remove_settled`). The cleanup removes exactly
/// the two values, also when the body failed. Leaves nothing behind by design. NOT APPLICABLE:
/// nothing; NOT COVERED: nothing.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_beget_add_and_remove() {
    const TEST: &str = "add_and_remove";
    let (client, zone) = common::live::client(ID);
    let name = live_label(&zone, &live_prefix());
    let tag = common::live::random_u64();
    let values = [
        txt(&format!("zw-live-{tag:016x}-a")),
        txt(&format!("zw-live-{tag:016x}-b")),
    ];
    let (min, _) = ttl_bounds();
    let ttl = RrsetTtl::from_secs(min).unwrap();
    let written: Vec<(DomainName, Txt)> =
        values.iter().map(|v| (name.clone(), v.clone())).collect();

    common::live::announce(TEST, &[&name]);
    let body = {
        let (client, zone, name, values) =
            (client.clone(), zone.clone(), name.clone(), values.clone());
        tokio::spawn(async move {
            let report = client.check([&zone]).await;
            stop_at_rate_refusal(TEST, &report);
            let report = report.unwrap();
            eprintln!(
                "live: {TEST}: check: credentials_verified={} zone found={}",
                report.credentials_verified, report.zones[0].found
            );
            assert!(report.credentials_verified);
            assert!(report.zones[0].found, "{report:?}");
            let [a, b] = &values;
            let add = |value: &Txt, ttl: Option<RrsetTtl>, applied: AddOutcome| {
                let (client, zone, name, value) =
                    (client.clone(), zone.clone(), name.clone(), value.clone());
                async move { add_settled(TEST, &client, &zone, &name, &value, ttl, applied).await }
            };
            let remove = |value: &Txt, applied: RemoveOutcome| {
                let (client, zone, name, value) =
                    (client.clone(), zone.clone(), name.clone(), value.clone());
                async move { remove_settled(TEST, &client, &zone, &name, &value, applied).await }
            };
            assert_eq!(
                add(a, Some(ttl), AddOutcome::Created).await.unwrap(),
                AddOutcome::Created
            );
            assert_eq!(
                add(b, None, AddOutcome::Appended).await.unwrap(),
                AddOutcome::Appended
            );
            assert_eq!(
                add(b, None, AddOutcome::AlreadyPresent).await.unwrap(),
                AddOutcome::AlreadyPresent
            );
            // What the API accepted is what the name servers serve.
            common::live::dns(
                ID,
                &zone,
                &name,
                RecordType::TXT,
                Dns::Exact(txt_records(&values)),
            )
            .await;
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
            common::live::dns(ID, &zone, &name, RecordType::TXT, Dns::Exact(vec![])).await;
        })
    };
    let outcome = common::live::body_ended(TEST, &[&name], body.await);

    // Cleanup: exactly the values this test may have added, with the value operations.
    let left = live_cleanup(TEST, &client, &zone, &written).await;
    common::live::report_cleanup(TEST, &left);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// The record-level round trip (`TESTING_PROVIDERS.md`, section 4, rule 8): the client has no
/// record-level operations, so it runs only what applies and passes. It prints NOT APPLICABLE
/// for each part (create, read, list, replace, unchanged repeat, change of the TTL alone, delete)
/// and checks that each record-level operation (`set_rrset`, `get_rrset`, `list_rrsets`,
/// `delete_rrset`) is refused as `Unsupported` without a request.
///
/// Writes nothing; no request; no name-server wait. Expected duration under 1 s (estimate; no
/// run has happened). Leaves nothing behind. NOT APPLICABLE: every part of the round trip (the
/// client writes TXT values only, through the value operations; `live_beget_add_and_remove` and
/// `live_beget_assumptions` cover them). NOT COVERED: nothing.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_beget_record_round_trip() {
    const TEST: &str = "record_round_trip";
    let (client, zone) = common::live::client(ID);
    let name = live_label(&zone, &live_prefix());
    let body = {
        let (client, zone) = (client.clone(), zone.clone());
        tokio::spawn(async move {
            let capabilities = ID.meta().capabilities;
            for operation in [
                Operation::SetRrset,
                Operation::GetRrset,
                Operation::ListRrsets,
                Operation::DeleteRrset,
            ] {
                assert!(!capabilities.supports(operation), "{operation:?}");
            }
            let reason = "the client has no record-level writes or reads; it writes TXT values \
                          only, through the value operations";
            for part in [
                "create",
                "read",
                "list",
                "replace (one member kept, one lost)",
                "an unchanged repeat",
                "a change of the TTL alone",
                "delete with Expect::Matches",
                "the name-server checks of the round trip",
            ] {
                not_applicable(TEST, part, reason);
            }
            let set = RrSet::new(
                name.clone(),
                RecordType::TXT,
                None,
                [txt("zw-live-round-trip").to_data().unwrap()],
            )
            .unwrap();
            let log = common::live::log();
            let mark = log.mark();
            let set_result = client.set_rrset(&zone, &set, Expect::Absent).await;
            let get_result = client.get_rrset(&zone, &name, RecordType::TXT).await;
            let list_result = client.list_rrsets(&zone).await;
            common::live::stop_if_rate_refused(TEST);
            let delete_result = client
                .delete_rrset(&zone, &name, RecordType::TXT, Expect::Any)
                .await;
            let kinds = [
                set_result.map(|_| ()).err().map(|e| e.kind()),
                get_result.map(|_| ()).err().map(|e| e.kind()),
                list_result.map(|_| ()).err().map(|e| e.kind()),
                delete_result.map(|_| ()).err().map(|e| e.kind()),
            ];
            let sent = log.since(mark);
            eprintln!(
                "live: {TEST}: set_rrset, get_rrset, list_rrsets and delete_rrset gave {kinds:?} \
                 and sent {} requests",
                sent.len()
            );
            assert!(
                kinds.iter().all(|k| *k == Some(ErrorKind::Unsupported)),
                "{kinds:?}"
            );
            assert!(sent.is_empty(), "{sent:?}");
        })
    };
    // Nothing was written: no name to print, and the cleanup list is empty.
    let outcome = common::live::body_ended(TEST, &[], body.await);
    common::live::report_cleanup(TEST, &[]);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
}

/// Where the requests of a run of the assumptions are recorded: the live request record
/// (`common::live::log`), or the request log and the state of the mock the twin runs against.
#[derive(Clone)]
enum Requests {
    Live,
    Mock {
        log: zonewright_mock::RequestLog,
        control: zonewright_mock::beget::Control,
    },
}

impl Requests {
    /// A position in the record, to read from later.
    fn mark(&self) -> usize {
        match self {
            Requests::Live => common::live::log().mark(),
            Requests::Mock { log, .. } => log.len(),
        }
    }

    /// Path and status of every request since `mark`.
    fn since(&self, mark: usize) -> Vec<(String, Option<u16>)> {
        match self {
            Requests::Live => common::live::log()
                .since(mark)
                .into_iter()
                .map(|s| (s.path, s.status))
                .collect(),
            Requests::Mock { log, .. } => log
                .entries()
                .into_iter()
                .skip(mark)
                .map(|r| (r.path, r.status))
                .collect(),
        }
    }

    /// Every request since `mark`, as one line of the run's record. Every call of the API is a
    /// `POST`; the path tells a read from a write.
    fn sent(&self, mark: usize) -> String {
        let sent: Vec<String> = self
            .since(mark)
            .into_iter()
            .map(|(path, status)| match status {
                Some(status) => format!("{path} {status}"),
                None => format!("{path} no answer"),
            })
            .collect();
        format!("[{}]", sent.join(", "))
    }

    /// True when a request since `mark` was a write: `dns/changeRecords` is the only function
    /// of the client that changes anything.
    fn wrote(&self, mark: usize) -> bool {
        self.since(mark)
            .iter()
            .any(|(path, _)| path.ends_with("/dns/changeRecords"))
    }

    /// How many copies of `value` the name holds, where the record can tell: the mock's state.
    /// `None` live: the client has no record read, and a name server serves a set, which holds
    /// no duplicates.
    fn copies(&self, name: &DomainName, value: &Txt) -> Option<usize> {
        match self {
            Requests::Live => None,
            Requests::Mock { control, .. } => Some(
                control
                    .txt_values(&name.to_string())
                    .iter()
                    .filter(|v| v.as_bytes() == value.as_bytes())
                    .count(),
            ),
        }
    }
}

/// What a run of the assumptions writes, built once for the run and for its cleanup.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    /// The generated label; its TXT set holds the values of item 2.
    base: DomainName,
    /// The TXT values of item 2, in every class the client writes.
    txt_values: Vec<Txt>,
    /// The value that joins and leaves the set at `base` (item 8).
    join: Txt,
    /// A name that is filled to the client's limit of 10 TXT records (item 7).
    limit: DomainName,
    limit_values: Vec<Txt>,
    /// The 11th value, refused (item 7). Never written: not in the cleanup list.
    extra: Txt,
    /// The name two clients of different contexts add one value at, at once (items 8 and 9).
    race: DomainName,
    race_value: Txt,
    /// `_zw._tcp` below the label, with the smallest TTL the client accepts.
    ttl_min: DomainName,
    /// A name below the label, with the largest TTL the client accepts.
    ttl_max: DomainName,
    ttl_value: Txt,
    /// A wildcard below the label.
    wildcard: DomainName,
    wildcard_value: Txt,
    /// A name outside the zone (item 7).
    outside: DomainName,
    /// The TXT classes the client refuses before any request (item 7). Never written.
    refused: Vec<(&'static str, Txt)>,
    /// The experiment (item 11) under a second label: `asked-first` and a wildcard next to it.
    experiment: [(DomainName, Txt); 2],
}

impl Plan {
    /// The plan of a run in `zone` under labels that begin with `prefix`.
    fn new(zone: &DomainName, prefix: &str) -> Plan {
        let base = live_label(zone, prefix);
        let experiment_base = live_label(zone, prefix);
        assert_ne!(base, experiment_base);
        let tag = common::live::random_u64();
        let value = |what: &str| txt(&format!("zw-{tag:016x}-{what}"));
        // Exactly 255 octets, the longest plain value.
        let mut long = format!("zw-{tag:016x}-");
        while long.len() < 255 {
            long.push('y');
        }
        let txt_values = vec![
            value("plain"),
            txt(&format!("v=zw1;k={tag:016x};p=live")),
            txt(&long),
        ];
        let refused = vec![
            ("a space inside", txt("zw-live two words")),
            ("spaces and `;` inside", txt("v=zw1; k=live")),
            ("a double quote inside", txt("zw-live\"quote")),
            ("wrapped in double quotes", txt("\"zw-live-quoted\"")),
            ("a backslash", txt("zw-live\\back")),
            ("text outside ASCII", txt("zw-live-café")),
            ("a tab", txt("zw-live\ttab")),
            ("the empty value", txt("")),
            ("256 octets", txt(&"y".repeat(256))),
        ];
        Plan {
            zone: zone.clone(),
            limit: base.prepend("limit").unwrap(),
            limit_values: (0..10).map(|i| value(&format!("limit-{i}"))).collect(),
            extra: value("limit-10"),
            race: base.prepend("_acme-challenge").unwrap(),
            race_value: value("race"),
            ttl_min: base.prepend("_tcp").unwrap().prepend("_zw").unwrap(),
            ttl_max: base.prepend("ttl-max").unwrap(),
            ttl_value: value("ttl"),
            wildcard: base.prepend("*").unwrap(),
            wildcard_value: value("wildcard"),
            outside: dn(&format!("zw-live-{tag:016x}.invalid")),
            join: value("join"),
            txt_values,
            refused,
            experiment: [
                (
                    experiment_base.prepend("asked-first").unwrap(),
                    value("asked-first"),
                ),
                (
                    experiment_base.prepend("*").unwrap(),
                    value("experiment-wildcard"),
                ),
            ],
            base,
        }
    }

    /// Every (name, value) the run may write, and nothing it must not: the refused inputs are
    /// not here.
    fn written(&self) -> Vec<(DomainName, Txt)> {
        let mut out: Vec<(DomainName, Txt)> = self
            .txt_values
            .iter()
            .chain([&self.join])
            .map(|v| (self.base.clone(), v.clone()))
            .collect();
        out.extend(
            self.limit_values
                .iter()
                .map(|v| (self.limit.clone(), v.clone())),
        );
        out.push((self.race.clone(), self.race_value.clone()));
        out.push((self.ttl_min.clone(), self.ttl_value.clone()));
        out.push((self.ttl_max.clone(), self.ttl_value.clone()));
        out.push((self.wildcard.clone(), self.wildcard_value.clone()));
        out.extend(self.experiment.iter().cloned());
        out
    }

    /// Every name the run may write at, once each.
    fn names(&self) -> Vec<DomainName> {
        let mut names: Vec<DomainName> = Vec::new();
        for (name, _) in self.written() {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        names
    }
}

/// The record of one run of the assumptions: the failures, and the name-server waits.
struct Run {
    zone: DomainName,
    dns: bool,
    failed: Vec<String>,
    failed_waits: usize,
}

impl Run {
    const TEST: &'static str = "assumptions";

    fn say(&self, what: &str) {
        eprintln!("live: {}: {what}", Self::TEST);
    }

    /// Prints `what`, as `FAILED` when `ok` is false, and records it.
    fn note(&mut self, ok: bool, what: String) -> bool {
        if ok {
            eprintln!("live: {}: {what}", Self::TEST);
        } else {
            eprintln!("live: {}: FAILED: {what}", Self::TEST);
            self.failed.push(what);
        }
        ok
    }

    /// The name servers serve exactly `values` at `name` TXT (none: no TXT set). Not asked
    /// against the mock, nor after two failed waits (section 5, item 10).
    async fn served(&mut self, name: &DomainName, values: &[Txt]) -> bool {
        if !self.dns {
            eprintln!("live: dns: NOT ASKED for {name} TXT (a run against the mock)");
            return true;
        }
        if self.failed_waits >= 2 {
            eprintln!("live: dns: NOT ASKED for {name} TXT (two waits of this test failed)");
            return true;
        }
        let ok = live_served(&self.zone, name, txt_records(values)).await;
        if !ok {
            self.failed_waits += 1;
        }
        self.note(
            ok,
            format!(
                "the name servers serve exactly {} values at {name} TXT",
                values.len()
            ),
        )
    }

    /// The state a failed write would have made is not waited for (section 5, item 9).
    fn not_asked(&self, name: &DomainName, why: &str) {
        eprintln!("live: dns: NOT ASKED for {name} TXT ({why})");
    }
}

/// An `InvalidInput` or `UnsupportedRecordType` error: a refusal of the client's own.
fn refused<T>(result: &Result<T, Error>) -> bool {
    matches!(result, Err(e) if matches!(e.kind(), ErrorKind::InvalidInput | ErrorKind::UnsupportedRecordType))
}

/// Removes `held` from `name` one by one (the last one deletes the set), then reads at once
/// through the value operation: `NotPresent` without a write. True when the set is gone.
async fn remove_all(
    run: &mut Run,
    client: &AnyProvider,
    requests: &Requests,
    zone: &DomainName,
    name: &DomainName,
    held: &[Txt],
) -> bool {
    let test = Run::TEST;
    let mut ok = true;
    for (i, value) in held.iter().enumerate() {
        let applied = if i + 1 == held.len() {
            RemoveOutcome::RrsetDeleted
        } else {
            RemoveOutcome::Removed
        };
        let outcome = remove_settled(test, client, zone, name, value, applied).await;
        ok &= run.note(
            outcome.as_ref().is_ok_and(|o| *o == applied),
            format!(
                "delete: the removal of value {} of {} at {name}: {outcome:?}",
                i + 1,
                held.len()
            ),
        );
    }
    if let (true, Some(last)) = (ok, held.last()) {
        let mark = requests.mark();
        common::live::stop_if_rate_refused(test);
        let again = client.remove_txt_value(zone, name, last).await;
        stop_at_rate_refusal(test, &again);
        run.note(
            again
                .as_ref()
                .is_ok_and(|o| *o == RemoveOutcome::NotPresent)
                && !requests.wrote(mark),
            format!(
                "delete: a read at once afterwards (the removal again) finds nothing at {name}: \
                 {again:?}, sent {}",
                requests.sent(mark)
            ),
        );
    }
    ok
}

/// Adds the values of item 2 one by one at `name`: each accepted one is added again and must be
/// `AlreadyPresent` without a write. `strict` values must be accepted; the others are
/// observations in a live run, where the API's refusal (`Rejected`) is printed and is not a
/// failure; under the mock every value must be accepted. Returns
/// the values the name holds.
async fn add_forms(
    run: &mut Run,
    client: &AnyProvider,
    requests: &Requests,
    zone: &DomainName,
    name: &DomainName,
    values: &[(&str, Txt, bool)],
    ttl: Option<RrsetTtl>,
) -> Vec<Txt> {
    let test = Run::TEST;
    let mut held: Vec<Txt> = Vec::new();
    for (class, value, strict) in values {
        let (applied, ttl) = if held.is_empty() {
            (AddOutcome::Created, ttl)
        } else {
            (AddOutcome::Appended, None)
        };
        let outcome = add_settled(test, client, zone, name, value, ttl, applied).await;
        let accepted = outcome.as_ref().is_ok_and(|o| *o == applied);
        // Only the live API's refusal is an observation: under the mock a refusal is FAILED.
        let api_refused = !strict
            && common::live::is_live()
            && matches!(&outcome, Err(e) if e.kind() == ErrorKind::Rejected);
        if api_refused {
            run.say(&format!(
                "observation: the API refused a TXT value ({class}) at {name}: {outcome:?}"
            ));
            continue;
        }
        run.note(
            accepted,
            format!("a TXT value ({class}) at {name}: {outcome:?}"),
        );
        if !accepted {
            continue;
        }
        held.push(value.clone());
        let mark = requests.mark();
        common::live::stop_if_rate_refused(test);
        let again = client.add_txt_value(zone, name, value, None).await;
        stop_at_rate_refusal(test, &again);
        run.note(
            again
                .as_ref()
                .is_ok_and(|o| *o == AddOutcome::AlreadyPresent)
                && !requests.wrote(mark),
            format!(
                "the same value ({class}) again reads back as present, without a write: \
                 {again:?}, sent {}",
                requests.sent(mark)
            ),
        );
    }
    held
}

/// The items of `live_beget_assumptions` (`TESTING_PROVIDERS.md`, section 6), run live and by
/// `beget_assumptions_steps_hold_against_the_mock`. Returns the checks that did not hold.
///
/// `client` does the work; `racers` are two clients of different contexts, which only take
/// part in the races of items 8 and 9; `dns` turns the name-server questions on.
#[allow(clippy::too_many_lines)]
async fn assumptions_steps(
    plan: Plan,
    client: Arc<AnyProvider>,
    racers: [Arc<AnyProvider>; 2],
    requests: Requests,
    dns: bool,
) -> Vec<String> {
    const TEST: &str = Run::TEST;
    let zone = &plan.zone;
    let mut run = Run {
        zone: zone.clone(),
        dns,
        failed: Vec::new(),
        failed_waits: 0,
    };
    let (min, max) = ttl_bounds();

    // 1. The zone itself, read only.
    run.say("item 1: the zone itself, read only");
    let mark = requests.mark();
    let report = client.check([zone]).await;
    stop_at_rate_refusal(TEST, &report);
    run.note(
        matches!(&report, Ok(r) if r.credentials_verified
            && r.zones.first().is_some_and(|z| z.found)),
        format!(
            "item 1: the check of the zone, the login and the API password in the form body of \
             a POST (an assumption of api.rs): {report:?}, sent {}",
            requests.sent(mark)
        ),
    );
    not_applicable(
        TEST,
        "the zone's SOA and NS rrsets through get_rrset",
        "the client has no record read",
    );
    if dns {
        live_once(zone, zone, RecordType::NS).await;
    } else {
        eprintln!("live: observe: NOT ASKED for {zone} NS (a run against the mock)");
    }

    // 2. Every class of TXT value the client writes, at the names the standard asks for.
    run.say("item 2: TXT values in every class the client writes");
    not_applicable(
        TEST,
        "sets of every other type, CNAME, MX, NS and SRV targets, CAA",
        "the client writes TXT values only",
    );
    not_applicable(
        TEST,
        "a read back with get_rrset, equal and canonical",
        "the client has no record read; the value operation's own read (AlreadyPresent) and the \
         name servers stand for it",
    );
    // The TTL bounds, which the client assumes (config.rs): written at names of their own, an
    // observation each; a refusal by the API (`Rejected`) writes nothing.
    let mut ttl = None;
    let mut ttl_written: Vec<DomainName> = Vec::new();
    for (name, secs) in [(&plan.ttl_min, min), (&plan.ttl_max, max)] {
        let requested = RrsetTtl::from_secs(secs).unwrap();
        let outcome = add_settled(
            TEST,
            &client,
            zone,
            name,
            &plan.ttl_value,
            Some(requested),
            AddOutcome::Created,
        )
        .await;
        match &outcome {
            Ok(AddOutcome::Created) => {
                run.say(&format!(
                    "item 2: observation: a new TXT set at {name} with TTL {secs} (a bound the \
                     client assumes) was taken"
                ));
                ttl_written.push(name.clone());
                if secs == min {
                    ttl = Some(requested);
                }
                run.served(name, std::slice::from_ref(&plan.ttl_value))
                    .await;
            }
            // Only the live API's refusal is an observation: under the mock it is FAILED.
            Err(e) if common::live::is_live() && e.kind() == ErrorKind::Rejected => {
                run.say(&format!(
                    "item 2: observation: the API refused a new TXT set at {name} with TTL \
                     {secs}, a bound the client assumes: {e}"
                ));
                run.served(name, &[]).await;
            }
            _ => {
                run.note(
                    false,
                    format!("item 2: a new TXT set at {name} with TTL {secs}: {outcome:?}"),
                );
                run.not_asked(name, "its write failed");
            }
        }
    }
    run.say(&format!(
        "item 2: the sets that change are written with TTL {ttl:?} (None: the configured TTL, \
         after the API refused {min})"
    ));
    let forms: Vec<(&str, Txt, bool)> = vec![
        ("plain", plan.txt_values[0].clone(), true),
        ("`;` and `=` inside", plan.txt_values[1].clone(), false),
        ("exactly 255 octets", plan.txt_values[2].clone(), false),
    ];
    let held = add_forms(&mut run, &client, &requests, zone, &plan.base, &forms, ttl).await;
    if held.is_empty() {
        run.not_asked(&plan.base, "its writes failed");
    } else {
        run.served(&plan.base, &held).await;
    }
    // A wildcard below the label, asked by its own name; whether the API takes `*` in `fqdn` is
    // not documented, so its refusal is an observation.
    let wildcard = add_forms(
        &mut run,
        &client,
        &requests,
        zone,
        &plan.wildcard,
        &[("plain, at a wildcard", plan.wildcard_value.clone(), false)],
        ttl,
    )
    .await;
    if !wildcard.is_empty() {
        run.served(&plan.wildcard, &wildcard).await;
    }

    // 3. to 6.
    not_applicable(
        TEST,
        "item 3, list_rrsets",
        "the client offers no record listing",
    );
    run.say("item 4: the name servers were asked after each write of item 2");
    not_applicable(
        TEST,
        "item 5, replacements that keep the TTL",
        "the client has no record-level writes; a TXT value changed is a removal and an add \
         (item 8)",
    );
    not_applicable(
        TEST,
        "item 6, a change of the TTL alone",
        "the client has no record-level writes, and a value that joins a set takes the set's \
         TTL, so the value operations never change a TTL",
    );

    // 7. Refusals before any write.
    run.say("item 7: what the client refuses before any write");
    let mark = requests.mark();
    for (class, value) in &plan.refused {
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.add_txt_value(zone, &plan.base, value, None).await;
        run.note(
            refused(&outcome),
            format!("item 7: add_txt_value of a TXT value ({class}): {outcome:?}"),
        );
    }
    for (class, value) in plan.refused.iter().take(3) {
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.remove_txt_value(zone, &plan.base, value).await;
        run.note(
            refused(&outcome),
            format!("item 7: remove_txt_value of a TXT value ({class}): {outcome:?}"),
        );
    }
    common::live::stop_if_rate_refused(TEST);
    let outcome = client
        .add_txt_value(zone, &plan.outside, &plan.join, None)
        .await;
    // The client's refusal of a name outside the zone is an error of its own kind.
    run.note(
        matches!(&outcome, Err(e) if e.kind() == ErrorKind::NameOutsideZone),
        format!("item 7: a name outside the zone: {outcome:?}"),
    );
    for (what, requested) in [
        (
            format!("TTL {}, below the bounds", min - 1),
            RrsetTtl::from_secs(min - 1).unwrap(),
        ),
        (
            format!("TTL {}, above the bounds", max + 1),
            RrsetTtl::from_secs(max + 1).unwrap(),
        ),
        (
            "the provider's default TTL, which Beget does not offer".to_owned(),
            RrsetTtl::ProviderDefault,
        ),
    ] {
        common::live::stop_if_rate_refused(TEST);
        let outcome = client
            .add_txt_value(zone, &plan.base, &plan.join, Some(requested))
            .await;
        run.note(refused(&outcome), format!("item 7: {what}: {outcome:?}"));
    }
    // The record level, which the client does not offer: refused as `Unsupported`.
    let set = RrSet::new(
        plan.base.clone(),
        RecordType::TXT,
        None,
        txt_records(&plan.txt_values[..1]),
    )
    .unwrap();
    common::live::stop_if_rate_refused(TEST);
    let outcome = client.set_rrset(zone, &set, Expect::Absent).await;
    run.note(
        matches!(&outcome, Err(e) if e.kind() == ErrorKind::Unsupported),
        format!("item 7: set_rrset, which the client does not offer: {outcome:?}"),
    );
    common::live::stop_if_rate_refused(TEST);
    let outcome = client
        .delete_rrset(zone, &plan.base, RecordType::TXT, Expect::Any)
        .await;
    run.note(
        matches!(&outcome, Err(e) if e.kind() == ErrorKind::Unsupported),
        format!("item 7: delete_rrset, which the client does not offer: {outcome:?}"),
    );
    let since = requests.since(mark);
    run.note(
        since.is_empty(),
        format!(
            "item 7: no request since the refusals began: sent {}",
            requests.sent(mark)
        ),
    );
    not_applicable(
        TEST,
        "item 7, a type the client reads but does not write; null MX; CAA parameters",
        "the client reads no type and writes TXT values only",
    );
    not_covered(
        TEST,
        "item 7, a name that holds records of another type (refused after the read)",
        "the client cannot create such a name and the test touches no name it did not create; \
         beget_refuses_names_with_unwritable_records covers it against the mock",
    );
    // The 10-per-name limit: the client refuses the 11th value after its read, before a write.
    let limit_forms: Vec<(String, Txt)> = plan
        .limit_values
        .iter()
        .enumerate()
        .map(|(i, v)| (format!("plain, {} of 10", i + 1), v.clone()))
        .collect();
    let limit_forms: Vec<(&str, Txt, bool)> = limit_forms
        .iter()
        .map(|(class, v)| (class.as_str(), v.clone(), true))
        .collect();
    let limit_held = add_forms(
        &mut run,
        &client,
        &requests,
        zone,
        &plan.limit,
        &limit_forms,
        ttl,
    )
    .await;
    if limit_held.is_empty() {
        run.not_asked(&plan.limit, "its writes failed");
    } else {
        run.served(&plan.limit, &limit_held).await;
    }
    if limit_held.len() == plan.limit_values.len() {
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client
            .add_txt_value(zone, &plan.limit, &plan.extra, None)
            .await;
        stop_at_rate_refusal(TEST, &outcome);
        run.note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
                && !requests.wrote(mark),
            format!(
                "item 7: an 11th value at a name that holds 10 is refused after the read, \
                 before any write: {outcome:?}, sent {}",
                requests.sent(mark)
            ),
        );
    } else {
        run.note(
            false,
            format!(
                "item 7: the limit of 10 values was not reached ({} written)",
                limit_held.len()
            ),
        );
    }

    // 8. TXT value operations.
    run.say("item 8: TXT value operations");
    if !held.is_empty() {
        let outcome = add_settled(
            TEST,
            &client,
            zone,
            &plan.base,
            &plan.join,
            None,
            AddOutcome::Appended,
        )
        .await;
        let joined = run.note(
            outcome.as_ref().is_ok_and(|o| *o == AddOutcome::Appended),
            format!(
                "item 8: a value joins the set at {}: {outcome:?}",
                plan.base
            ),
        );
        if joined {
            let mut with = held.clone();
            with.push(plan.join.clone());
            run.served(&plan.base, &with).await;
            let outcome = remove_settled(
                TEST,
                &client,
                zone,
                &plan.base,
                &plan.join,
                RemoveOutcome::Removed,
            )
            .await;
            let left = run.note(
                outcome.as_ref().is_ok_and(|o| *o == RemoveOutcome::Removed),
                format!(
                    "item 8: the value leaves the set at {}: {outcome:?}",
                    plan.base
                ),
            );
            // The others stay: the client's read finds the first one still there.
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            let again = client.add_txt_value(zone, &plan.base, &held[0], None).await;
            stop_at_rate_refusal(TEST, &again);
            run.note(
                again
                    .as_ref()
                    .is_ok_and(|o| *o == AddOutcome::AlreadyPresent)
                    && !requests.wrote(mark),
                format!("item 8: the other values stay: {again:?}"),
            );
            if left {
                run.served(&plan.base, &held).await;
            } else {
                run.not_asked(&plan.base, "the removal failed");
            }
        } else {
            run.not_asked(&plan.base, "the add failed");
        }
    } else {
        run.note(
            false,
            "item 8: no value joins and leaves: the set of item 2 was not written".to_owned(),
        );
    }
    // Two clients of different contexts add one value at one name at once. Each reads the set
    // and writes it whole (`ReadThenWrite`): either may write after the other's read.
    let [first, second] = &racers;
    let (a, b) = tokio::join!(
        add_settled(
            TEST,
            first,
            zone,
            &plan.race,
            &plan.race_value,
            ttl,
            AddOutcome::Created
        ),
        add_settled(
            TEST,
            second,
            zone,
            &plan.race,
            &plan.race_value,
            ttl,
            AddOutcome::Created
        ),
    );
    let fine = |o: &Result<AddOutcome, Error>| {
        matches!(o, Ok(AddOutcome::Created | AddOutcome::AlreadyPresent))
    };
    let raced = run.note(
        fine(&a) && fine(&b),
        format!(
            "item 8: two clients of different contexts add one value at {} at once: {a:?} and \
             {b:?}",
            plan.race
        ),
    );
    match requests.copies(&plan.race, &plan.race_value) {
        Some(copies) => {
            run.note(
                copies == 1,
                format!("item 8: a read finds {copies} copies of the value"),
            );
        }
        None => not_covered(
            TEST,
            "item 8, how many copies a read finds",
            "the client has no record read, the provider's answer is not printed, and a name \
             server serves a set, which holds no duplicates",
        ),
    }
    if raced {
        run.served(&plan.race, std::slice::from_ref(&plan.race_value))
            .await;
    } else {
        run.not_asked(&plan.race, "a write failed");
    }

    // 9. Deletes: the race's value by both clients at once, every other set by the removal of
    // its values; then one wait each for the absence of every set whose delete succeeded.
    run.say("item 9: deletes");
    let mut gone: Vec<DomainName> = Vec::new();
    let (a, b) = tokio::join!(
        remove_settled(
            TEST,
            first,
            zone,
            &plan.race,
            &plan.race_value,
            RemoveOutcome::RrsetDeleted
        ),
        remove_settled(
            TEST,
            second,
            zone,
            &plan.race,
            &plan.race_value,
            RemoveOutcome::RrsetDeleted
        ),
    );
    let fine = |o: &Result<RemoveOutcome, Error>| {
        matches!(
            o,
            Ok(RemoveOutcome::RrsetDeleted | RemoveOutcome::NotPresent)
        )
    };
    let deleted = |o: &Result<RemoveOutcome, Error>| matches!(o, Ok(RemoveOutcome::RrsetDeleted));
    if run.note(
        fine(&a) && fine(&b) && (deleted(&a) || deleted(&b)),
        format!(
            "delete: two clients of different contexts remove the value at {} at once: {a:?} and \
             {b:?}",
            plan.race
        ),
    ) {
        let mark = requests.mark();
        let again = client
            .remove_txt_value(zone, &plan.race, &plan.race_value)
            .await;
        stop_at_rate_refusal(TEST, &again);
        run.note(
            again
                .as_ref()
                .is_ok_and(|o| *o == RemoveOutcome::NotPresent)
                && !requests.wrote(mark),
            format!(
                "delete: a read at once afterwards finds nothing at {}: {again:?}, sent {}",
                plan.race,
                requests.sent(mark)
            ),
        );
        gone.push(plan.race.clone());
    }
    for (name, values) in [
        (&plan.base, held.as_slice()),
        (&plan.limit, limit_held.as_slice()),
        (&plan.wildcard, wildcard.as_slice()),
    ] {
        if !values.is_empty() && remove_all(&mut run, &client, &requests, zone, name, values).await
        {
            gone.push(name.clone());
        }
    }
    for name in &ttl_written {
        if remove_all(
            &mut run,
            &client,
            &requests,
            zone,
            name,
            std::slice::from_ref(&plan.ttl_value),
        )
        .await
        {
            gone.push(name.clone());
        }
    }

    // 11. The experiment, an observation: TXT, since the client cannot write A. `asked-first`
    // is asked for before it exists; it and a wildcard next to it are created and observed
    // during the waits of item 9.
    run.say("item 11: the experiment (an observation), with TXT values: the client cannot write A");
    let [(asked_first, asked_value), (beside, beside_value)] = &plan.experiment;
    if dns {
        live_once(zone, asked_first, RecordType::TXT).await;
    } else {
        eprintln!("live: observe: NOT ASKED for {asked_first} TXT (a run against the mock)");
    }
    let mut observed: Vec<(DomainName, Txt)> = Vec::new();
    for (name, value) in [(asked_first, asked_value), (beside, beside_value)] {
        let outcome = add_settled(TEST, &client, zone, name, value, ttl, AddOutcome::Created).await;
        match &outcome {
            Ok(AddOutcome::Created) => {
                run.say(&format!("experiment: a value at {name} was created"));
                observed.push((name.clone(), value.clone()));
            }
            // Whether the API takes `*` in `fqdn` is not documented (item 2 asks it too). Only
            // the live API's refusal is an observation: under the mock it is FAILED.
            Err(e)
                if common::live::is_live() && name == beside && e.kind() == ErrorKind::Rejected =>
            {
                run.say(&format!(
                    "experiment: observation: the API refused a value at the wildcard {name}: {e}"
                ))
            }
            _ => {
                run.note(false, format!("experiment: a value at {name}: {outcome:?}"));
            }
        }
    }
    let timeout = propagation_timeout();
    let observe = async {
        if dns {
            for (name, value) in &observed {
                live_observe(
                    zone,
                    name,
                    txt_records(std::slice::from_ref(value)),
                    timeout,
                )
                .await;
            }
        } else {
            for (name, _) in &observed {
                eprintln!("live: observe: NOT ASKED for {name} TXT (a run against the mock)");
            }
        }
    };
    let waits = async {
        for name in &gone {
            run.served(name, &[]).await;
        }
    };
    tokio::join!(waits, observe);
    for (name, value) in &observed {
        let outcome = remove_settled(
            TEST,
            &client,
            zone,
            name,
            value,
            RemoveOutcome::RrsetDeleted,
        )
        .await;
        run.note(
            outcome
                .as_ref()
                .is_ok_and(|o| *o == RemoveOutcome::RrsetDeleted),
            format!("experiment: the value at {name} removed (not waited for): {outcome:?}"),
        );
    }

    // 10. The client's assumptions: printed as what covered each.
    run.say(
        "item 10: POST with the credentials in the form body (item 1); a name below a domain \
         as fqdn and the answer for a name without records (the first add at each fresh name, \
         item 2); `TXT: []` clears the set (the removals of item 9 and the reads after them); \
         the TTL bounds 60 and 86400 (item 2, an observation)",
    );
    run.failed
}

/// Exercises everything the client assumes (`TESTING_PROVIDERS.md`, section 6; design section
/// 13.4) in the zone `ZONEWRIGHT_LIVE_BEGET_ZONE` under one generated label
/// `<ZONEWRIGHT_LIVE_BEGET_PREFIX>-<16 hex digits>` (`zw-live` without the variable), the
/// experiment under a second one; it writes nothing at the zone itself. Every item prints what
/// it met (`live: assumptions: ...`); a check that does not hold is printed `FAILED` and the run
/// goes on, and the test fails at its end with the list. Its items are `assumptions_steps`,
/// which `beget_assumptions_steps_hold_against_the_mock` runs against the mock in the default
/// test run.
///
/// The client writes TXT values only, with the TXT set of a name read and written whole
/// (`ReadThenWrite`), plain values only, at most 10 per name, at names that hold nothing but TXT
/// records. It offers no record read: an unknown outcome is settled by the value operation
/// itself (`add_settled`, `remove_settled`), and "read back" is the operation's own read
/// (`AlreadyPresent`, `NotPresent` without a `dns/changeRecords` request).
///
/// 1. `check` of the zone (credentials verified, the zone found and served by Beget). The zone's
///    NS rrset at the name servers, one round, an observation.
/// 2. TXT values in every class the client writes: plain (must be taken), `;` and `=` inside,
///    exactly 255 octets (the API's refusal of either is printed, an observation), at the label
///    itself; a value at a wildcard below it (an observation: `*` in `fqdn` is not documented);
///    a value with the smallest TTL the client accepts (60) at `_zw._tcp` below the label and
///    one with the largest (86400) at `ttl-max` (each an observation: the bounds are the
///    client's assumption, and the API's refusal writes nothing, which the name servers then
///    show). The sets that change take TTL 60 where it was taken, else the configured TTL. Each
///    value taken is added again: `AlreadyPresent`, no write. Each set is asked at the name
///    servers (item 4).
/// 7. Refused before any request (`InvalidInput`, and no request since the item began): each
///    TXT class the client refuses (a space inside; spaces and `;`; a double quote inside;
///    wrapped in double quotes; a backslash; text outside ASCII; a tab; the empty value; 256
///    octets) through `add_txt_value`, the first three also through `remove_txt_value`; a name
///    outside the zone (`NameOutsideZone`); TTL 59 and 86401; the provider's default TTL; `set_rrset` and
///    `delete_rrset` (`Unsupported`). Then 10 values at `limit` (asked at the name servers) and
///    an 11th, refused after the read with no write.
/// 8. A value joins the set of item 2 and leaves it, the others staying (asked at the name
///    servers each time); two clients of different contexts (each with twice the configured
///    request interval, so the two keep the client's pace together) add one value at
///    `_acme-challenge` at once: each answered `Created` or `AlreadyPresent`.
/// 9. Deletes: that value by the two clients at once (`RrsetDeleted` or `NotPresent`, at least
///    one `RrsetDeleted`); every other set by the removal of its values, the last one answered
///    `RrsetDeleted`; a read at once afterwards (the removal again) answers `NotPresent` without
///    a write; then one wait each for the absence of every set whose delete succeeded.
/// 10. The client's assumptions (the grep of section 2.1, item 4, over `src/providers/beget/`):
///     `POST` with `login` and `passwd` in the form body (item 1 and every request); a name
///     below a domain taken as `fqdn` (every write); an empty `records` list meaning no records
///     (the first add at each fresh name, and the reads after the deletes); `"TXT": []` clearing
///     the set (item 9: `RrsetDeleted`, `NotPresent` at once, and the name servers); the TTL
///     bounds 60 and 86400 (item 2, observations).
/// 11. The experiment, an observation, with TXT values (the client cannot write A): `asked-first`
///     under the second label is asked once before it exists; it and a wildcard next to it
///     (whose refusal is an observation) are created and observed for up to 300 s during the
///     waits of item 9, each server's time printed; both are removed and not waited for.
///
/// NOT APPLICABLE: the zone's SOA and NS through `get_rrset` (no record read); every type but
/// TXT, targets and CAA (the client writes TXT values only); a read back with `get_rrset` (no
/// record read); item 3, `list_rrsets` (no record listing); item 5, replacements (no
/// record-level writes); item 6, a change of the TTL alone (no record-level writes, and a value
/// that joins a set takes the set's TTL); in item 7, a type read but not written, a null MX and
/// CAA parameters (no type is read; only TXT is written).
///
/// NOT COVERED: in item 7, a name that holds records of another type (the test cannot create one
/// and touches no name it did not create; `beget_refuses_names_with_unwritable_records` covers
/// it against the mock); in item 8, how many copies a read finds (no record read, and the
/// provider's answer is never printed); the TTL the API stored for a value (no record read; the
/// probe P3 reads it); the A and MX shapes of a `getData` answer (lego's observed fixture;
/// the test cannot write them).
///
/// Requests: about 110 (each add or removal that writes: `dns/getData` and `dns/changeRecords`;
/// each that does not: `dns/getData`), spaced by `min_request_interval_ms` (1 s by default).
/// About 14 name-server waits, each of at most 300 s (the provider states no propagation
/// timeout); the experiment adds none of its own. Expected duration 3 to 10 minutes (estimate;
/// no run has happened). The cleanup removes every value the run may have written, by name and
/// value, also when a step failed; it touches nothing else. Leaves nothing behind by design.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_beget_assumptions() {
    const TEST: &str = Run::TEST;
    let (client, zone) = common::live::client(ID);
    let racers = [live_racer(), live_racer()];
    let plan = Plan::new(&zone, &live_prefix());
    let written = plan.written();
    let names = plan.names();
    common::live::announce(TEST, &names.iter().collect::<Vec<_>>());
    let body = tokio::spawn(assumptions_steps(
        plan,
        client.clone(),
        racers,
        Requests::Live,
        true,
    ));
    let outcome = common::live::body_ended(TEST, &names.iter().collect::<Vec<_>>(), body.await);

    let left = live_cleanup(TEST, &client, &zone, &written).await;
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

/// A live client with a context of its own and twice the configured request interval (1000 ms
/// when the settings give none): two of them at once keep the pace of one client.
fn live_racer() -> Arc<AnyProvider> {
    common::live::log();
    let mut settings: Value =
        serde_json::from_str(&common::live::env("ZONEWRIGHT_LIVE_BEGET_SETTINGS")).unwrap();
    let interval = settings
        .get("min_request_interval_ms")
        .and_then(Value::as_u64)
        .unwrap_or(1000);
    settings["min_request_interval_ms"] = json!((interval * 2).min(60_000));
    let credentials = common::live::env("ZONEWRIGHT_LIVE_BEGET_CREDENTIALS");
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    Arc::new(
        AnyProvider::from_json(
            ID,
            &settings.to_string(),
            &SecretString::from(credentials),
            &ctx,
        )
        .unwrap(),
    )
}

/// The twin of `live_beget_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2): the same
/// items against the mock, without the name servers. Every item holds, and after the cleanup no
/// record is left at any name the run may write.
#[tokio::test]
async fn beget_assumptions_steps_hold_against_the_mock() {
    let mock = BegetMock::start(Seed::standard()).await;
    let build = |ctx: &Context| {
        Arc::new(
            AnyProvider::from_json(
                ID,
                &settings_json(&mock),
                &SecretString::from(json!({ "password": PASSWORD }).to_string()),
                ctx,
            )
            .unwrap(),
        )
    };
    let ctx = context();
    let client = build(&ctx);
    let racers = [build(&context()), build(&context())];
    let zone = zone();
    let plan = Plan::new(&zone, "zwlive");
    let failed = assumptions_steps(
        plan.clone(),
        client.clone(),
        racers,
        Requests::Mock {
            log: mock.log().clone(),
            control: mock.control().clone(),
        },
        false,
    )
    .await;
    assert!(failed.is_empty(), "{failed:#?}");
    let left = live_cleanup("assumptions", &client, &zone, &plan.written()).await;
    assert!(left.is_empty(), "{left:?}");
    for name in plan.names() {
        let records = mock.control().records(&name.to_string());
        assert!(records.is_empty(), "{name}: {records:?}");
    }
}

/// Under the mock, an API refusal of a form the live run takes as an observation (a value at a
/// wildcard, a TTL bound) is FAILED: the observation path is the live run's alone, so a client
/// that comes to refuse what the mock takes cannot pass the twin.
#[tokio::test]
async fn beget_assumptions_twin_fails_on_a_refusal_the_live_run_observes() {
    let mock = BegetMock::start(Seed::standard()).await;
    let refused = |r: &zonewright_mock::LoggedRequest| {
        let has = |text: &[u8]| {
            text.windows(8).any(|w| w == b"wildcard") || text.windows(7).any(|w| w == b"ttl-max")
        };
        has(&r.body) || r.query.as_deref().is_some_and(|q| has(q.as_bytes()))
    };
    mock.faults()
        .push(Fault::on("POST", CHANGE).when(refused).always().status(400));
    let build = |ctx: &Context| {
        Arc::new(
            AnyProvider::from_json(
                ID,
                &settings_json(&mock),
                &SecretString::from(json!({ "password": PASSWORD }).to_string()),
                ctx,
            )
            .unwrap(),
        )
    };
    let client = build(&context());
    let racers = [build(&context()), build(&context())];
    let zone = zone();
    let plan = Plan::new(&zone, "zwlive");
    let failed = assumptions_steps(
        plan.clone(),
        client.clone(),
        racers,
        Requests::Mock {
            log: mock.log().clone(),
            control: mock.control().clone(),
        },
        false,
    )
    .await;
    mock.faults().clear();
    for name in [&plan.wildcard, &plan.ttl_max, &plan.experiment[1].0] {
        assert!(
            failed.iter().any(|f| f.contains(&name.to_string())),
            "{name} is not FAILED: {failed:#?}"
        );
    }
    let left = live_cleanup("assumptions", &client, &zone, &plan.written()).await;
    assert!(left.is_empty(), "{left:?}");
}

// ---- Served over DNS ---------------------------------------------------------------------------

/// What the mock holds, answered by a DNS mock through a link.
#[cfg(feature = "inspector")]
mod over_dns {
    use serde_json::json;
    use zonewright::RecordType;
    use zonewright_mock::changes::ChangeSource;
    use zonewright_mock::dns::{DnsMock, Role};
    use zonewright_mock::link::{LinkOptions, link};

    use super::common::link::{ask, is_absent, rd, txt_round_trip, values};
    use super::{NAME, add, setup};

    #[tokio::test]
    async fn beget_txt_value_is_served_over_dns() {
        let (mock, client) = setup().await;
        // An MX record written by another writer, its priority as a string and its host
        // without the trailing dot, as the API holds them.
        mock.control().insert(
            "mail.example.org",
            "MX",
            "mx.example.net",
            json!("10"),
            Some(json!(600)),
        );
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = txt_round_trip(&mock, &client, &dns).await;
        assert_eq!(
            values(ask(dns.addr(), "mail.example.org", RecordType::MX).await),
            [rd(RecordType::MX, "10 mx.example.net.")]
        );
        // A domain the mock's name servers do not serve is not published.
        mock.control().insert_domain("example.net", false);
        mock.control()
            .insert_txt("_acme-challenge.example.net", "elsewhere", 300);
        link.settled().await;
        let published = ChangeSource::published(&mock);
        assert_eq!(published.zones, ["example.org"]);
        assert!(published.rrsets.iter().all(|c| c.zone == "example.org"));
        assert_eq!(link.skipped(), 0);
    }

    #[tokio::test]
    async fn beget_reset_returns_the_mock_to_its_seed() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        add(&client, "before-reset").await.unwrap();
        link.settled().await;
        assert!(!is_absent(&ask(dns.addr(), NAME, RecordType::TXT).await));

        mock.control().reset();
        link.settled().await;
        assert!(mock.control().txt_values(NAME).is_empty());
        let answer = ask(dns.addr(), NAME, RecordType::TXT).await;
        assert!(is_absent(&answer), "{answer:?}");
        assert!(mock.log().is_empty());

        add(&client, "after-reset").await.unwrap();
        assert_eq!(mock.control().txt_values(NAME), ["after-reset"]);
    }
}

// ---- What is not offered ------------------------------------------------------------------------

/// What Beget does not offer is `Unsupported` before any request (the client has no record-level
/// operations): the kept reading of TXT (with the part `TxtBoundariesKept` where the operation
/// itself is offered), `get_soa`, `update_soa`, and a write of the NS rrset at the zone apex (with
/// the part `ApexNs` where NS can be written, `UnsupportedRecordType` where it cannot).
#[tokio::test]
async fn beget_extras_not_offered_send_nothing() {
    use zonewright::{Operation, OperationPart, TxtBoundaries};
    let (mock, client) = setup().await;
    let caps = &zonewright::ProviderId::Beget.meta().capabilities;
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
