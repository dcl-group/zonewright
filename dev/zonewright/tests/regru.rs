//! Tests of the reg.ru client (`regru`) against its mock.
#![cfg(feature = "regru")]
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use secrecy::SecretString;
use serde_json::{Value, json};
use zonewright::providers::regru::{Regru, RegruConfig, RegruCredentials};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome,
    SkipReason, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::axum;
use zonewright_mock::axum::http::StatusCode;
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::echo::{EchoServer, Echoed, Render};
use zonewright_mock::regru::{RegruMock, Seed, parse_form};

use common::echo::{CANARY_KEY, CANARY_PASSWORD, LogCapture, REDACTED, assert_clean, dialects};
use common::live::Dns;
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The user name and the password of the standard seed.
const USER: &str = "zw-test-user";
const PASSWORD: &str = "test-only-password";

/// The owner name most tests write to.
const NAME: &str = "_acme-challenge.example.org";

/// The same name relative to the zone, as the API spells it.
const SUB: &str = "_acme-challenge";

/// Fault patterns of the mock's paths. Every call is a POST.
const NOP: &str = "/api/regru2/nop";
const ZONE_NOP: &str = "/api/regru2/zone/nop";
const READ: &str = "/api/regru2/zone/get_resource_records";
const ADD: &str = "/api/regru2/zone/add_txt";
const REMOVE: &str = "/api/regru2/zone/remove_record";

fn zone() -> DomainName {
    dn("example.org")
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// Settings pointed at `base_url`, without pacing.
fn settings(base_url: String) -> RegruConfig {
    let mut config = RegruConfig::new(USER.to_owned());
    config.base_url = base_url;
    config.min_request_interval_ms = 0;
    config
}

fn credentials(password: &str) -> RegruCredentials {
    RegruCredentials::new(SecretString::from(password.to_owned()))
}

fn client_with(mock: &RegruMock, password: &str, ctx: &Context) -> Regru {
    Regru::new(settings(mock.base_url()), credentials(password), ctx).unwrap()
}

async fn setup() -> (RegruMock, Regru) {
    let mock = RegruMock::start(Seed::standard()).await;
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

/// Number of write requests the mock received.
fn writes(mock: &RegruMock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), ADD) + log.count(Some("POST"), REMOVE)
}

/// The settings JSON of `from_json` for `mock`.
fn settings_json(mock: &RegruMock) -> String {
    json!({ "username": USER, "base_url": mock.base_url() }).to_string()
}

/// The form fields of a logged request.
fn form_of(request: &zonewright_mock::LoggedRequest) -> Vec<(String, String)> {
    parse_form(&request.body)
}

/// The parsed `input_data` of a logged request.
fn input_of(request: &zonewright_mock::LoggedRequest) -> Value {
    let form = form_of(request);
    let data = form
        .iter()
        .find(|(k, _)| k == "input_data")
        .map(|(_, v)| v.as_str())
        .expect("input_data");
    serde_json::from_str(data).unwrap()
}

/// A success answer for one domain, as the API words it.
fn domain_ok(extra: Value) -> String {
    let mut entry = json!({"dname": "example.org", "result": "success", "service_id": "1"});
    for (key, value) in extra.as_object().unwrap() {
        entry[key] = value.clone();
    }
    json!({"result": "success", "answer": {"domains": [entry]}}).to_string()
}

/// An answer with an error of the whole call.
fn top_error(code: &str, text: &str) -> String {
    json!({"result": "error", "error_code": code, "error_text": text}).to_string()
}

/// An answer with an error in the domain's entry.
fn domain_error(code: &str, text: &str) -> String {
    json!({"result": "success", "answer": {"domains": [
        {"dname": "example.org", "result": "error", "error_code": code, "error_text": text}
    ]}})
    .to_string()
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

assert_not_impl!(Regru: std::fmt::Display, serde::Serialize);
assert_not_impl!(RegruCredentials: std::fmt::Display, serde::Serialize);

/// What the echo's listing answers: no record, a record with a foreign value, or a record with
/// the value `AAA`.
#[derive(Clone, Copy)]
enum Existing {
    Nothing,
    Foreign,
    Ours,
}

/// How a JSON string is escaped in an echoed answer.
#[derive(Clone, Copy, Debug)]
enum Style {
    /// `serde_json`.
    Serde,
    /// PHP `json_encode` defaults: `/` as `\/`, non-ASCII as `\uXXXX`.
    Php,
    /// Go: `< > &` as `<`, `>`, `&`.
    Go,
    /// .NET: `" ' + & < >` and non-ASCII as uppercase `\uXXXX`.
    DotNet,
    /// Non-ASCII as lowercase `\uXXXX`, `/` as it is.
    Unicode,
    /// A JSON document in a JSON string: escaped twice.
    InJson,
}

/// The JSON string literal of `text` in `style`.
fn literal(text: &str, style: Style) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        let unit = match style {
            Style::Serde | Style::InJson => false,
            Style::Php | Style::Unicode => !c.is_ascii(),
            Style::Go => matches!(c, '<' | '>' | '&'),
            Style::DotNet => matches!(c, '"' | '\'' | '+' | '&' | '<' | '>') || !c.is_ascii(),
        };
        if unit {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                if matches!(style, Style::DotNet) {
                    out.push_str(&format!("\\u{u:04X}"));
                } else {
                    out.push_str(&format!("\\u{u:04x}"));
                }
            }
            continue;
        }
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '/' if matches!(style, Style::Php) => out.push_str("\\/"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    if matches!(style, Style::InJson) {
        // The whole literal is the content of another string.
        let inner = out;
        return literal(&inner, Style::Serde);
    }
    out
}

/// At which level of the answer an error is put.
#[derive(Clone, Copy, Debug)]
enum Level {
    /// `{"result":"error", ...}`.
    Top,
    /// An entry of `answer.domains`.
    Domain,
}

/// A renderer that answers with the error envelope of the API (HTTP 200) with the echoed request
/// in `error_text`, escaped as `style` says.
fn envelope(level: Level, code: &'static str, style: Style) -> Render {
    Arc::new(move |e: &Echoed| {
        let text = literal(&e.text, style);
        let body = match level {
            Level::Top => format!(
                r#"{{"result":"error","error_code":"{code}","error_text":{text},"error_params":{{"command_name":{text}}}}}"#
            ),
            Level::Domain => format!(
                r#"{{"result":"success","answer":{{"domains":[{{"dname":"example.org","result":"error","error_code":"{code}","error_text":{text}}}]}}}}"#
            ),
        };
        (StatusCode::OK, [("content-type", "text/plain")], body).into_response()
    })
}

/// A renderer that answers `nop`, `zone/nop` and the listing like the API and every other request
/// with `errors`.
fn reads_then(errors: Render, existing: Existing) -> Render {
    Arc::new(move |e: &Echoed| {
        let body = if e.path.ends_with("/zone/get_resource_records") {
            let rrs = match existing {
                Existing::Nothing => json!([]),
                Existing::Foreign => {
                    json!([{"subname": SUB, "rectype": "TXT", "content": "foreign"}])
                }
                Existing::Ours => json!([{"subname": SUB, "rectype": "TXT", "content": "AAA"}]),
            };
            domain_ok(json!({ "rrs": rrs }))
        } else if e.path.ends_with("/zone/nop") {
            domain_ok(json!({}))
        } else if e.path.ends_with("/nop") {
            json!({"result": "success", "answer": {"login": "u", "user_id": "1"}}).to_string()
        } else {
            return errors(e);
        };
        (
            StatusCode::OK,
            axum::Json(serde_json::from_str::<Value>(&body).unwrap()),
        )
            .into_response()
    })
}

/// The canary credentials: the user name is a setting here but is sent in the same form, and the
/// password has a newline and non-ASCII letters. Built on the test's shared context, so that it
/// reuses the pooled connection to the echo.
fn echo_client(echo: &EchoServer, ctx: &Context) -> Regru {
    let mut config = RegruConfig::new(CANARY_KEY.to_owned());
    config.base_url = echo.url("/api/regru2");
    config.min_request_interval_ms = 0;
    Regru::new(config, credentials(CANARY_PASSWORD), ctx).unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Write {
    Add,
    Remove,
}

/// `check` and a write against an echo that quotes every request back: no canary in any error,
/// `ZoneCheck::detail` or `Debug`, and the write's error shows the redaction.
async fn echo_round(label: &str, client: &Regru, write: Write) {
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
        Write::Add => add(client, "AAA").await.map(|o| format!("{o:?}")),
        Write::Remove => remove(client, "AAA").await.map(|o| format!("{o:?}")),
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

/// Which escape styles an envelope is rendered in for a dialect: the one the dialect names, and
/// for the others the two that matter most (plain and PHP, where `/` is `\/` and non-ASCII is
/// `\uXXXX`).
fn styles(name: &str) -> Vec<Style> {
    match name {
        "json_ascii" | "json_ascii_with_notice" => vec![Style::Php],
        "json_go" => vec![Style::Go],
        "json_dotnet" => vec![Style::DotNet],
        "json_unicode" => vec![Style::Unicode],
        "json_in_json" => vec![Style::InJson],
        _ => vec![Style::Serde, Style::Php],
    }
}

/// `check` and the writes against an echo, for every dialect. Five kinds of request reach it: the
/// credentials call, the zone call, the listing, the add and the remove; and errors come in two
/// forms: an HTTP status with the dialect's body, and the API's own envelope, which answers
/// `200` with the error in the JSON body.
#[tokio::test]
async fn regru_secret_echo() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    for dialect in dialects() {
        // Everything is the echo: the credentials call is the first request. A 5xx is left out
        // here, as reads are retried with real back-off sleeps; the write rounds cover it.
        for status in [400, 401] {
            let label = format!("{} {:?} {status} nop", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status));
            let client = echo_client(&echo, &ctx);
            echo_round(&label, &client, Write::Add).await;
            assert!(echo.log().count(Some("POST"), NOP) > 0, "{label}");
            assert!(echo.log().count(Some("POST"), READ) > 0, "{label}");
        }
        // The credentials call is answered; the zone call is the echo.
        for status in [400, 401, 403] {
            let label = format!("{} {:?} {status} zone/nop", dialect.name, dialect.spelling);
            echo.reset(
                dialect
                    .echo(status)
                    .render_under("/api/regru2/zone", dialect.render.clone())
                    .render_under(
                        "/api/regru2/nop",
                        reads_then(dialect.render.clone(), Existing::Nothing),
                    ),
            );
            let client = echo_client(&echo, &ctx);
            // A refusal of the zone call is an error or, as the provider's reason for a zone it
            // will not manage, the detail of the zone's entry; either way it is clean.
            let text = match client.check(&[zone()]).await {
                Ok(report) => {
                    let detail = report.zones[0].detail.as_ref().expect("the reason");
                    assert!(detail.as_str().contains(REDACTED), "{label}: {detail}");
                    format!("{detail} | {client:?}")
                }
                Err(e) => format!("{e} | {e:?} | {client:?}"),
            };
            assert_clean(&label, &text, &[CANARY_PASSWORD, CANARY_KEY]);
            assert!(
                echo.log().count(Some("POST"), ZONE_NOP) > 0,
                "{label}: the zone call did not reach the echo"
            );
        }
        // The listing answers normally, so the write itself reaches the echo: an add (with and
        // without a foreign record at the name) and a remove.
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
                [400, 401, 403, 422, 500].as_slice(),
            ),
        ] {
            for &status in statuses {
                let label = format!("{} {:?} {status} {write:?}", dialect.name, dialect.spelling);
                echo.reset(
                    dialect
                        .echo(status)
                        .render(reads_then(dialect.render.clone(), existing)),
                );
                let client = echo_client(&echo, &ctx);
                echo_round(&label, &client, write).await;
                let path = match write {
                    Write::Add => ADD,
                    Write::Remove => REMOVE,
                };
                assert!(
                    echo.log().count(Some("POST"), path) >= 1,
                    "{label}: the write did not reach the echo"
                );
            }
        }
        // The API's own error form: `200` with the error in the JSON body, in the dialect's
        // escape style, at both levels of the answer.
        for style in styles(dialect.name) {
            for (level, code) in [
                (Level::Top, "ECHO_ERROR"),
                (Level::Top, "PASSWORD_AUTH_FAILED"),
                (Level::Top, "ACCESS_DENIED_FROM_IP"),
            ] {
                let label = format!(
                    "{} {:?} {style:?} {level:?} {code}",
                    dialect.name, dialect.spelling
                );
                echo.reset(dialect.echo(200).render(envelope(level, code, style)));
                let client = echo_client(&echo, &ctx);
                echo_round(&label, &client, Write::Add).await;
            }
            for (code, write, existing) in [
                ("ECHO_ERROR", Write::Add, Existing::Nothing),
                (
                    "TEXT_CONTAINS_INVALID_CHARACTERS",
                    Write::Add,
                    Existing::Foreign,
                ),
                ("DOMAIN_PROTECTION", Write::Add, Existing::Nothing),
                ("ECHO_ERROR", Write::Remove, Existing::Ours),
            ] {
                let label = format!(
                    "{} {:?} {style:?} domain {code} {write:?}",
                    dialect.name, dialect.spelling
                );
                echo.reset(
                    dialect
                        .echo(200)
                        .render(reads_then(envelope(Level::Domain, code, style), existing)),
                );
                let client = echo_client(&echo, &ctx);
                echo_round(&label, &client, write).await;
                let path = match write {
                    Write::Add => ADD,
                    Write::Remove => REMOVE,
                };
                assert!(
                    echo.log().count(Some("POST"), path) >= 1,
                    "{label}: the write did not reach the echo"
                );
            }
        }
        // A 200 answer in the dialect's own body, which is not the API's envelope at all.
        let label = format!("{} {:?} 200 body", dialect.name, dialect.spelling);
        echo.reset(
            dialect
                .echo(200)
                .render(reads_then(dialect.render.clone(), Existing::Nothing)),
        );
        let client = echo_client(&echo, &ctx);
        echo_round(&label, &client, Write::Add).await;
    }
}

/// A `TRACE` capture over a success, a 401, a 500, an envelope error and a wrong password: the
/// transport's events are there, and no canary is.
#[tokio::test(flavor = "current_thread")]
async fn regru_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.username = CANARY_KEY.into();
    seed.password = CANARY_PASSWORD.into();
    let mock = RegruMock::start(seed).await;
    let mut config = settings(mock.base_url());
    config.username = CANARY_KEY.into();
    let client = Regru::new(config.clone(), credentials(CANARY_PASSWORD), &context()).unwrap();
    let mut texts = Vec::new();

    add(&client, "AAA").await.unwrap();
    remove(&client, "AAA").await.unwrap();

    mock.faults()
        .push(Fault::on("POST", READ).always().status(401));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?}"));
    mock.faults().clear();

    mock.faults().push(Fault::on("POST", ADD).status(500));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    mock.faults().push(Fault::on("POST", ADD).respond(
        200,
        top_error("ECHO_ERROR", &format!("{CANARY_PASSWORD} {CANARY_KEY}")),
    ));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    let mut wrong_config = settings(mock.base_url());
    wrong_config.username = CANARY_KEY.into();
    let wrong = Regru::new(wrong_config, credentials("other-pW9x"), &context()).unwrap();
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
            "regru logs and errors",
            text,
            &[CANARY_PASSWORD, CANARY_KEY, "other-pW9x"],
        );
    }
    // The credentials travel in the body: never in a URL.
    for request in mock.log().entries() {
        assert!(request.query.is_none(), "{request:?}");
        assert!(!request.path.contains("canary") && !request.path.contains("Canary"));
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request: another zone, a name that merely ends
/// with the zone's text, the zone's text inside another name, and a sibling zone.
#[tokio::test]
async fn regru_name_outside_zone_sends_nothing() {
    let (mock, client) = setup().await;
    let value = txt("AAA");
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

/// A value the client does not send (a quote at both ends and a space at either end, which the
/// API strips; a tab and a line feed, which it drops; text outside ASCII and a control character
/// that was not tried; an empty value) and any TTL (the API cannot set one) are refused before any
/// request; a value the client sends but the provider refuses is `InvalidInput` with the
/// provider's code, writes nothing, and is not `maybe_applied`.
#[tokio::test]
async fn regru_invalid_input_sends_nothing() {
    let (mock, client) = setup().await;
    for value in [
        "\"quoted\"",
        "lf\ninside",
        "c\u{3}three",
        "\"",
        "юникод",
        "tab\tinside",
        " leading",
        "trailing ",
        "",
        // A control character at either end, or only one: each was seen only inside a text.
        "\r",
        "abc\r",
        "\u{1}abc",
    ] {
        let e = add(&client, value).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value}: {e:?}");
        let e = remove(&client, value).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value}: {e:?}");
    }
    for ttl in [30, 60, 3600] {
        let e = client
            .add_txt_value(
                &zone(),
                &name(),
                &txt("AAA"),
                Some(RrsetTtl::from_secs(ttl).unwrap()),
            )
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{ttl}: {e:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());

    // The limit on the length is the provider's (the mock's is invented): the value is sent, and
    // the refusal is the answer.
    let e = add(&client, &"x".repeat(3000)).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("TEXT_TOOLONG"));
    assert!(!e.maybe_applied(), "{e:?}");
    assert!(mock.control().records().is_empty());
    assert_eq!(mock.log().count(Some("POST"), ADD), 1);
}

/// Foreign TXT content with a backslash and a double quote at both ends is not decoded twice: a
/// zone file reads `"a\\b"` as `a\b`, and decoding the backslashes and then reading the result as
/// presentation format would give `ab`. Such content was not observed, so it is a foreign value
/// that never equals ours: an add of `ab` creates its own record, a removal of `ab` removes only
/// that record, and the record level carries the content as non-canonical data.
#[tokio::test]
async fn regru_quoted_foreign_text_with_a_backslash_is_not_decoded_twice() {
    let (mock, client) = setup().await;
    mock.control()
        .add_record("example.org", SUB, "TXT", "\"a\\\\b\"");
    let read = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records().len(), 1);
    assert!(!read.records()[0].is_canonical(), "{read:?}");
    assert_eq!(read.records()[0].as_str(), "\"a\\\\b\"");
    assert_eq!(add(&client, "ab").await.unwrap(), AddOutcome::Appended);
    assert_eq!(mock.control().txt("example.org", SUB), ["\"a\\\\b\"", "ab"]);
    assert_eq!(remove(&client, "ab").await.unwrap(), RemoveOutcome::Removed);
    assert_eq!(
        remove(&client, "ab").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(mock.control().txt("example.org", SUB), ["\"a\\\\b\""]);
    let removed: Vec<String> = mock
        .log()
        .matching(Some("POST"), REMOVE)
        .iter()
        .map(|request| input_of(request)["content"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(removed, ["ab"]);
}

/// A TXT value with a double quote at one end only is written as it is and reads back as the
/// same value, at both levels: the live API stored and served `"open quote` and `close quote"`
/// as written (probe of 2026-12-07).
#[tokio::test]
async fn regru_quote_at_one_end_is_written_as_it_is() {
    let (mock, client) = setup().await;
    assert_eq!(add(&client, "\"open").await.unwrap(), AddOutcome::Created);
    assert_eq!(add(&client, "close\"").await.unwrap(), AddOutcome::Appended);
    assert_eq!(
        add(&client, "\"open").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        mock.control().txt("example.org", SUB),
        ["\"open", "close\""]
    );
    let read = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert!(
        read.records().iter().all(RecordData::is_canonical),
        "{read:?}"
    );
    assert!(read.contains(&txt("\"open").to_data().unwrap()), "{read:?}");
    assert!(
        read.contains(&txt("close\"").to_data().unwrap()),
        "{read:?}"
    );
    assert_eq!(
        remove(&client, "\"open").await.unwrap(),
        RemoveOutcome::Removed
    );
    let owner = "q.example.org";
    let set = RrSet::new(
        dn(owner),
        RecordType::TXT,
        None,
        [txt("\"q open").to_data().unwrap()],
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
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(mock.control().txt("example.org", "q"), ["\"q open"]);
}

/// An add whose answer is lost after the API applied it (a timeout or a dropped connection, as
/// a `zone/add_cname` of the live API on 2026-12-07) is reported as done once a read of the zone
/// finds the record, at both levels; an add whose answer is lost and whose record is not listed
/// stays an error with `maybe_applied`.
#[tokio::test]
async fn regru_add_whose_answer_is_lost_is_settled_by_a_read() {
    let (mock, client) = setup().await;
    let control = mock.control().clone();
    mock.faults().push(
        Fault::on("POST", ADD)
            .run(move || control.add_record("example.org", SUB, "TXT", "applied"))
            .drop_connection(),
    );
    assert_eq!(add(&client, "applied").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.control().txt("example.org", SUB), ["applied"]);

    let control = mock.control().clone();
    mock.faults().push(
        Fault::on("POST", "/api/regru2/zone/add_cname")
            .run(move || control.add_record("example.org", "alias", "CNAME", "target.example.net."))
            .drop_connection(),
    );
    let alias = rr(
        "alias.example.org",
        RecordType::CNAME,
        &["target.example.net."],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &alias, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );

    // Lost and not applied: the error stands.
    mock.faults().push(Fault::on("POST", ADD).drop_connection());
    let e = add(&client, "lost").await.unwrap_err();
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(mock.control().txt("example.org", SUB), ["applied"]);
}

/// An add the API answers with an error code in the domain's entry stored nothing (observed for
/// every such code on 2026-12-06 and 2026-12-07): the error is not `maybe_applied`, although the
/// answer has the status 200. An answer that says the outcome is unknown (`INTERNAL_ERROR`) is.
/// An SRV record at a name without service and protocol labels, which the API refuses with
/// `SERVICE_INVALID`, is refused after the read and before any write.
#[tokio::test]
async fn regru_refused_write_is_not_maybe_applied() {
    let (mock, client) = setup().await;
    let srv = rr(
        "_sip._tcp.example.org",
        RecordType::SRV,
        &["10 20 5060 sip.example.net."],
    );
    mock.faults()
        .push(Fault::on("POST", "/api/regru2/zone/add_srv").respond(
            200,
            domain_error(
                "SERVICE_INVALID",
                "Service not found or have incorrect data",
            ),
        ));
    let e = client
        .set_rrset(&zone(), &srv, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(
        e.provider_code().map(|c| c.as_str()),
        Some("SERVICE_INVALID")
    );
    assert!(!e.maybe_applied(), "{e:?}");

    mock.faults().push(
        Fault::on("POST", "/api/regru2/zone/add_srv")
            .respond(200, domain_error("INTERNAL_ERROR", "internal error")),
    );
    let e = client
        .set_rrset(&zone(), &srv, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");

    // The client refuses such a name before any write (the mock refuses it as the API did).
    let writes = record_writes(&mock);
    let plain = rr(
        "srv-plain.example.org",
        RecordType::SRV,
        &["10 0 443 sip.example.net."],
    );
    let e = client
        .set_rrset(&zone(), &plain, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(!e.maybe_applied());
    assert_eq!(record_writes(&mock), writes);
    // A delete there is not refused: a record another writer put there can be removed.
    assert_eq!(
        client
            .delete_rrset(
                &zone(),
                &dn("srv-plain.example.org"),
                RecordType::SRV,
                Expect::Any
            )
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
}

/// Design item 30. The texts `zone/add_txt` was observed to accept on 2026-12-06 are added as
/// they are, read back as the same values and removed: a DNS-01 value with `-` and `_`, a text
/// with spaces, an SPF text, a semicolon, a text with a double quote inside (stored and served as
/// written) and a text of 300 characters. The capabilities no longer say that only plain values
/// are taken.
#[tokio::test]
async fn regru_txt_values_beyond_the_documented_alphabet() {
    let (mock, client) = setup().await;
    assert!(!ProviderId::Regru.meta().capabilities.txt_plain_only);
    let long = "a".repeat(300);
    let values = [
        "abc-def_ghi",
        "wJalrXUtnFEMI_K7MDENG-bPxRfiCYEXAMPLEKEYab01",
        "two words",
        "v=spf1 include:_spf.example.net ~all",
        "semi;colon",
        "quo\"te",
        long.as_str(),
    ];
    for (n, value) in values.iter().enumerate() {
        let expected = if n == 0 {
            AddOutcome::Created
        } else {
            AddOutcome::Appended
        };
        assert_eq!(add(&client, value).await.unwrap(), expected, "{value}");
        assert_eq!(
            add(&client, value).await.unwrap(),
            AddOutcome::AlreadyPresent,
            "{value}"
        );
    }
    // The API holds each text as it was written.
    assert_eq!(mock.control().txt("example.org", SUB), values);
    let set = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    let mut read: Vec<Txt> = set
        .records()
        .iter()
        .map(|d| Txt::from_data(d).unwrap())
        .collect();
    let mut wanted: Vec<Txt> = values.iter().map(|v| txt(v)).collect();
    read.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    wanted.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    assert_eq!(read, wanted);
    for value in values {
        remove(&client, value).await.unwrap();
    }
    assert!(mock.control().records().is_empty());
    // Every removal named the whole text.
    let removed: Vec<String> = mock
        .log()
        .matching(Some("POST"), REMOVE)
        .iter()
        .map(|request| input_of(request)["content"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(removed, values);

    // The record level takes the same values, a quote inside one included.
    let spf = rr(
        "example.org",
        RecordType::TXT,
        &[
            "\"v=spf1 include:_spf.example.net ~all\"",
            "\"abc-def_ghi\"",
            "\"say \\\"hi\\\" twice\"",
        ],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &spf, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &zone(), RecordType::TXT)
            .await
            .unwrap(),
        Some(spf)
    );
    assert_eq!(
        stored(&mock, "@", "TXT"),
        [
            "abc-def_ghi",
            "say \"hi\" twice",
            "v=spf1 include:_spf.example.net ~all"
        ]
    );
    // A foreign text with a backslash is read as the name servers serve it: `\s` as `s` (observed
    // on 2026-12-06 and 2026-12-07). One with a backslash before a digit, which was not observed,
    // is not read as a value: non-canonical data at the record level, and at the TXT value level a
    // foreign value that is never ours and never removed.
    mock.control()
        .add_record("example.org", "odd", "TXT", "quo\"te");
    mock.control()
        .add_record("example.org", "odd", "TXT", "back\\slash");
    mock.control()
        .add_record("example.org", "odd", "TXT", "back\\1slash");
    let odd = client
        .get_rrset(&zone(), &dn("odd.example.org"), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    let mut read: Vec<(String, bool)> = odd
        .records()
        .iter()
        .map(|d| (d.as_str().to_owned(), d.is_canonical()))
        .collect();
    read.sort();
    assert_eq!(
        read,
        [
            ("\"backslash\"".to_owned(), true),
            ("\"quo\\\"te\"".to_owned(), true),
            ("back\\1slash".to_owned(), false)
        ]
    );
    let odd_name = dn("odd.example.org");
    assert_eq!(
        client
            .add_txt_value(&zone(), &odd_name, &txt("back1slash"), None)
            .await
            .unwrap(),
        AddOutcome::Appended
    );
    assert_eq!(
        client
            .remove_txt_value(&zone(), &odd_name, &txt("back1slash"))
            .await
            .unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(
        mock.control().txt("example.org", "odd"),
        ["quo\"te", "back\\slash", "back\\1slash"]
    );
    // A value with a backslash goes out with the backslash doubled and reads back as itself.
    assert_eq!(
        client
            .add_txt_value(&zone(), &odd_name, &txt("two\\back"), None)
            .await
            .unwrap(),
        AddOutcome::Appended
    );
    assert!(
        mock.control()
            .txt("example.org", "odd")
            .contains(&"two\\\\back".to_owned())
    );
    assert_eq!(
        client
            .remove_txt_value(&zone(), &odd_name, &txt("two\\back"))
            .await
            .unwrap(),
        RemoveOutcome::Removed
    );
    // The client does not send a text outside ASCII; the API's refusal of one, as it was
    // observed, is `InvalidInput` with the provider's code.
    mock.faults().push(Fault::on("POST", ADD).respond(
        200,
        domain_error(
            "TEXT_CONTAINS_INVALID_CHARACTERS",
            "Text contains invalid characters",
        ),
    ));
    let e = add(&client, "refused").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(
        e.provider_code().map(|c| c.as_str()),
        Some("TEXT_CONTAINS_INVALID_CHARACTERS")
    );
}

/// A text the API does not store. Observed on 2026-12-06: an add of a text that equals a held
/// text when the case of letters is ignored is answered `success` and stores nothing. The client
/// reads the zone after the add and reports `Rejected`, never `Created` or `Appended`; the held
/// value stays, and once it is removed the other one can be added.
#[tokio::test]
async fn regru_case_twin_is_not_reported_as_added() {
    let (mock, client) = setup().await;
    assert_eq!(
        add(&client, "zwprobeab").await.unwrap(),
        AddOutcome::Created
    );
    assert_eq!(
        add(&client, "zwprobeabcd").await.unwrap(),
        AddOutcome::Appended
    );
    let e = add(&client, "ZWPROBEAB").await.unwrap_err();
    assert!(matches!(e, Error::Rejected { .. }), "{e:?}");
    assert!(format!("{e}").contains("case of letters"), "{e}");
    assert!(!e.is_retryable());
    // The add was sent and answered `success`; nothing was stored.
    assert_eq!(mock.log().count(Some("POST"), ADD), 3);
    assert_eq!(
        mock.control().txt("example.org", SUB),
        ["zwprobeab", "zwprobeabcd"]
    );
    // The twin is not ours to remove, and is not mistaken for the value.
    assert_eq!(
        remove(&client, "ZWPROBEAB").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(
        remove(&client, "zwprobeab").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(
        add(&client, "ZWPROBEAB").await.unwrap(),
        AddOutcome::Appended
    );
    assert_eq!(
        mock.control().txt("example.org", SUB),
        ["zwprobeabcd", "ZWPROBEAB"]
    );

    // A `success` for an add that stored nothing, without a twin to explain it, is `Protocol`.
    mock.faults()
        .push(Fault::on("POST", ADD).respond(200, domain_ok(json!({}))));
    let e = add(&client, "lost").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(e.maybe_applied());
    assert_eq!(add(&client, "lost").await.unwrap(), AddOutcome::Appended);

    // The record level refuses the same before any write: a set with two texts that differ only
    // in case, a text next to its twin, and a replacement of a text by its twin.
    let writes_before = record_writes(&mock);
    let records_before = mock.control().records();
    let owner = "twin.example.org";
    let both = rr(owner, RecordType::TXT, &["\"abc\"", "\"ABC\""]);
    let e = client
        .set_rrset(&zone(), &both, Expect::Any)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Rejected { .. }), "{e:?}");
    assert!(!e.maybe_applied());
    mock.control()
        .add_record("example.org", "twin", "TXT", "abc");
    for texts in [&["\"abc\"", "\"Abc\""][..], &["\"ABC\""][..]] {
        let e = client
            .set_rrset(&zone(), &rr(owner, RecordType::TXT, texts), Expect::Any)
            .await
            .unwrap_err();
        assert!(matches!(e, Error::Rejected { .. }), "{texts:?}: {e:?}");
        assert!(!e.maybe_applied());
    }
    assert_eq!(record_writes(&mock), writes_before);
    assert_eq!(mock.control().txt("example.org", "twin"), ["abc"]);
    assert_eq!(mock.control().records().len(), records_before.len() + 1);
    // Deleting the set first makes room for the twin.
    client
        .delete_rrset(&zone(), &dn(owner), RecordType::TXT, Expect::Any)
        .await
        .unwrap();
    assert_eq!(
        client
            .set_rrset(
                &zone(),
                &rr(owner, RecordType::TXT, &["\"ABC\""]),
                Expect::Absent
            )
            .await
            .unwrap(),
        SetOutcome::Created
    );
    assert_eq!(mock.control().txt("example.org", "twin"), ["ABC"]);
}

/// Design item 43. Observed on 2026-12-06: a removal by content removes the record with exactly
/// that content and leaves one whose content only begins with it; a removal that matches nothing
/// is answered `RR_NOT_FOUND`. A value that another writer removed between the read and the
/// removal is gone all the same, so the answer "nothing found" is not an error.
#[tokio::test]
async fn regru_removal_matches_the_exact_content() {
    let (mock, client) = setup().await;
    add(&client, "zwprobeab").await.unwrap();
    add(&client, "zwprobeabcd").await.unwrap();
    assert_eq!(
        remove(&client, "zwprobeab").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(mock.control().txt("example.org", SUB), ["zwprobeabcd"]);
    // The longer one does not take the shorter with it either.
    add(&client, "zwprobeab").await.unwrap();
    assert_eq!(
        remove(&client, "zwprobeabcd").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(mock.control().txt("example.org", SUB), ["zwprobeab"]);

    // Another writer removes the value after the read: the API finds nothing to remove
    // (`RR_NOT_FOUND`, the mock's own answer), the read after the removal shows the value gone,
    // and that is the outcome asked for.
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", REMOVE).run(move || {
        hook.remove_records("example.org", SUB, "TXT");
    }));
    assert_eq!(
        remove(&client, "zwprobeab").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().records().is_empty());
    assert_eq!(mock.log().count(Some("POST"), REMOVE), 3);

    // "Nothing found" while the record is still listed is not a removal.
    add(&client, "kept").await.unwrap();
    mock.faults().push(Fault::on("POST", REMOVE).respond(
        200,
        domain_error("RR_NOT_FOUND", "12345|_acme-challenge|TXT||kept"),
    ));
    let e = remove(&client, "kept").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(mock.control().txt("example.org", SUB), ["kept"]);
    assert_eq!(
        remove(&client, "kept").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
}

/// `Created`, `Appended` for a second value (the apex and the wildcard of one certificate share
/// a name), then `AlreadyPresent` without a write.
#[tokio::test]
async fn regru_add_is_idempotent() {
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
    assert_eq!(mock.control().txt("example.org", SUB), ["AAA", "BBB"]);
}

/// Removing an absent value next to foreign ones writes nothing; adding and removing our value
/// leaves the foreign records as they were. A single foreign value is never a reason to delete
/// anything.
#[tokio::test]
async fn regru_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_record("example.org", SUB, "TXT", "foreign1");
    control.add_record("example.org", SUB, "TXT", "foreign2");
    let original = control.records();

    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 0);
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    assert_eq!(
        control.txt("example.org", SUB),
        ["foreign1", "foreign2", "ours"]
    );
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.records(), original);
    // Only our value was named by the request: with no content the API would remove every TXT
    // record at the name.
    let removes = mock.log().matching(Some("POST"), REMOVE);
    assert_eq!(removes.len(), 1);
    let input = input_of(&removes[0]);
    assert_eq!(input["content"], "ours");
    assert_eq!(input["record_type"], "TXT");

    // A single foreign value: nothing is deleted.
    let other = "_acme-challenge.www.example.org";
    control.add_record("example.org", "_acme-challenge.www", "TXT", "foreign");
    let before = writes(&mock);
    assert_eq!(
        client
            .remove_txt_value(&zone(), &dn(other), &txt("ours"))
            .await
            .unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), before);
    assert_eq!(
        control.txt("example.org", "_acme-challenge.www"),
        ["foreign"]
    );
}

/// Records of other types at the same name and TXT records at other names are not touched and
/// are not mistaken for ours, even when they hold the same content.
#[tokio::test]
async fn regru_other_types_at_the_name_are_untouched() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_record("example.org", SUB, "A", "192.0.2.1");
    control.add_record("example.org", SUB, "CNAME", "AAA");
    control.add_record("example.org", "other", "TXT", "AAA");
    control.add_record("example.org", "_acme-challenge.www", "TXT", "AAA");
    control.add_record("example.org", "@", "TXT", "AAA");
    let original = control.records();
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(control.records(), original);
    // The removal named the type.
    let removes = mock.log().matching(Some("POST"), REMOVE);
    assert_eq!(input_of(&removes[0])["record_type"], "TXT");
    assert_eq!(input_of(&removes[0])["subdomain"], SUB);
}

#[tokio::test]
async fn regru_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().records().is_empty());
    assert_eq!(mock.log().count(Some("POST"), REMOVE), 1);
}

#[tokio::test]
async fn regru_remove_is_idempotent() {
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

/// A duplicate of the value (made by a writer outside the process) is one value: the removal
/// names its content once, the API removes every record with it, and nothing else goes.
#[tokio::test]
async fn regru_remove_deletes_every_copy_of_the_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_record("example.org", SUB, "TXT", "AAA");
    control.add_record("example.org", SUB, "TXT", "foreign");
    control.add_record("example.org", SUB, "TXT", "AAA");
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.txt("example.org", SUB), ["foreign"]);
}

/// The value in two spellings, one record quoted and one plain (made by writers outside the
/// process): each record is removed by its own content, the confirming read after the first
/// removal does not mistake the other spelling for a failed removal, and the foreign record
/// stays.
#[tokio::test]
async fn regru_remove_handles_every_spelling_of_the_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_record("example.org", SUB, "TXT", "\"AAA\"");
    control.add_record("example.org", SUB, "TXT", "foreign");
    control.add_record("example.org", SUB, "TXT", "AAA");
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.txt("example.org", SUB), ["foreign"]);
    let contents: Vec<String> = mock
        .log()
        .matching(Some("POST"), REMOVE)
        .iter()
        .map(|request| input_of(request)["content"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(contents, ["\"AAA\"", "AAA"]);
}

/// Contents with characters the form encoding, the JSON of `input_data` or a careless parser
/// could cut (`&`, `=`, `;`, `+`, `%`, `#`) reach the API intact: the removal names exactly the
/// content the listing returned, so it can never turn into a removal without a content or with a
/// shorter one. Records whose content is a prefix of ours stay.
#[tokio::test]
async fn regru_remove_sends_the_content_intact() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let value = "a&b=c;d+e%26f#g";
    control.add_record("example.org", SUB, "TXT", value);
    control.add_record("example.org", SUB, "TXT", "a");
    control.add_record("example.org", SUB, "TXT", "a&b");
    assert_eq!(
        remove(&client, value).await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.txt("example.org", SUB), ["a", "a&b"]);
    let removes = mock.log().matching(Some("POST"), REMOVE);
    assert_eq!(removes.len(), 1);
    assert_eq!(input_of(&removes[0])["content"], value);
}

/// Two clients sharing a `Context` add to one name at once, the first write delayed: the second
/// waits for the lock and sees the first one's record. Without the name lock both would read "no
/// record" and both report `Created`.
#[tokio::test]
async fn regru_concurrent_adds_are_serialized() {
    let mock = RegruMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, PASSWORD, &ctx);
    let b = client_with(&mock, PASSWORD, &ctx);
    mock.faults()
        .push(Fault::on("POST", ADD).delay(Duration::from_millis(300)));
    let (zone, name, aaa, bbb) = (zone(), name(), txt("AAA"), txt("BBB"));
    let (ra, rb) = tokio::join!(
        a.add_txt_value(&zone, &name, &aaa, None),
        b.add_txt_value(&zone, &name, &bbb, None),
    );
    let mut outcomes = [ra.unwrap(), rb.unwrap()];
    outcomes.sort_by_key(|o| format!("{o:?}"));
    assert_eq!(outcomes, [AddOutcome::Appended, AddOutcome::Created]);
    let mut values = mock.control().txt("example.org", SUB);
    values.sort();
    assert_eq!(values, ["AAA", "BBB"]);
}

/// A foreign value added between the read and the write is not lost: the add names only our
/// value.
#[tokio::test]
async fn regru_foreign_value_added_between_read_and_write_survives() {
    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", ADD).run(move || {
        hook.add_record("example.org", SUB, "TXT", "foreign");
    }));
    add(&client, "ours").await.unwrap();
    let mut values = mock.control().txt("example.org", SUB);
    values.sort();
    assert_eq!(values, ["foreign", "ours"]);
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(mock.control().txt("example.org", SUB), ["foreign"]);

    // The same for the removal: a foreign value added between the read and the remove call stays.
    add(&client, "ours").await.unwrap();
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", REMOVE).run(move || {
        hook.add_record("example.org", SUB, "TXT", "foreign2");
    }));
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    let mut values = mock.control().txt("example.org", SUB);
    values.sort();
    assert_eq!(values, ["foreign", "foreign2"]);
}

/// A removal the API answered `success` but did not apply is not reported as done: the client
/// reads the zone again and the value is still there.
#[tokio::test]
async fn regru_remove_unconfirmed_is_detected() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    mock.faults()
        .push(Fault::on("POST", REMOVE).respond(200, domain_ok(json!({}))));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(mock.control().txt("example.org", SUB), ["AAA"]);
    // The repeat works.
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );

    // A record that cannot be removed by the content the API returned (here: the content comes
    // back quoted and the removal does not match it) is detected the same way.
    mock.control().add_record("example.org", SUB, "TXT", "BBB");
    mock.control().set_quoted(true);
    assert_eq!(
        add(&client, "BBB").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    let e = remove(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(mock.control().txt("example.org", SUB), ["BBB"]);
}

/// The zone listing is not offered: `Unsupported`, and nothing is sent.
#[tokio::test]
async fn regru_unsupported_operations_send_nothing() {
    let (mock, client) = setup().await;
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
    assert!(mock.log().is_empty());
}

/// Retry behavior: an add and a remove are sent once whatever happens (a 502, a 429, a 401 and
/// the API's own transient and rate-limit errors are the operation's error, and the repeat starts
/// with a read); a repeated add could add a second copy of the value.
#[tokio::test]
async fn regru_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let adds = || mock.log().count(Some("POST"), ADD);
    let removes = || mock.log().count(Some("POST"), REMOVE);

    mock.faults().push(Fault::on("POST", ADD).status(502));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(adds(), 1);
    assert!(mock.control().records().is_empty());

    mock.faults().push(Fault::on("POST", ADD).rate_limited("1"));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(adds(), 2);

    mock.faults().push(Fault::on("POST", ADD).status(401));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert_eq!(adds(), 3);

    // The API's own errors, in a 200 answer, are not repeated either.
    for (n, (body, kind)) in [
        (
            top_error("SERVICE_UNAVAILABLE", "later"),
            ErrorKind::Transient,
        ),
        (top_error("INTERNAL_ERROR", "oops"), ErrorKind::Transient),
        (
            top_error("IP_EXCEEDED_ALLOWED_CONNECTION_RATE", "slow down"),
            ErrorKind::RateLimited,
        ),
        (
            domain_error("ACCOUNT_EXCEEDED_ALLOWED_CONNECTION_RATE", "slow down"),
            ErrorKind::RateLimited,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        mock.faults()
            .push(Fault::on("POST", ADD).respond(200, body));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        // A rate refusal says which limit was reached: the address's or the account's.
        if kind == ErrorKind::RateLimited {
            let code = e.provider_code().map(|code| code.as_str().to_owned());
            assert!(
                matches!(
                    code.as_deref(),
                    Some(
                        "IP_EXCEEDED_ALLOWED_CONNECTION_RATE"
                            | "ACCOUNT_EXCEEDED_ALLOWED_CONNECTION_RATE"
                    )
                ),
                "{e:?}"
            );
        }
        assert_eq!(adds(), 4 + n);
    }
    assert!(mock.control().records().is_empty());

    // The add is answered 502 but was applied: the read after the lost answer finds the value,
    // so the add is done without a second request, and a repeat finds the value instead of
    // adding a second copy.
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("POST", ADD)
            .run(move || hook.add_record("example.org", SUB, "TXT", "AAA"))
            .status(502),
    );
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(adds(), 8);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(adds(), 8);
    assert_eq!(mock.control().txt("example.org", SUB), ["AAA"]);

    // The same for the remove.
    mock.faults().push(Fault::on("POST", REMOVE).status(502));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(removes(), 1);
    mock.faults()
        .push(Fault::on("POST", REMOVE).rate_limited("1"));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(removes(), 2);
    mock.faults().push(Fault::on("POST", REMOVE).status(401));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert_eq!(removes(), 3);
    mock.faults()
        .push(Fault::on("POST", REMOVE).respond(200, top_error("SERVICE_UNAVAILABLE", "later")));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(removes(), 4);
    assert_eq!(mock.control().txt("example.org", SUB), ["AAA"]);

    // A refusal by the provider is not repeated either.
    mock.faults()
        .push(Fault::on("POST", ADD).respond(200, domain_error("TEXT_TOOLONG", "Text too long")));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(adds(), 9);
}

/// The reads are the requests that are repeated: a 502 is retried, three in a row are `Transient`
/// (which is retryable), a `429` with a short wait is waited out, a long one is the error.
#[tokio::test]
async fn regru_reads_are_retried() {
    let (mock, client) = setup().await;
    let reads = || mock.log().count(Some("POST"), READ);
    mock.faults().push(Fault::on("POST", READ).status(502));
    add(&client, "AAA").await.unwrap();
    // The read before the add, repeated once, and the read after it.
    assert_eq!(reads(), 3);

    mock.faults()
        .push(Fault::on("POST", READ).rate_limited("1"));
    add(&client, "BBB").await.unwrap();
    assert_eq!(reads(), 6);

    mock.faults()
        .push(Fault::on("POST", READ).rate_limited("120"));
    let e = add(&client, "CCC").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), Some(Duration::from_secs(120)));
    assert_eq!(reads(), 7);

    mock.faults()
        .push(Fault::on("POST", READ).times(3).status(503));
    let e = add(&client, "CCC").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(reads(), 10);
    // Nothing was written by the failed ones.
    assert_eq!(mock.control().txt("example.org", SUB), ["AAA", "BBB"]);
}

// ---- Requests and names ------------------------------------------------------------------------

/// The requests as the documentation and lego describe them: a POST of a form with the user name
/// and the password as fields of their own, `input_format=json`, the JSON `input_data` without the
/// credentials, no query string and no `Authorization` header; the add with no TTL.
#[tokio::test]
async fn regru_request_shapes() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    add(&client, "BBB").await.unwrap();
    remove(&client, "AAA").await.unwrap();
    client.check(&[zone()]).await.unwrap();

    for request in mock.log().entries() {
        assert_eq!(request.method.as_str(), "POST");
        assert_eq!(request.query, None, "{}", request.path);
        assert_eq!(
            request.header("content-type"),
            Some("application/x-www-form-urlencoded")
        );
        assert!(request.header("authorization").is_none());
        let form = form_of(&request);
        let get = |key: &str| form.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
        assert_eq!(get("username"), Some(USER));
        assert_eq!(get("password"), Some(PASSWORD));
        if request.path == NOP {
            // `nop` takes no other parameter.
            assert_eq!(form.len(), 2, "{form:?}");
            continue;
        }
        assert_eq!(get("input_format"), Some("json"));
        assert_eq!(form.len(), 4, "{form:?}");
        let input = input_of(&request);
        assert!(input.get("username").is_none() && input.get("password").is_none());
        assert_eq!(input["domains"], json!([{"dname": "example.org"}]));
        assert_eq!(input["output_content_type"], "plain");
    }

    let first_add = &mock.log().matching(Some("POST"), ADD)[0];
    assert_eq!(
        input_of(first_add),
        json!({
            "domains": [{"dname": "example.org"}],
            "subdomain": SUB,
            "text": "AAA",
            "output_content_type": "plain"
        })
    );
    let the_remove = &mock.log().matching(Some("POST"), REMOVE)[0];
    assert_eq!(
        input_of(the_remove),
        json!({
            "domains": [{"dname": "example.org"}],
            "subdomain": SUB,
            "content": "AAA",
            "record_type": "TXT",
            "output_content_type": "plain"
        })
    );
    // `zone/clear` deletes every record of the zone: never called.
    assert_eq!(mock.log().count(None, "/api/regru2/zone/clear"), 0);
    // One read per operation, and one more after each add and after the remove, which confirms
    // it.
    assert_eq!(mock.log().count(Some("POST"), READ), 6);
}

/// The zone itself is `@`; names below the zone are relative, several labels deep as well.
#[tokio::test]
async fn regru_apex_and_deep_names() {
    let (mock, client) = setup().await;
    let apex = zone();
    assert_eq!(
        client
            .add_txt_value(&zone(), &apex, &txt("AAA"), None)
            .await
            .unwrap(),
        AddOutcome::Created
    );
    assert_eq!(mock.control().txt("example.org", "@"), ["AAA"]);
    assert_eq!(
        input_of(&mock.log().matching(Some("POST"), ADD)[0])["subdomain"],
        "@"
    );
    assert_eq!(
        client
            .add_txt_value(&zone(), &apex, &txt("AAA"), None)
            .await
            .unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        client
            .remove_txt_value(&zone(), &apex, &txt("AAA"))
            .await
            .unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(
        input_of(&mock.log().matching(Some("POST"), REMOVE)[0])["subdomain"],
        "@"
    );

    let deep = dn("_acme-challenge.a.b.example.org");
    client
        .add_txt_value(&zone(), &deep, &txt("AAA"), None)
        .await
        .unwrap();
    assert_eq!(
        mock.control().txt("example.org", "_acme-challenge.a.b"),
        ["AAA"]
    );
    // A name that only looks like it (another depth) is a different name.
    assert_eq!(
        client
            .add_txt_value(
                &zone(),
                &dn("_acme-challenge.b.example.org"),
                &txt("AAA"),
                None
            )
            .await
            .unwrap(),
        AddOutcome::Created
    );
}

/// The name of a record is compared exactly, on the client's side: the listing is the whole zone,
/// and records at other names with the same content, at the same name in another type, and at a
/// look-alike name are not ours.
#[tokio::test]
async fn regru_exact_name_match() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_record("example.org", "x._acme-challenge", "TXT", "AAA");
    control.add_record("example.org", "_acme-challenge.x", "TXT", "AAA");
    control.add_record("example.org", "*", "TXT", "AAA");
    control.add_record("example.org", "@", "TXT", "AAA");
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(control.txt("example.org", SUB), ["AAA"]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    for sub in ["x._acme-challenge", "_acme-challenge.x", "*", "@"] {
        assert_eq!(control.txt("example.org", sub), ["AAA"], "{sub}");
    }
    // A removal names its name too: the API is never asked to remove at a name that is not ours.
    for request in mock.log().matching(Some("POST"), REMOVE) {
        assert_eq!(input_of(&request)["subdomain"], SUB);
    }
}

/// A listed `subname` padded with white space is the name it spells at both levels: the TXT value
/// operations see the record there as the record operations do. A removal names the client's own
/// spelling of the name, never the padded one; when the API keeps the padded record (the mock
/// matches `subdomain` exactly), the read after the removal reports a removal that did not happen
/// instead of a success, and no other record is touched.
#[tokio::test]
async fn regru_padded_subname_is_the_same_name_at_both_levels() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let padded = format!(" {SUB} ");
    control.add_record("example.org", &padded, "TXT", "AAA");
    control.add_record("example.org", SUB, "TXT", "BBB");
    control.add_record("example.org", "other", "TXT", "AAA");

    // The record level places the padded record at the name.
    assert_eq!(
        client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap(),
        Some(rr(NAME, RecordType::TXT, &["\"AAA\"", "\"BBB\""]))
    );
    // So does the TXT value level: the value is there, nothing is written.
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(writes(&mock), 0);

    // The removal is sent with the client's name and the listed content, and is not reported as
    // done while the record is still listed at the name.
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    let removals = mock.log().matching(Some("POST"), REMOVE);
    assert_eq!(removals.len(), 1);
    let input = input_of(&removals[0]);
    assert_eq!(input["subdomain"], SUB);
    assert_eq!(input["content"], "AAA");
    assert_eq!(control.txt("example.org", &padded), ["AAA"]);
    assert_eq!(control.txt("example.org", SUB), ["BBB"]);
    assert_eq!(control.txt("example.org", "other"), ["AAA"]);

    // The record level reports the same.
    let e = client
        .delete_rrset(&zone(), &name(), RecordType::TXT, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(control.txt("example.org", &padded), ["AAA"]);
    assert_eq!(control.txt("example.org", "other"), ["AAA"]);
}

/// Contents that come back quoted are read as the values they hold.
#[tokio::test]
async fn regru_quoted_content_is_read() {
    let (mock, client) = setup().await;
    mock.control().add_record("example.org", SUB, "TXT", "AAA");
    mock.control().set_quoted(true);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    assert_eq!(writes(&mock), 1);
}

/// The request spacing of the setting: two requests are at least the interval apart.
#[tokio::test]
async fn regru_requests_are_paced() {
    let mock = RegruMock::start(Seed::standard()).await;
    let mut config = settings(mock.base_url());
    config.min_request_interval_ms = 300;
    let client = Regru::new(config, credentials(PASSWORD), &context()).unwrap();
    let start = Instant::now();
    client.check(&[]).await.unwrap();
    client.check(&[]).await.unwrap();
    assert!(
        start.elapsed() >= Duration::from_millis(300),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(mock.log().len(), 2);
}

// ---- check -------------------------------------------------------------------------------------

#[tokio::test]
async fn regru_check_exercises_the_credentials() {
    let (mock, client) = setup().await;
    let report = client
        .check(&[zone(), dn("missing.test"), dn("elsewhere.example")])
        .await
        .unwrap();
    assert!(report.credentials_verified);
    assert!(report.zones[0].found && report.zones[0].detail.is_none());
    assert!(!report.zones[1].found && report.zones[1].detail.is_none());
    // A domain whose zone is served by other name servers cannot be managed: the provider's
    // reason is the detail.
    assert!(!report.zones[2].found);
    let detail = report.zones[2].detail.as_ref().unwrap();
    assert!(
        detail.as_str().contains("DOMAIN_IS_NOT_USE_REGRU_NSS"),
        "{detail}"
    );

    // With no zone the credentials are still tested, on every call.
    let report = client.check(&[]).await.unwrap();
    assert!(report.credentials_verified && report.zones.is_empty());
    assert_eq!(mock.log().count(Some("POST"), NOP), 2);
    assert_eq!(mock.log().count(Some("POST"), ZONE_NOP), 3);

    // The credentials call is refused: no zone is asked for.
    let zone_calls = mock.log().count(Some("POST"), ZONE_NOP);
    mock.faults().push(Fault::on("POST", NOP).status(401));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    mock.faults().push(Fault::on("POST", NOP).status(403));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    mock.faults()
        .push(Fault::on("POST", NOP).respond(200, top_error("ACCESS_DENIED_FROM_IP", "denied")));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    assert_eq!(mock.log().count(Some("POST"), ZONE_NOP), zone_calls);

    // The API answers a wrong password with `200` and an error in the body.
    let wrong = client_with(&mock, "wrong-password", &context());
    for zones in [vec![], vec![zone()]] {
        let e = wrong.check(&zones).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
        assert!(!format!("{e} {e:?} {wrong:?}").contains("wrong-password"));
        assert!(format!("{e}").contains("USER_AUTHENTICATION_FAILED"), "{e}");
    }
    // A user name that does not exist is answered like an address outside the account's list
    // (observed on 2026-12-08): `Forbidden`.
    let mut config = settings(mock.base_url());
    config.username = "zw-no-such-user".to_owned();
    let stranger = Regru::new(config, credentials(PASSWORD), &context()).unwrap();
    let e = stranger.check(&[]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    // A transient failure of a zone call is not "zone not found".
    mock.faults().push(
        Fault::on("POST", ZONE_NOP).respond(200, domain_error("SERVICE_UNAVAILABLE", "later")),
    );
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
}

// ---- Errors ------------------------------------------------------------------------------------

#[tokio::test]
async fn regru_zone_not_found() {
    let (_mock, client) = setup().await;
    let other = dn("example.net");
    let e = client
        .add_txt_value(
            &other,
            &dn("_acme-challenge.example.net"),
            &txt("AAA"),
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    let e = client
        .remove_txt_value(&other, &dn("_acme-challenge.example.net"), &txt("AAA"))
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    // A zone on other name servers cannot be changed: refused with the provider's reason.
    let elsewhere = dn("elsewhere.example");
    let e = client
        .add_txt_value(
            &elsewhere,
            &dn("_acme-challenge.elsewhere.example"),
            &txt("AAA"),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(
        format!("{e}").contains("DOMAIN_IS_NOT_USE_REGRU_NSS"),
        "{e}"
    );
}

/// The error codes of the documentation, at both levels of the answer, are the errors the
/// design names; an unlisted code is `Rejected` with the provider's words.
#[tokio::test]
async fn regru_envelope_errors_are_classified() {
    let (mock, client) = setup().await;
    let cases = [
        ("PASSWORD_AUTH_FAILED", ErrorKind::Auth),
        ("NO_USERNAME", ErrorKind::Auth),
        ("ACCESS_DENIED", ErrorKind::Forbidden),
        ("ACCESS_DENIED_FROM_IP", ErrorKind::Forbidden),
        ("ACCOUNT_BLOCKED", ErrorKind::Forbidden),
        ("DOMAIN_PROTECTION", ErrorKind::Forbidden),
        (
            "IP_EXCEEDED_ALLOWED_CONNECTION_RATE",
            ErrorKind::RateLimited,
        ),
        (
            "ACCOUNT_EXCEEDED_ALLOWED_CONNECTION_RATE",
            ErrorKind::RateLimited,
        ),
        ("SERVICE_UNAVAILABLE", ErrorKind::Transient),
        ("INTERNAL_ERROR", ErrorKind::Transient),
        ("TEXT_TOOLONG", ErrorKind::InvalidInput),
        ("TEXT_CONTAINS_INVALID_CHARACTERS", ErrorKind::InvalidInput),
        ("DOMAIN_NOT_FOUND", ErrorKind::ZoneNotFound),
        ("SERVICE_NOT_FOUND", ErrorKind::ZoneNotFound),
        ("DOMAIN_IS_NOT_USE_REGRU_NSS", ErrorKind::Rejected),
        ("SOMETHING_NEW", ErrorKind::Rejected),
    ];
    for (code, kind) in cases {
        // At the level of the domain, for a write...
        mock.faults()
            .push(Fault::on("POST", ADD).respond(200, domain_error(code, "words")));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), kind, "domain {code}: {e:?}");
        // ...and of the whole call, for a read (the first request of an operation). A domain
        // that is not found is not named at that level, so it is a refusal there.
        mock.faults()
            .push(Fault::on("POST", READ).respond(200, top_error(code, "words")));
        let e = add(&client, "AAA").await.unwrap_err();
        let expected = if kind == ErrorKind::ZoneNotFound {
            ErrorKind::Rejected
        } else {
            kind
        };
        assert_eq!(e.kind(), expected, "top {code}: {e:?}");
        if let Error::Rejected { status, detail, .. } = &e {
            assert_eq!(*status, Some(200));
            assert_eq!(detail.as_str(), format!("{code}: words"));
        }
    }
    assert!(mock.control().records().is_empty());
    assert_eq!(mock.log().count(Some("POST"), ADD), cases.len());
}

/// An `InvalidInput` or `Rejected` stated by the API carries its `error_code`, at the level of the
/// domain and of the whole call; the kinds do not change.
#[tokio::test]
async fn regru_refusal_carries_the_provider_code() {
    let (mock, client) = setup().await;
    let cases = [
        ("TEXT_CONTAINS_INVALID_CHARACTERS", ErrorKind::InvalidInput),
        ("DOMAIN_IS_NOT_USE_REGRU_NSS", ErrorKind::Rejected),
    ];
    for (code, kind) in cases {
        mock.faults()
            .push(Fault::on("POST", ADD).respond(200, domain_error(code, "words")));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), kind, "domain {code}: {e:?}");
        assert_eq!(e.provider_code().map(|c| c.as_str()), Some(code));
        mock.faults()
            .push(Fault::on("POST", READ).respond(200, top_error(code, "words")));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), kind, "top {code}: {e:?}");
        assert_eq!(e.provider_code().map(|c| c.as_str()), Some(code));
    }
    // A domain entry with `result: "error"` and no code: no provider code (the client's
    // placeholder is not one).
    let body = json!({"result": "success", "answer": {"domains": [
        {"dname": "example.org", "result": "error", "error_text": "words"}
    ]}});
    mock.faults()
        .push(Fault::on("POST", ADD).respond(200, body.to_string()));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.provider_code(), None, "{e:?}");
}

/// A code that echoes the user name or the password is not carried, and neither appears in the
/// error. Both fit the code's alphabet, so only the scrubber keeps them out.
#[tokio::test]
async fn regru_provider_code_never_carries_a_credential() {
    let (mock, client) = setup().await;
    for secret in [USER, PASSWORD] {
        mock.faults()
            .push(Fault::on("POST", ADD).respond(200, domain_error(secret, "words")));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
        assert_eq!(e.provider_code(), None, "{secret}");
        let text = format!("{e} | {e:?}");
        assert!(!text.contains(secret), "{text}");
    }
}

/// An answer that is not the documented envelope is `Protocol`, and above all an add or remove
/// is never reported as done on an answer that does not say so for the domain asked for.
#[tokio::test]
async fn regru_unreadable_answers_are_protocol() {
    let (mock, client) = setup().await;
    let bodies = [
        "not json".to_owned(),
        "<html>oops</html>".to_owned(),
        "PHP Notice: x\n{\"result\":\"success\"}".to_owned(),
        "{}".to_owned(),
        "[]".to_owned(),
        r#"{"result":"success"}"#.to_owned(),
        r#"{"result":"success","answer":{}}"#.to_owned(),
        r#"{"result":"success","answer":{"domains":[]}}"#.to_owned(),
        r#"{"result":"success","answer":{"domains":"x"}}"#.to_owned(),
        // An entry for another domain, two entries, an entry without result.
        r#"{"result":"success","answer":{"domains":[{"dname":"other.example","result":"success"}]}}"#.to_owned(),
        r#"{"result":"success","answer":{"domains":[{"dname":"example.org","result":"success"},{"dname":"example.org","result":"success"}]}}"#.to_owned(),
        r#"{"result":"success","answer":{"domains":[{"dname":"example.org"}]}}"#.to_owned(),
        r#"{"result":"success","answer":{"domains":[{"result":"success"}]}}"#.to_owned(),
        r#"{"result":"weird"}"#.to_owned(),
        r#"{"result":"error"}"#.to_owned(),
    ];
    for body in &bodies {
        for path in [ADD, REMOVE] {
            let (mock, client) = setup().await;
            mock.control().add_record("example.org", SUB, "TXT", "AAA");
            mock.faults()
                .push(Fault::on("POST", path).respond(200, body.clone()));
            let result = if path == ADD {
                add(&client, "BBB").await.map(|o| format!("{o:?}"))
            } else {
                remove(&client, "AAA").await.map(|o| format!("{o:?}"))
            };
            let e = result.unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Protocol, "{path} {body}: {e:?}");
        }
        // The same for the reads: the zone call and the listing.
        for (path, check) in [(ZONE_NOP, true), (READ, false)] {
            mock.faults()
                .push(Fault::on("POST", path).respond(200, body.clone()));
            let e = if check {
                client.check(&[zone()]).await.unwrap_err()
            } else {
                add(&client, "CCC").await.unwrap_err()
            };
            assert_eq!(e.kind(), ErrorKind::Protocol, "{path} {body}: {e:?}");
        }
    }
    // The credentials call answers no domain, so a bare `success` is a valid answer to it; what
    // is not an envelope at all is not.
    for body in [
        "not json",
        "<html>oops</html>",
        "{}",
        "[]",
        r#"{"result":"weird"}"#,
        r#"{"result":"error"}"#,
    ] {
        mock.faults()
            .push(Fault::on("POST", NOP).respond(200, body));
        let e = client.check(&[zone()]).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "nop {body}: {e:?}");
    }
    assert!(mock.control().records().is_empty());
}

/// A refusal at the HTTP level is `Rejected` with the status and the provider's message; a status
/// the client cannot interpret is `Protocol`.
#[tokio::test]
async fn regru_refusals_are_rejected() {
    let (mock, client) = setup().await;
    mock.faults().push(
        Fault::on("POST", ADD).respond(400, top_error("PARAMETER_MISSING", "subdomain required")),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    match &e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(*status, Some(400));
            assert_eq!(detail.as_str(), "PARAMETER_MISSING: subdomain required");
        }
        other => panic!("{other:?}"),
    }
    mock.faults()
        .push(Fault::on("POST", ADD).respond(404, "<html>no</html>"));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    mock.faults().push(Fault::on("POST", ADD).respond(204, ""));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(mock.control().records().is_empty());
}

/// A listing that is not complete fails; it is never a shorter list. Writing is never started on
/// the strength of one.
#[tokio::test]
async fn regru_truncated_listing_is_protocol() {
    let (mock, client) = setup().await;
    mock.control().add_record("example.org", SUB, "TXT", "AAA");
    let bodies = [
        // No list at all.
        domain_ok(json!({})),
        domain_ok(json!({"rrs": null})),
        // A record without its name or its type.
        domain_ok(json!({"rrs": [{"rectype": "TXT", "content": "x"}]})),
        domain_ok(json!({"rrs": [{"subname": SUB, "content": "x"}]})),
        // Cut off in the middle.
        r#"{"result":"success","answer":{"domains":[{"dname":"example.org","result":"success","rrs":[{"subname":"#
            .to_owned(),
    ];
    for body in bodies {
        mock.faults()
            .push(Fault::on("POST", READ).respond(200, body.clone()));
        let e = add(&client, "BBB").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
        mock.faults()
            .push(Fault::on("POST", READ).respond(200, body.clone()));
        let e = remove(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);
    assert_eq!(mock.control().txt("example.org", SUB), ["AAA"]);

    // A body cut off on the wire (the declared length is not delivered) is an error as well, and
    // so is one over the transport's size limit.
    mock.faults()
        .push(
            Fault::on("POST", READ)
                .times(3)
                .truncated_body(200, 1000, "{\"result\":\"succ"),
        );
    let e = add(&client, "BBB").await.unwrap_err();
    assert!(
        matches!(e.kind(), ErrorKind::Transient | ErrorKind::Protocol),
        "{e:?}"
    );
    mock.faults()
        .push(Fault::on("POST", READ).oversized_body(200, 5 * 1024 * 1024));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// A 3xx answer is never followed, with or without a client certificate: the password in the
/// body must not go to the address it points to.
#[tokio::test]
async fn regru_redirect_is_refused_and_the_password_is_not_forwarded() {
    let (cert_pem, key_pem) = client_certificate();
    for with_certificate in [false, true] {
        for status in [301, 302, 307, 308] {
            let target = RegruMock::start(Seed::standard()).await;
            let mock = RegruMock::start(Seed::standard()).await;
            let creds = if with_certificate {
                RegruCredentials::with_client_certificate(
                    SecretString::from(PASSWORD.to_owned()),
                    SecretString::from(cert_pem.clone()),
                    SecretString::from(key_pem.clone()),
                )
            } else {
                credentials(PASSWORD)
            };
            let client = Regru::new(settings(mock.base_url()), creds, &context()).unwrap();
            mock.faults().push(
                Fault::on("POST", READ)
                    .always()
                    .redirect(status, &target.url("/api/regru2/zone/get_resource_records")),
            );
            let e = add(&client, "AAA").await.unwrap_err();
            match &e {
                Error::Rejected { status: got, .. } => assert_eq!(*got, Some(status)),
                other => panic!("{other:?}"),
            }
            assert!(!e.is_retryable());
            assert_eq!(mock.log().count(Some("POST"), READ), 1);
            assert_eq!(target.connections(), 0);
            assert!(target.log().is_empty());
        }
    }
}

// ---- Configuration -----------------------------------------------------------------------------

/// A client certificate and its key, generated for the test.
fn client_certificate() -> (String, String) {
    let certified = rcgen::generate_simple_self_signed(vec!["client.example".to_owned()]).unwrap();
    (certified.cert.pem(), certified.signing_key.serialize_pem())
}

/// A reg.ru endpoint over TLS that requires a client certificate issued by its own test CA, as
/// the API does when certificate access is on in the account, and answers every request with the
/// success of `nop`. Returns its port, the DER of its own certificate (for the client's trust
/// roots), a client certificate and key in PEM issued by the CA, and the number of connections
/// that presented a certificate the server accepted.
fn certificate_server() -> (
    u16,
    Vec<u8>,
    (String, String),
    Arc<std::sync::atomic::AtomicUsize>,
) {
    use std::io::{Read as _, Write as _};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_key = rcgen::KeyPair::generate().unwrap();
    let server_cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .self_signed(&server_key)
        .unwrap();
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let client_key = rcgen::KeyPair::generate().unwrap();
    let client_cert = rcgen::CertificateParams::new(vec!["client.example".to_owned()])
        .unwrap()
        .signed_by(&client_key, &issuer)
        .unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert.der().clone()).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let private = rustls_pki_types::PrivateKeyDer::Pkcs8(server_key.serialize_der().into());
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![server_cert.der().clone()], private)
            .unwrap(),
    );
    let presented = Arc::new(AtomicUsize::new(0));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let counter = presented.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let (config, counter) = (config.clone(), counter.clone());
            std::thread::spawn(move || {
                let mut conn = rustls::ServerConnection::new(config).unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut stream);
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                // The request line, the headers and the form body, as far as it comes.
                while let Ok(n) = tls.read(&mut buf) {
                    if n == 0 {
                        return;
                    }
                    request.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&request);
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text[..end]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if request.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                if tls.conn.peer_certificates().is_some() {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                let body = r#"{"answer":{"login":"zw-test-user","user_id":1},"charset":"utf-8","messagestore":null,"result":"success"}"#;
                let _ = write!(
                    tls,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    (
        port,
        server_cert.der().to_vec(),
        (client_cert.pem(), client_key.serialize_pem()),
        presented,
    )
}

/// The client certificate of the credentials is presented in the TLS handshake. Against the mock
/// only: the test account has no certificate access (probe `cert` of 2026-12-08 found no
/// certificate in the credentials, and turning certificate access on needs a certificate the
/// account does not have). A server that requires a certificate refuses the client without one.
#[tokio::test]
async fn regru_client_certificate_is_presented() {
    let (port, server_der, (cert, key), presented) = certificate_server();
    let ctx = {
        let mut options = zonewright::ContextOptions::default();
        options.loopback_only = true;
        options.extra_root_certificates = vec![server_der];
        Context::new(options).unwrap()
    };
    let base = format!("https://127.0.0.1:{port}/api/regru2");
    let with = Regru::new(
        settings(base.clone()),
        RegruCredentials::with_client_certificate(
            SecretString::from(PASSWORD.to_owned()),
            SecretString::from(cert),
            SecretString::from(key),
        ),
        &ctx,
    )
    .unwrap();
    let report = with.check(&[]).await.unwrap();
    assert!(report.credentials_verified, "{report:?}");
    assert_eq!(presented.load(std::sync::atomic::Ordering::SeqCst), 1);

    let without = Regru::new(settings(base), credentials(PASSWORD), &ctx).unwrap();
    let e = without.check(&[]).await.unwrap_err();
    assert!(!matches!(e.kind(), ErrorKind::Auth), "{e:?}");
    assert_eq!(presented.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn regru_from_json_builds_the_client() {
    let mock = RegruMock::start(Seed::standard()).await;
    let ctx = context();
    let client = AnyProvider::from_json(
        ProviderId::Regru,
        &settings_json(&mock),
        &SecretString::from(format!("{{\"password\": \"{PASSWORD}\", \"other\": 1}}")),
        &ctx,
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::Regru);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.credentials_verified && report.zones[0].found);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    let caps = client.capabilities();
    assert!(!caps.list_zones && caps.add_txt_value && caps.remove_txt_value);
}

/// The smallest configuration the shared test support uses to build a client without a request.
#[test]
fn regru_minimal_configuration_builds() {
    let client = AnyProvider::from_json(
        ProviderId::Regru,
        r#"{"username":"zw-test-user","base_url":"http://127.0.0.1:9/api/regru2"}"#,
        &SecretString::from(r#"{"password":"test-only-password"}"#.to_owned()),
        &context(),
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::Regru);
    // The defaults: the settings with only the required key use the provider's endpoint, which
    // the loopback-only context of the tests refuses.
    let e = AnyProvider::from_json(
        ProviderId::Regru,
        r#"{"username":"zw-test-user"}"#,
        &SecretString::from(r#"{"password":"test-only-password"}"#.to_owned()),
        &context(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config);
}

/// A client certificate with its key builds; one without the other does not.
#[test]
fn regru_client_certificate_builds() {
    let (cert, key) = client_certificate();
    let ctx = context();
    let config = settings("http://127.0.0.1:9/api/regru2".to_owned());
    Regru::new(
        config.clone(),
        RegruCredentials::with_client_certificate(
            SecretString::from(PASSWORD.to_owned()),
            SecretString::from(cert.clone()),
            SecretString::from(key.clone()),
        ),
        &ctx,
    )
    .unwrap();
    let json = |value: serde_json::Value| SecretString::from(value.to_string());
    let settings = serde_json::to_string(&config).unwrap();
    AnyProvider::from_json(
        ProviderId::Regru,
        &settings,
        &json(json!({"password": PASSWORD, "tls_cert_pem": cert, "tls_key_pem": key})),
        &ctx,
    )
    .unwrap();
    for credentials in [
        json!({"password": PASSWORD, "tls_cert_pem": cert}),
        json!({"password": PASSWORD, "tls_key_pem": key}),
    ] {
        let e = AnyProvider::from_json(ProviderId::Regru, &settings, &json(credentials), &ctx)
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config);
        assert!(format!("{e}").contains("tls_cert_pem"), "{e}");
    }
}

/// Configuration errors are `Config`, name the key and never repeat a value. A malformed key is
/// one fixed text, whatever it contained.
#[test]
fn regru_config_errors_name_no_value() {
    let ctx = context();
    let canary = "cfg-canary-91d2";
    let base = || json!({ "username": "u", "base_url": "http://127.0.0.1:1/api/regru2" });
    let with = |key: &str, value: Value| {
        let mut settings = base();
        settings[key] = value;
        settings
    };
    let password = json!({"password": "pw"}).to_string();
    let (cert, key) = client_certificate();
    let cases = [
        (json!({"base_url": "http://127.0.0.1:1/x"}), password.clone(), "username"),
        (with("username", json!("")), password.clone(), "username"),
        (with("username", json!("a\nb")), password.clone(), "username"),
        (
            with("min_request_interval_ms", json!(60_001)),
            password.clone(),
            "min_request_interval_ms",
        ),
        (
            with(canary, json!(canary)),
            password.clone(),
            "unknown keys",
        ),
        (
            with("base_url", json!(format!("http://example.com/{canary}"))),
            password.clone(),
            "base_url",
        ),
        (
            with("base_url", json!(format!("https://u:{canary}@api.example.org"))),
            password.clone(),
            "base_url",
        ),
        (
            base(),
            json!({"password": 5, canary: canary}).to_string(),
            "password",
        ),
        (base(), json!({"secret": canary}).to_string(), "password"),
        (base(), json!({"password": ""}).to_string(), "password"),
        (
            base(),
            json!({"password": "pw", "tls_cert_pem": cert}).to_string(),
            "tls_cert_pem",
        ),
        (
            base(),
            json!({"password": "pw", "tls_cert_pem": cert, "tls_key_pem": format!("-----BEGIN PRIVATE KEY-----\n{canary}\n-----END PRIVATE KEY-----\n")}).to_string(),
            "client certificate key",
        ),
        (
            base(),
            json!({"password": "pw", "tls_cert_pem": canary, "tls_key_pem": key}).to_string(),
            "client certificate",
        ),
    ];
    for (settings, credentials, key) in cases {
        let e = AnyProvider::from_json(
            ProviderId::Regru,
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
fn regru_config_keys_match_metadata() {
    let meta = ProviderId::Regru.meta();
    let settings = serde_json::to_value(RegruConfig::new("u".to_owned())).unwrap();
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
    assert_eq!(secret, ["password", "tls_cert_pem", "tls_key_pem"]);
    for field in meta.fields.iter().filter(|f| f.default.is_some()) {
        let value = &settings[field.key];
        let text = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        assert_eq!(Some(text.as_str()), field.default, "{}", field.key);
    }
    let caps = &meta.capabilities;
    assert!(!caps.list_zones && caps.add_txt_value && caps.remove_txt_value);
    assert!(caps.list_rrsets && caps.get_rrset && caps.set_rrset && caps.delete_rrset);
    assert_eq!(
        caps.record_types,
        zonewright::TypeSet::Listed(&[
            RecordType::A,
            RecordType::AAAA,
            RecordType::TXT,
            RecordType::CNAME,
            RecordType::MX,
            RecordType::NS,
            RecordType::SRV,
            RecordType::CAA,
            RecordType::HTTPS,
        ])
    );
    // HTTPS is read from a listing and not written: one form of it was observed.
    assert_eq!(caps.read_only_types, [RecordType::HTTPS]);
    assert!(caps.can_read(RecordType::HTTPS) && !caps.can_write(RecordType::HTTPS));
    assert!(!caps.txt_plain_only);
    // The documented average of 1200 requests an hour, and a wait for the name servers above
    // the longest one observed (297 s).
    assert_eq!(
        RegruConfig::new("u".to_owned()).min_request_interval_ms,
        3000
    );
    assert_eq!(
        meta.default_propagation_timeout,
        Some(Duration::from_secs(600))
    );
    assert!(!caps.atomic_rrset_write);
    assert_eq!(caps.preconditions, zonewright::Preconditions::ReadThenWrite);
    assert!(!caps.ttl.accepts(60));
}

// ---- Record level ------------------------------------------------------------------------------

/// Fault patterns of the record-level add functions.
const ADD_A: &str = "/api/regru2/zone/add_alias";
const ADD_AAAA: &str = "/api/regru2/zone/add_aaaa";
const ADD_CNAME: &str = "/api/regru2/zone/add_cname";
const ADD_MX: &str = "/api/regru2/zone/add_mx";
const ADD_NS: &str = "/api/regru2/zone/add_ns";
const ADD_SRV: &str = "/api/regru2/zone/add_srv";
const ADD_CAA: &str = "/api/regru2/zone/add_caa";

/// Every add function.
const ADDS: [&str; 8] = [
    ADD_A, ADD_AAAA, ADD, ADD_CNAME, ADD_MX, ADD_NS, ADD_SRV, ADD_CAA,
];

/// The zone's own NS set, which every listing of the mock holds as the live listing does.
fn zone_ns() -> RrSet {
    rr(
        "example.org",
        RecordType::NS,
        &["ns1.reg.ru.", "ns2.reg.ru."],
    )
}

/// A record value in canonical text.
fn rdata(rtype: RecordType, text: &str) -> RecordData {
    RecordData::parse(rtype, text).unwrap()
}

/// An rrset at `owner` without a TTL (the API cannot set one).
/// An rrset with the provider's TTL, the only one there is: what a read returns, and a write
/// may ask for it.
fn rr(owner: &str, rtype: RecordType, texts: &[&str]) -> RrSet {
    RrSet::new(
        dn(owner),
        rtype,
        Some(RrsetTtl::ProviderDefault),
        texts.iter().map(|t| rdata(rtype, t)),
    )
    .unwrap()
}

/// Number of record write requests of any kind: the add functions and the removal.
fn record_writes(mock: &RegruMock) -> usize {
    let log = mock.log();
    ADDS.iter()
        .map(|path| log.count(Some("POST"), path))
        .sum::<usize>()
        + log.count(Some("POST"), REMOVE)
}

/// The contents the mock stores at `sub` for `rtype`, sorted.
fn stored(mock: &RegruMock, sub: &str, rtype: &str) -> Vec<String> {
    let mut contents = mock.control().contents("example.org", sub, rtype);
    contents.sort();
    contents
}

/// Every supported type through set, get and list with canonical equality: the apex, an IDN
/// name, a wildcard, a deep name, multi-value sets and a TXT value of a full character-string;
/// then the contents the API stores, and a repeat that changes nothing.
#[tokio::test]
async fn regru_record_round_trips() {
    let (mock, client) = setup().await;
    let long = format!("\"{}\"", "x".repeat(255));
    let sets = [
        rr("example.org", RecordType::A, &["192.0.2.1", "192.0.2.2"]),
        rr("bücher.example.org", RecordType::A, &["192.0.2.3"]),
        rr("a.b.example.org", RecordType::A, &["192.0.2.4"]),
        rr(
            "*.example.org",
            RecordType::AAAA,
            &["2001:db8::1", "2001:db8::2"],
        ),
        rr("example.org", RecordType::AAAA, &["2001:db8::a"]),
        rr("example.org", RecordType::TXT, &[&long, "\"v1\""]),
        rr(
            "_acme-challenge.example.org",
            RecordType::TXT,
            &["\"abcDEF123\""],
        ),
        rr("*.example.org", RecordType::TXT, &["\"wild\""]),
        // The types observed on 2026-12-06, in the values the probe wrote.
        rr("c.example.org", RecordType::CNAME, &["target.example.net."]),
        rr(
            "x.example.org",
            RecordType::MX,
            &["10 mx.example.net.", "20 mx2.example.net."],
        ),
        rr(
            "n.example.org",
            RecordType::NS,
            &["ns.example.net.", "ns2.example.net."],
        ),
        rr(
            "_sip._tcp.s.example.org",
            RecordType::SRV,
            &["10 20 5060 sip.example.net.", "10 30 5061 sip.example.net."],
        ),
        rr(
            "a.example.org",
            RecordType::CAA,
            &["0 issue \"letsencrypt.org\"", "0 issuewild \";\""],
        ),
        rr("*.w.example.org", RecordType::A, &["192.0.2.7"]),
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
        assert_eq!(got.as_ref(), Some(set), "{label}");
        assert!(got.unwrap().records().iter().all(RecordData::is_canonical));
        let before = record_writes(&mock);
        assert_eq!(
            client.set_rrset(&zone(), set, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged,
            "{label}"
        );
        // Without a TTL stated, too: the provider's stays.
        assert_eq!(
            client
                .set_rrset(&zone(), &set.clone().with_ttl(None), Expect::Any)
                .await
                .unwrap(),
            SetOutcome::Unchanged,
            "{label}"
        );
        assert_eq!(record_writes(&mock), before, "{label}");
    }
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
    // And the zone's own NS set, which the listing holds too.
    assert_eq!(listing.rrsets.len(), sets.len() + 1);
    assert!(listing.rrsets.contains(&zone_ns()), "{listing:?}");
    for set in &sets {
        assert!(listing.rrsets.contains(set), "{set:?}");
    }
    // The listing forms of the five types, as they were observed: a name absolute with its dot,
    // the preference, the record number and the priority in `prio`, the SRV content without its
    // priority, the CAA value in quotes.
    let listed = |sub: &str, rtype: &str| {
        let mut records: Vec<(String, u32)> = mock
            .control()
            .records()
            .into_iter()
            .filter(|r| r.sub == sub && r.rtype == rtype)
            .map(|r| (r.content, r.prio))
            .collect();
        records.sort();
        records
    };
    let pairs = |pairs: &[(&str, u32)]| -> Vec<(String, u32)> {
        pairs.iter().map(|(c, p)| ((*c).to_owned(), *p)).collect()
    };
    assert_eq!(listed("c", "CNAME"), pairs(&[("target.example.net.", 0)]));
    assert_eq!(
        listed("x", "MX"),
        pairs(&[("mx.example.net.", 10), ("mx2.example.net.", 20)])
    );
    assert_eq!(
        listed("n", "NS"),
        pairs(&[("ns.example.net.", 1), ("ns2.example.net.", 2)])
    );
    assert_eq!(
        listed("_sip._tcp.s", "SRV"),
        pairs(&[
            ("20 5060 sip.example.net.", 10),
            ("30 5061 sip.example.net.", 10)
        ])
    );
    assert_eq!(
        listed("a", "CAA"),
        pairs(&[("0 issue \"letsencrypt.org\"", 0), ("0 issuewild \";\"", 0)])
    );
    assert_eq!(stored(&mock, "*.w", "A"), ["192.0.2.7"]);

    // The names and contents the API stores.
    assert_eq!(stored(&mock, "@", "A"), ["192.0.2.1", "192.0.2.2"]);
    assert_eq!(stored(&mock, "xn--bcher-kva", "A"), ["192.0.2.3"]);
    assert_eq!(stored(&mock, "a.b", "A"), ["192.0.2.4"]);
    assert_eq!(stored(&mock, "*", "AAAA"), ["2001:db8::1", "2001:db8::2"]);
    assert_eq!(
        stored(&mock, "@", "TXT"),
        ["v1".to_owned(), "x".repeat(255)]
    );
    assert_eq!(stored(&mock, SUB, "TXT"), ["abcDEF123"]);

    // An address stated in another spelling by another writer reads as the same value, and a
    // set equal to it changes nothing.
    mock.control()
        .add_record("example.org", "v6", "AAAA", "2001:DB8:0:0::5");
    let v6 = rr("v6.example.org", RecordType::AAAA, &["2001:db8::5"]);
    assert_eq!(
        client
            .get_rrset(&zone(), &dn("v6.example.org"), RecordType::AAAA)
            .await
            .unwrap(),
        Some(v6.clone())
    );
    let before = record_writes(&mock);
    assert_eq!(
        client.set_rrset(&zone(), &v6, Expect::Any).await.unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(record_writes(&mock), before);
    // Deleting it removes the record by the content the API returned.
    assert_eq!(
        client
            .delete_rrset(
                &zone(),
                &dn("v6.example.org"),
                RecordType::AAAA,
                Expect::Any
            )
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    let removes = mock.log().matching(Some("POST"), REMOVE);
    assert_eq!(
        input_of(removes.last().unwrap())["content"],
        "2001:DB8:0:0::5"
    );
    assert!(stored(&mock, "v6", "AAAA").is_empty());
}

/// `Expect::Absent` on an existing set and `Expect::Matches` on a different or missing one are
/// `PreconditionFailed` and write nothing; an expectation that holds lets the write through.
#[tokio::test]
async fn regru_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_record("example.org", "www", "A", "192.0.2.1");
    let original = control.records();
    let www = "www.example.org";
    let wanted = rr(www, RecordType::A, &["192.0.2.7"]);
    let other = rr(www, RecordType::A, &["192.0.2.2"]);
    let more = rr(www, RecordType::A, &["192.0.2.1", "192.0.2.2"]);
    let with_ttl =
        rr(www, RecordType::A, &["192.0.2.1"]).with_ttl(Some(RrsetTtl::from_secs(300).unwrap()));
    for expect in [
        Expect::Absent,
        Expect::Matches(&other),
        Expect::Matches(&more),
        Expect::Matches(&with_ttl),
    ] {
        let e = client
            .set_rrset(&zone(), &wanted, expect)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{expect:?}: {e:?}");
        assert!(!e.is_retryable());
    }
    for expect in [Expect::Matches(&other), Expect::Matches(&with_ttl)] {
        let e = client
            .delete_rrset(&zone(), &dn(www), RecordType::A, expect)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{expect:?}: {e:?}");
    }
    let txt = rr(www, RecordType::TXT, &["\"v\""]);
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

    // The expectation holds.
    let current = rr(www, RecordType::A, &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&current))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, "www", "A"), ["192.0.2.7"]);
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

/// `Any` replaces whatever is there, touching only the records that change; an equal set is
/// `Unchanged` without a write; a delete removes every record and a repeat is `NotPresent`.
#[tokio::test]
async fn regru_set_any_replaces_and_delete_converges() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.add_record("example.org", "www", "A", "192.0.2.1");
    control.add_record("example.org", "www", "A", "192.0.2.2");
    let replaced = rr(www, RecordType::A, &["192.0.2.2", "192.0.2.3"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &replaced, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, "www", "A"), ["192.0.2.2", "192.0.2.3"]);
    assert_eq!(mock.log().count(Some("POST"), ADD_A), 1);
    assert_eq!(mock.log().count(Some("POST"), REMOVE), 1);

    let before = record_writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &replaced, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(record_writes(&mock), before);

    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(stored(&mock, "www", "A").is_empty());
    let before = record_writes(&mock);
    for expect in [Expect::Any, Expect::Matches(&replaced)] {
        let outcome = client
            .delete_rrset(&zone(), &dn(www), RecordType::A, expect)
            .await;
        match expect {
            Expect::Any => assert_eq!(outcome.unwrap(), DeleteOutcome::NotPresent),
            _ => assert_eq!(outcome.unwrap_err().kind(), ErrorKind::PreconditionFailed),
        }
    }
    assert_eq!(record_writes(&mock), before);
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(www), RecordType::A)
            .await
            .unwrap(),
        None
    );

    // Two copies of one content are one record: one removal by that content removes both.
    control.add_record("example.org", "dup", "TXT", "same");
    control.add_record("example.org", "dup", "TXT", "same");
    assert_eq!(
        client
            .get_rrset(&zone(), &dn("dup.example.org"), RecordType::TXT)
            .await
            .unwrap(),
        Some(rr("dup.example.org", RecordType::TXT, &["\"same\""]))
    );
    let removes = mock.log().count(Some("POST"), REMOVE);
    assert_eq!(
        client
            .delete_rrset(
                &zone(),
                &dn("dup.example.org"),
                RecordType::TXT,
                Expect::Any
            )
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert_eq!(mock.log().count(Some("POST"), REMOVE), removes + 1);
    assert!(stored(&mock, "dup", "TXT").is_empty());
}

/// Refusals before any request: SOA and every type whose form was not observed (SVCB, whose add
/// function the API refuses, among them) are `UnsupportedRecordType`; a write of the
/// NS set at the zone's apex, a TTL (the API cannot set one), an expectation about another name
/// or type and `Expect::Absent` on a delete are `InvalidInput`; a name outside the zone is
/// `NameOutsideZone`.
#[tokio::test]
async fn regru_record_refusals_send_nothing() {
    let (mock, client) = setup().await;
    let soa = rr(
        "example.org",
        RecordType::SOA,
        &["ns1.reg.ru. admin.example.org. 1 7200 3600 1209600 300"],
    );
    let apex_ns = rr("example.org", RecordType::NS, &["ns1.example.net."]);
    let svcb = rr("example.org", RecordType::SVCB, &["1 svc.example.net."]);
    let tlsa = rr("_443._tcp.example.org", RecordType::TLSA, &["3 1 1 00"]);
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
    for set in [&soa, &svcb, &tlsa] {
        let e = client
            .set_rrset(&zone(), set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{set:?}: {e:?}");
        let e = client
            .delete_rrset(&zone(), set.name(), set.rtype(), Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{set:?}: {e:?}");
        let e = client
            .get_rrset(&zone(), set.name(), set.rtype())
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{set:?}: {e:?}");
    }
    // Every TTL is refused, the smallest and the largest included.
    for secs in [1, 300, 2_147_483_647] {
        let set = rr("www.example.org", RecordType::A, &["192.0.2.1"])
            .with_ttl(Some(RrsetTtl::from_secs(secs).unwrap()));
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{secs}: {e:?}");
    }
    let set = rr("www.example.org", RecordType::A, &["192.0.2.1"]);
    let elsewhere = rr("other.example.org", RecordType::A, &["192.0.2.1"]);
    let other_type = rr("www.example.org", RecordType::TXT, &["\"v\""]);
    for expect in [Expect::Matches(&elsewhere), Expect::Matches(&other_type)] {
        let e = client.set_rrset(&zone(), &set, expect).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
        let e = client
            .delete_rrset(&zone(), set.name(), RecordType::A, expect)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    }
    let e = client
        .delete_rrset(&zone(), set.name(), RecordType::A, Expect::Absent)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    for outside in [
        "www.example.net",
        "badexample.org",
        "example.org.example.net",
    ] {
        let set = rr(outside, RecordType::A, &["192.0.2.1"]);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NameOutsideZone, "{e:?}");
        let e = client
            .delete_rrset(&zone(), &dn(outside), RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NameOutsideZone, "{e:?}");
        let e = client
            .get_rrset(&zone(), &dn(outside), RecordType::A)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NameOutsideZone, "{e:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

/// A TXT value the client does not send (a backslash, a quote or a space at an end), a root name as
/// a target, a CAA value with a quote, and non-canonical data the provider does not hold, are
/// refused after the read and before any write: their encoding is not established. Non-canonical
/// data the provider holds is written back by leaving its record alone.
#[tokio::test]
async fn regru_values_without_an_encoding_are_refused() {
    let (mock, client) = setup().await;
    mock.control()
        .add_record("example.org", "odd", "A", "192.0.2.01");
    let odd = client
        .get_rrset(&zone(), &dn("odd.example.org"), RecordType::A)
        .await
        .unwrap()
        .unwrap();
    let raw = odd.records()[0].clone();
    assert!(!raw.is_canonical());
    assert_eq!(raw.as_str(), "192.0.2.01");
    for set in [
        rr("www.example.org", RecordType::TXT, &["\"line\\010feed\""]),
        rr("www.example.org", RecordType::TXT, &["\"\\\"quoted\\\"\""]),
        rr("www.example.org", RecordType::TXT, &["\" leading\""]),
        rr("www.example.org", RecordType::MX, &["0 ."]),
        rr("_sip._tcp.example.org", RecordType::SRV, &["0 0 0 ."]),
        rr(
            "www.example.org",
            RecordType::CAA,
            &["0 issue \"quo\\\"te\""],
        ),
        RrSet::new(dn("www.example.org"), RecordType::A, None, [raw.clone()]).unwrap(),
    ] {
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
    }
    assert_eq!(record_writes(&mock), 0);

    // The listed set written back is unchanged; with a value added, only that value is created.
    assert_eq!(
        client.set_rrset(&zone(), &odd, Expect::Any).await.unwrap(),
        SetOutcome::Unchanged
    );
    let more = RrSet::new(
        dn("odd.example.org"),
        RecordType::A,
        None,
        [raw, rdata(RecordType::A, "192.0.2.9")],
    )
    .unwrap();
    assert_eq!(
        client.set_rrset(&zone(), &more, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        mock.control().contents("example.org", "odd", "A"),
        ["192.0.2.01", "192.0.2.9"]
    );
    assert_eq!(mock.log().count(Some("POST"), REMOVE), 0);
}

/// The listing holds every rrset: the types this client reads as canonical data (an unparseable
/// value non-canonical, copies of one content as one member; an MX or an SRV record from its
/// `prio` and its content; an HTTPS record in the one form observed), any other known type and
/// an HTTPS record in another form as non-canonical data, and in `skipped` SVCB, a type name that
/// is no type, and a name that is not a valid owner name.
#[tokio::test]
async fn regru_listing_reports_skipped_sets() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_record("example.org", "@", "A", "192.0.2.1");
    control.add_record("example.org", "@", "A", "192.0.2.1");
    control.add_record("example.org", "WWW", "a", "192.0.2.2");
    control.add_record("example.org", "www", "A", "not an address");
    control.add_record("example.org", "@", "TXT", "\"quoted\"");
    control.add_record("example.org", "@", "TXT", "plain");
    control.add_record("example.org", "mail", "CNAME", "mx10.example.org.");
    control.add_record_with_prio("example.org", "sub", "NS", "ns1.example.net.", 1);
    control.add_record_with_prio("example.org", "@", "MX", "mail.example.org.", 10);
    control.add_record_with_prio(
        "example.org",
        "_sip._udp",
        "SRV",
        "5 5060 sip.example.org.",
        1,
    );
    // An SRV content that is not `<weight> <port> <target>`.
    control.add_record_with_prio("example.org", "_x._udp", "SRV", "sip.example.org.", 1);
    control.add_record("example.org", "caa", "CAA", "0 issue \"ca.example.net\"");
    control.add_record("example.org", "tlsa", "TLSA", "3 1 1 00");
    control.add_record("example.org", "@", "HTTPS", ".");
    control.add_record_with_prio("example.org", "h", "HTTPS", ". \"alpn=h2\"", 1);
    control.add_record_with_prio("example.org", "@", "SVCB", "svc.example.net.", 1);
    control.add_record("example.org", "@", "FORWARD", "https://example.net/");
    control.add_record("example.org", "bad..name", "A", "192.0.2.3");
    let listing = client.list_rrsets(&zone()).await.unwrap();

    let mut skipped: Vec<(String, String, SkipReason)> = listing
        .skipped
        .iter()
        .map(|s| (s.name.as_str().to_owned(), s.type_name.clone(), s.reason))
        .collect();
    skipped.sort_by_key(|s| format!("{s:?}"));
    let mut expected = vec![
        (
            "example.org.".to_owned(),
            "SVCB".to_owned(),
            SkipReason::NotPlainRecords,
        ),
        (
            "example.org.".to_owned(),
            "FORWARD".to_owned(),
            SkipReason::UnknownType,
        ),
        (
            "example.org.".to_owned(),
            "A".to_owned(),
            SkipReason::UnsupportedName,
        ),
    ];
    expected.sort_by_key(|s| format!("{s:?}"));
    assert_eq!(skipped, expected);

    let find = |owner: &str, rtype: RecordType| {
        listing
            .rrsets
            .iter()
            .find(|s| s.name() == &dn(owner) && s.rtype() == rtype)
            .unwrap_or_else(|| panic!("{owner} {rtype} missing: {listing:?}"))
    };
    assert_eq!(
        find("example.org", RecordType::A),
        &rr("example.org", RecordType::A, &["192.0.2.1"])
    );
    let www: Vec<(String, bool)> = find("www.example.org", RecordType::A)
        .records()
        .iter()
        .map(|d| (d.as_str().to_owned(), d.is_canonical()))
        .collect();
    assert_eq!(
        www,
        [
            ("192.0.2.2".to_owned(), true),
            ("not an address".to_owned(), false)
        ]
    );
    assert_eq!(
        find("example.org", RecordType::TXT),
        &rr("example.org", RecordType::TXT, &["\"plain\"", "\"quoted\""])
    );
    for set in [
        rr(
            "mail.example.org",
            RecordType::CNAME,
            &["mx10.example.org."],
        ),
        rr("sub.example.org", RecordType::NS, &["ns1.example.net."]),
        rr("example.org", RecordType::MX, &["10 mail.example.org."]),
        rr(
            "_sip._udp.example.org",
            RecordType::SRV,
            &["1 5 5060 sip.example.org."],
        ),
        rr(
            "caa.example.org",
            RecordType::CAA,
            &["0 issue \"ca.example.net\""],
        ),
        rr("h.example.org", RecordType::HTTPS, &["1 . alpn=\"h2\""]),
        zone_ns(),
    ] {
        assert_eq!(find(set.name().as_str(), set.rtype()), &set);
    }
    for (owner, rtype, text) in [
        ("example.org", RecordType::HTTPS, "."),
        ("_x._udp.example.org", RecordType::SRV, "sip.example.org."),
        ("tlsa.example.org", RecordType::TLSA, "3 1 1 00"),
    ] {
        let set = find(owner, rtype);
        assert_eq!(set.records().len(), 1);
        assert_eq!(set.records()[0].as_str(), text);
        assert!(!set.records()[0].is_canonical(), "{owner} {rtype}");
    }
    assert_eq!(listing.rrsets.len(), 13, "{listing:?}");
    // A listing writes nothing.
    assert_eq!(record_writes(&mock), 0);
}

/// A listing that is not complete fails, for `list_rrsets` and for the read of every record
/// operation; no write is started on the strength of one.
#[tokio::test]
async fn regru_truncated_rrset_listing_is_protocol() {
    let (mock, client) = setup().await;
    mock.control()
        .add_record("example.org", "www", "A", "192.0.2.1");
    let set = rr("www.example.org", RecordType::A, &["192.0.2.2"]);
    let bodies = [
        domain_ok(json!({})),
        domain_ok(json!({"rrs": null})),
        domain_ok(json!({"rrs": [{"rectype": "A", "content": "192.0.2.1"}]})),
        domain_ok(json!({"rrs": [{"subname": "www", "content": "192.0.2.1"}]})),
        r#"{"result":"success","answer":{"domains":[{"dname":"example.org","result":"success","rrs":[{"subname":"#
            .to_owned(),
        // Another domain's records.
        json!({"result": "success", "answer": {"domains": [
            {"dname": "example.net", "result": "success", "rrs": []}
        ]}})
        .to_string(),
    ];
    for body in bodies {
        mock.faults()
            .push(Fault::on("POST", READ).respond(200, body.clone()));
        let e = client.list_rrsets(&zone()).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
        mock.faults()
            .push(Fault::on("POST", READ).respond(200, body.clone()));
        let e = client
            .get_rrset(&zone(), set.name(), RecordType::A)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
        mock.faults()
            .push(Fault::on("POST", READ).respond(200, body.clone()));
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
        mock.faults()
            .push(Fault::on("POST", READ).respond(200, body.clone()));
        let e = client
            .delete_rrset(&zone(), set.name(), RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
    }
    assert_eq!(record_writes(&mock), 0);
    assert_eq!(stored(&mock, "www", "A"), ["192.0.2.1"]);
    mock.faults()
        .push(Fault::on("POST", READ).oversized_body(200, 5 * 1024 * 1024));
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

/// Records at other names, of other types at the same name, and at names that only share a
/// prefix or a suffix are untouched by every record operation; every removal names the exact
/// name and type.
#[tokio::test]
async fn regru_record_operations_touch_only_their_rrset() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for (sub, rtype, content) in [
        ("www", "TXT", "192.0.2.1"),
        ("www", "AAAA", "2001:db8::1"),
        // Not a CNAME: a CNAME next to other data is refused before any write
        // (`regru_cname_next_to_other_data_is_refused`).
        ("www", "MX", "10 mail.example.org."),
        ("alias", "CNAME", "www.example.org."),
        ("www2", "A", "192.0.2.1"),
        ("a.www", "A", "192.0.2.1"),
        ("@", "A", "192.0.2.1"),
        ("*", "A", "192.0.2.1"),
    ] {
        control.add_record("example.org", sub, rtype, content);
    }
    let others = control.records();
    let www = "www.example.org";
    let set = rr(www, RecordType::A, &["192.0.2.1", "192.0.2.2"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let replaced = rr(www, RecordType::A, &["192.0.2.3"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &replaced, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert_eq!(control.records(), others);
    for request in mock.log().matching(Some("POST"), REMOVE) {
        let input = input_of(&request);
        assert_eq!(input["subdomain"], "www", "{input}");
        assert_eq!(input["record_type"], "A", "{input}");
    }
    assert_eq!(mock.log().count(Some("POST"), REMOVE), 3);
}

/// The zone's listing shows every record at the name, so data next to a CNAME, and a CNAME next
/// to other data, is refused after the read and before any write (RFC 1034 section 3.6.2). A
/// CNAME at another name does not count.
#[tokio::test]
async fn regru_cname_next_to_other_data_is_refused() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_record("example.org", "www", "CNAME", "target.example.net.");
    control.add_record("example.org", "other", "CNAME", "target.example.net.");
    let before = control.records();
    for rtype in [RecordType::A, RecordType::AAAA, RecordType::TXT] {
        let text = match rtype {
            RecordType::A => "192.0.2.1",
            RecordType::AAAA => "2001:db8::1",
            _ => "\"v\"",
        };
        let set = rr("www.example.org", rtype, &[text]);
        let err = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{rtype}: {err}");
        assert_eq!(record_writes(&mock), 0, "{rtype}");
    }
    assert_eq!(control.records(), before);
    // At a name without a CNAME the same write goes through.
    let set = rr("www2.example.org", RecordType::A, &["192.0.2.1"]);
    assert_eq!(
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
        SetOutcome::Created
    );
    // The other direction: a CNAME where there is data, the zone's apex (which holds the zone's
    // NS set) included.
    let writes = record_writes(&mock);
    for owner in ["www2.example.org", "example.org"] {
        let cname = rr(owner, RecordType::CNAME, &["target.example.net."]);
        let err = client
            .set_rrset(&zone(), &cname, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{owner}: {err}");
    }
    assert_eq!(record_writes(&mock), writes);
    // A CNAME is one record: replacing it removes the old target and adds the new one.
    let other = rr(
        "other.example.org",
        RecordType::CNAME,
        &["new.example.net."],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &other, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, "other", "CNAME"), ["new.example.net."]);
}

/// A replacement creates every missing record before it removes any surplus one. A failure after
/// the creates leaves a superset of both ends, never a subset; a failure among the creates leaves
/// every old record; a repeat completes the change, and the one after that changes nothing.
#[tokio::test]
async fn regru_replacement_creates_before_it_deletes() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.add_record("example.org", "www", "A", "192.0.2.1");
    control.add_record("example.org", "www", "A", "192.0.2.2");
    let wanted = rr(www, RecordType::A, &["192.0.2.2", "192.0.2.3", "192.0.2.4"]);

    // The first removal fails: every new record is there, the old one too.
    mock.faults().push(Fault::on("POST", REMOVE).status(502));
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(
        stored(&mock, "www", "A"),
        ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]
    );
    let order: Vec<String> = mock
        .log()
        .entries()
        .iter()
        .map(|r| r.path.clone())
        .filter(|p| p != READ)
        .collect();
    assert_eq!(order, [ADD_A, ADD_A, REMOVE]);
    // The repeat sends only the remaining difference.
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        stored(&mock, "www", "A"),
        ["192.0.2.2", "192.0.2.3", "192.0.2.4"]
    );
    assert_eq!(mock.log().count(Some("POST"), ADD_A), 2);
    assert_eq!(mock.log().count(Some("POST"), REMOVE), 2);
    let before = record_writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(record_writes(&mock), before);

    // The second create fails: nothing is removed.
    let next = rr(www, RecordType::A, &["192.0.2.5", "192.0.2.6"]);
    mock.faults()
        .push(Fault::on("POST", ADD_A).skip(1).status(502));
    let e = client
        .set_rrset(&zone(), &next, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(
        stored(&mock, "www", "A"),
        ["192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"]
    );
    assert_eq!(mock.log().count(Some("POST"), REMOVE), 2);
    assert_eq!(
        client.set_rrset(&zone(), &next, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, "www", "A"), ["192.0.2.5", "192.0.2.6"]);
}

/// A record whose content is empty or blank is never removed: a removal without a content would
/// remove every record of the type at the name. A plan that would remove one is refused with
/// `Rejected` before any write, so a replacement does not stop after its creates and a delete does
/// not stop after its first removals: nothing is created and nothing is removed.
#[tokio::test]
async fn regru_blank_content_is_never_removed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    // Also blank: a content of nothing but double quotes, which the API, which strips quotes
    // around a text, might take as no content.
    for (sub, blank) in [("www", " "), ("mail", ""), ("q", "\"\""), ("q2", " \" \" ")] {
        let owner = format!("{sub}.example.org");
        control.add_record("example.org", sub, "A", "192.0.2.1");
        control.add_record("example.org", sub, "A", blank);
        let before = stored(&mock, sub, "A");
        let wanted = rr(&owner, RecordType::A, &["192.0.2.2"]);
        let e = client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap_err();
        assert!(matches!(e, Error::Rejected { .. }), "{sub}: {e:?}");
        assert_eq!(record_writes(&mock), 0, "{sub}");
        let e = client
            .delete_rrset(&zone(), &dn(&owner), RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        assert!(matches!(e, Error::Rejected { .. }), "{sub}: {e:?}");
        assert_eq!(record_writes(&mock), 0, "{sub}");
        assert_eq!(stored(&mock, sub, "A"), before, "{sub}");
    }
}

/// A removal the API answered `success` but did not apply is not reported as done: the client
/// reads the zone again and the record is still there. The repeat converges.
#[tokio::test]
async fn regru_record_removal_unconfirmed_is_protocol() {
    let (mock, client) = setup().await;
    mock.control()
        .add_record("example.org", "www", "A", "192.0.2.1");
    mock.faults()
        .push(Fault::on("POST", REMOVE).respond(200, domain_ok(json!({}))));
    let e = client
        .delete_rrset(&zone(), &dn("www.example.org"), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(stored(&mock, "www", "A"), ["192.0.2.1"]);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn("www.example.org"), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
}

/// Two clients sharing a `Context` write one name at once, the first create delayed: the second
/// waits for the lock and sees the first one's rrset, so `Expect::Absent` fails for it. Without
/// the name lock both would read "no rrset" and both report `Created`.
#[tokio::test]
async fn regru_concurrent_record_writes_are_serialized() {
    let mock = RegruMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, PASSWORD, &ctx);
    let b = client_with(&mock, PASSWORD, &ctx);
    mock.faults()
        .push(Fault::on("POST", ADD_A).delay(Duration::from_millis(300)));
    let one = rr("www.example.org", RecordType::A, &["192.0.2.1"]);
    let two = rr("www.example.org", RecordType::A, &["192.0.2.2"]);
    let zone = zone();
    let (ra, rb) = tokio::join!(
        a.set_rrset(&zone, &one, Expect::Absent),
        b.set_rrset(&zone, &two, Expect::Absent),
    );
    let results = [ra, rb];
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Ok(SetOutcome::Created)))
            .count(),
        1,
        "{results:?}"
    );
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Err(e) if e.kind() == ErrorKind::PreconditionFailed))
            .count(),
        1,
        "{results:?}"
    );
    assert_eq!(mock.control().contents("example.org", "www", "A").len(), 1);
}

/// Every record write is sent once: a 502, a 429 and a 401 on each add function and on the
/// removal are the operation's error, with exactly one request of that kind each time.
#[tokio::test]
async fn regru_record_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let cases = [
        (ADD_A, rr("a.example.org", RecordType::A, &["192.0.2.1"])),
        (
            ADD_AAAA,
            rr("a.example.org", RecordType::AAAA, &["2001:db8::1"]),
        ),
        (ADD, rr("a.example.org", RecordType::TXT, &["\"abc\""])),
    ];
    for (path, set) in &cases {
        for (n, (fault, kind)) in [
            (Fault::on("POST", path).status(502), ErrorKind::Transient),
            (
                Fault::on("POST", path).rate_limited("1"),
                ErrorKind::RateLimited,
            ),
            (Fault::on("POST", path).status(401), ErrorKind::Auth),
        ]
        .into_iter()
        .enumerate()
        {
            mock.faults().push(fault);
            let e = client
                .set_rrset(&zone(), set, Expect::Any)
                .await
                .unwrap_err();
            assert_eq!(e.kind(), kind, "{path}: {e:?}");
            assert_eq!(mock.log().count(Some("POST"), path), n + 1, "{path}");
        }
        assert_eq!(
            client.set_rrset(&zone(), set, Expect::Any).await.unwrap(),
            SetOutcome::Created
        );
        assert_eq!(mock.log().count(Some("POST"), path), 4, "{path}");
    }
    for (n, (fault, kind)) in [
        (Fault::on("POST", REMOVE).status(502), ErrorKind::Transient),
        (
            Fault::on("POST", REMOVE).rate_limited("1"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("POST", REMOVE).status(401), ErrorKind::Auth),
    ]
    .into_iter()
    .enumerate()
    {
        mock.faults().push(fault);
        let e = client
            .delete_rrset(&zone(), &dn("a.example.org"), RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(mock.log().count(Some("POST"), REMOVE), n + 1);
    }
    assert_eq!(stored(&mock, "a", "A"), ["192.0.2.1"]);
}

/// The record requests as the documentation describes them: `zone/add_alias` and
/// `zone/add_aaaa` with `subdomain` and `ipaddr`, `zone/add_txt` with `subdomain` and `text`,
/// `zone/remove_record` with `subdomain`, `record_type` and `content`; no TTL, no priority, the
/// credentials as form fields of their own. The requests of the other types are in
/// `regru_observed_types_request_shapes`.
#[tokio::test]
async fn regru_record_request_shapes() {
    let (mock, client) = setup().await;
    for set in [
        rr("example.org", RecordType::A, &["192.0.2.1"]),
        rr("*.example.org", RecordType::AAAA, &["2001:db8::1"]),
        rr("www.example.org", RecordType::TXT, &["\"abc\""]),
    ] {
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap();
        client
            .delete_rrset(&zone(), set.name(), set.rtype(), Expect::Any)
            .await
            .unwrap();
    }
    let input = |path: &str| {
        let requests = mock.log().matching(Some("POST"), path);
        requests.iter().map(input_of).collect::<Vec<Value>>()
    };
    let domains = json!([{"dname": "example.org"}]);
    assert_eq!(
        input(ADD_A),
        [
            json!({"domains": domains, "subdomain": "@", "ipaddr": "192.0.2.1", "output_content_type": "plain"})
        ]
    );
    assert_eq!(
        input(ADD_AAAA),
        [
            json!({"domains": domains, "subdomain": "*", "ipaddr": "2001:db8::1", "output_content_type": "plain"})
        ]
    );
    assert_eq!(
        input(ADD),
        [
            json!({"domains": domains, "subdomain": "www", "text": "abc", "output_content_type": "plain"})
        ]
    );
    assert_eq!(
        input(REMOVE),
        [
            json!({"domains": domains, "subdomain": "@", "record_type": "A", "content": "192.0.2.1", "output_content_type": "plain"}),
            json!({"domains": domains, "subdomain": "*", "record_type": "AAAA", "content": "2001:db8::1", "output_content_type": "plain"}),
            json!({"domains": domains, "subdomain": "www", "record_type": "TXT", "content": "abc", "output_content_type": "plain"}),
        ]
    );
    for request in mock.log().entries() {
        assert!(request.query.is_none(), "{request:?}");
        let form = form_of(&request);
        let keys: Vec<&str> = form.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["username", "password", "input_format", "input_data"]);
    }
}

/// Design item 21. The requests of the five types observed on 2026-12-06, field for field as
/// the probe sent them, and their removals: by content alone for a CNAME and a CAA record, with
/// the listed `prio` as `priority` for an MX, an NS and an SRV record, without which the API
/// finds nothing (the mock answers `RR_NOT_FOUND` as the API did).
#[tokio::test]
async fn regru_observed_types_request_shapes() {
    let (mock, client) = setup().await;
    let sets = [
        rr("c.example.org", RecordType::CNAME, &["target.example.net."]),
        rr("x.example.org", RecordType::MX, &["10 mx.example.net."]),
        rr("n.example.org", RecordType::NS, &["ns.example.net."]),
        rr(
            "_sip._tcp.label.example.org",
            RecordType::SRV,
            &["10 20 5060 sip.example.net."],
        ),
        rr(
            "a.example.org",
            RecordType::CAA,
            &["0 issue \"letsencrypt.org\""],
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
        assert_eq!(
            client
                .get_rrset(&zone(), set.name(), set.rtype())
                .await
                .unwrap()
                .as_ref(),
            Some(set)
        );
    }
    let input = |path: &str| {
        let requests = mock.log().matching(Some("POST"), path);
        requests.iter().map(input_of).collect::<Vec<Value>>()
    };
    let domains = json!([{"dname": "example.org"}]);
    assert_eq!(
        input(ADD_CNAME),
        [
            json!({"domains": domains, "subdomain": "c", "canonical_name": "target.example.net.", "output_content_type": "plain"})
        ]
    );
    assert_eq!(
        input(ADD_MX),
        [
            json!({"domains": domains, "subdomain": "x", "mail_server": "mx.example.net.", "priority": 10, "output_content_type": "plain"})
        ]
    );
    assert_eq!(
        input(ADD_NS),
        [
            json!({"domains": domains, "subdomain": "n", "dns_server": "ns.example.net.", "record_number": 1, "output_content_type": "plain"})
        ]
    );
    // `service` is the whole owner name below the zone; there is no `subdomain`.
    assert_eq!(
        input(ADD_SRV),
        [
            json!({"domains": domains, "service": "_sip._tcp.label", "priority": 10, "weight": 20, "target": "sip.example.net.", "port": 5060, "output_content_type": "plain"})
        ]
    );
    assert_eq!(
        input(ADD_CAA),
        [
            json!({"domains": domains, "subdomain": "a", "flags": 0, "tag": "issue", "value": "letsencrypt.org", "output_content_type": "plain"})
        ]
    );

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
    assert!(mock.control().records().is_empty());
    assert_eq!(
        input(REMOVE),
        [
            json!({"domains": domains, "subdomain": "c", "record_type": "CNAME", "content": "target.example.net.", "output_content_type": "plain"}),
            json!({"domains": domains, "subdomain": "x", "record_type": "MX", "content": "mx.example.net.", "priority": 10, "output_content_type": "plain"}),
            json!({"domains": domains, "subdomain": "n", "record_type": "NS", "content": "ns.example.net.", "priority": 1, "output_content_type": "plain"}),
            json!({"domains": domains, "subdomain": "_sip._tcp.label", "record_type": "SRV", "content": "20 5060 sip.example.net.", "priority": 10, "output_content_type": "plain"}),
            json!({"domains": domains, "subdomain": "a", "record_type": "CAA", "content": "0 issue \"letsencrypt.org\"", "output_content_type": "plain"}),
        ]
    );
}

/// HTTPS as it was observed on 2026-12-06: listed as `<target> "<value>"` with the priority in
/// `prio`. The client reads that form as `<prio> <target> <value>` and writes nothing: a set and
/// a delete are refused before any request.
#[tokio::test]
async fn regru_https_is_read_and_not_written() {
    let (mock, client) = setup().await;
    let owner = dn("h.example.org");
    mock.control()
        .add_record_with_prio("example.org", "h", "HTTPS", ". \"alpn=h2\"", 1);
    let listed = rr("h.example.org", RecordType::HTTPS, &["1 . alpn=\"h2\""]);
    assert_eq!(
        client
            .get_rrset(&zone(), &owner, RecordType::HTTPS)
            .await
            .unwrap(),
        Some(listed.clone())
    );
    let requests = mock.log().len();
    let other = rr("h.example.org", RecordType::HTTPS, &["1 . alpn=\"h3\""]);
    for set in [&listed, &other] {
        let e = client
            .set_rrset(&zone(), set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{e:?}");
    }
    let e = client
        .delete_rrset(&zone(), &owner, RecordType::HTTPS, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{e:?}");
    assert_eq!(mock.log().len(), requests);
    assert_eq!(mock.control().records().len(), 1);
}

/// A removal that takes more than the record it named is not reported as success. The live API
/// was observed to match a content exactly in the one case tried; the mock is switched to match
/// loosely (a content that begins with the given one, letter case ignored) to show what the
/// client does if the API ever does: after each removal it looks for the other records it had
/// read, and a missing one is `Protocol` with `maybe_applied`, at both levels.
#[tokio::test]
async fn regru_removal_that_takes_more_is_reported() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_loose_removal(true);

    // TXT value level: removing `abc` also takes `abcdef` and `ABC`.
    for content in ["abc", "abcdef", "other"] {
        control.add_record("example.org", SUB, "TXT", content);
    }
    let e = remove(&client, "abc").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(e.maybe_applied());
    assert!(format!("{e}").contains("removed more"), "{e}");
    assert_eq!(control.txt("example.org", SUB), ["other"]);
    // A removal that takes only its own record passes, with the switch on.
    control.add_record("example.org", SUB, "TXT", "xyz");
    assert_eq!(
        remove(&client, "xyz").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.txt("example.org", SUB), ["other"]);

    // Record level: a replacement removes `192.0.2.1`, which takes `192.0.2.10` with it.
    let www = "www.example.org";
    control.add_record("example.org", "www", "A", "192.0.2.1");
    control.add_record("example.org", "www", "A", "192.0.2.10");
    let wanted = rr(www, RecordType::A, &["192.0.2.10"]);
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(e.maybe_applied());
    assert!(stored(&mock, "www", "A").is_empty());
    // The repeat starts from the zone as it is and converges.
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Created
    );

    // A delete of a whole rrset removes its records one by one; the ones a removal of this
    // operation took legitimately are not counted as lost, and with exact matching nothing is.
    control.set_loose_removal(false);
    for content in ["192.0.2.1", "192.0.2.2", "192.0.2.3"] {
        control.add_record("example.org", "three", "A", content);
    }
    assert_eq!(
        client
            .delete_rrset(
                &zone(),
                &dn("three.example.org"),
                RecordType::A,
                Expect::Any
            )
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    for value in ["one", "two", "three"] {
        add(&client, value).await.unwrap();
    }
    for value in ["one", "two", "three"] {
        remove(&client, value).await.unwrap();
    }
    assert_eq!(control.txt("example.org", SUB), ["other"]);
}

/// A removal that takes another record of the name and type and leaves the one it named is
/// reported as the loss it is (`Protocol` with `maybe_applied`), not as a removal that did not
/// happen, at both levels. The mock answers `success` and, in a hook, removes the other record
/// and keeps the named one.
#[tokio::test]
async fn regru_removal_that_takes_another_and_keeps_the_named_is_a_loss() {
    let (mock, client) = setup().await;
    let control = mock.control();

    // TXT value level.
    for content in ["named", "sibling"] {
        control.add_record("example.org", SUB, "TXT", content);
    }
    let hook = control.clone();
    mock.faults().push(
        Fault::on("POST", REMOVE)
            .run(move || {
                hook.remove_records("example.org", SUB, "TXT");
                hook.add_record("example.org", SUB, "TXT", "named");
            })
            .respond(200, domain_ok(json!({}))),
    );
    let e = remove(&client, "named").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert!(format!("{e}").contains("removed more"), "{e}");
    assert_eq!(control.txt("example.org", SUB), ["named"]);

    // Record level: a delete of a set of two removes the first record named.
    let www = dn("www.example.org");
    for content in ["192.0.2.1", "192.0.2.2"] {
        control.add_record("example.org", "www", "A", content);
    }
    let hook = control.clone();
    mock.faults().push(
        Fault::on("POST", REMOVE)
            .run(move || {
                hook.remove_records("example.org", "www", "A");
                hook.add_record("example.org", "www", "A", "192.0.2.1");
            })
            .respond(200, domain_ok(json!({}))),
    );
    let e = client
        .delete_rrset(&zone(), &www, RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert!(format!("{e}").contains("removed more"), "{e}");
    assert_eq!(stored(&mock, "www", "A"), ["192.0.2.1"]);
}

/// An MX, an NS or an SRV record is identified by its content and its `prio` together: two MX
/// records with one exchange and different preferences are two values, a replacement removes
/// exactly the one that goes, and a record listed without a readable `prio` cannot be removed,
/// which is found before any write.
#[tokio::test]
async fn regru_priority_is_part_of_what_a_removal_names() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let owner = "x.example.org";
    let both = rr(
        owner,
        RecordType::MX,
        &["10 mx.example.net.", "20 mx.example.net."],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &both, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let one = rr(owner, RecordType::MX, &["20 mx.example.net."]);
    assert_eq!(
        client
            .set_rrset(&zone(), &one, Expect::Matches(&both))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let left: Vec<(String, u32)> = control
        .records()
        .into_iter()
        .map(|r| (r.content, r.prio))
        .collect();
    assert_eq!(left, [("mx.example.net.".to_owned(), 20)]);
    let removes = mock.log().matching(Some("POST"), REMOVE);
    assert_eq!(removes.len(), 1);
    assert_eq!(input_of(&removes[0])["priority"], 10);

    // A removal the API answers "nothing found" while the record is listed (here: the listing
    // states another `prio` than the API matches) is not reported as done.
    mock.faults().push(Fault::on("POST", REMOVE).respond(
        200,
        domain_error("RR_NOT_FOUND", "12345|x|MX||mx.example.net."),
    ));
    let e = client
        .delete_rrset(&zone(), &dn(owner), RecordType::MX, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(control.records().len(), 1);

    // A listing without `prio` for such a record: the value is not readable, and a plan that
    // would remove the record is refused before any write.
    let writes = record_writes(&mock);
    mock.faults().push(Fault::on("POST", READ).times(3).respond(
        200,
        domain_ok(json!({"rrs": [
            {"subname": "x", "rectype": "MX", "content": "mx.example.net."},
        ]})),
    ));
    let read = client
        .get_rrset(&zone(), &dn(owner), RecordType::MX)
        .await
        .unwrap()
        .unwrap();
    assert!(!read.records()[0].is_canonical());
    for result in [
        client
            .delete_rrset(&zone(), &dn(owner), RecordType::MX, Expect::Any)
            .await
            .map(|o| format!("{o:?}")),
        client
            .set_rrset(&zone(), &both, Expect::Any)
            .await
            .map(|o| format!("{o:?}")),
    ] {
        let e = result.unwrap_err();
        assert!(matches!(e, Error::Rejected { .. }), "{e:?}");
        assert!(!e.maybe_applied());
    }
    assert_eq!(record_writes(&mock), writes);
}

/// An NS record gets a record number no NS record of the name has, from 1 up: the number is what
/// the listing calls `prio`, and what a removal has to name.
#[tokio::test]
async fn regru_ns_records_are_numbered() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let owner = "n.example.org";
    control.add_record_with_prio("example.org", "n", "NS", "ns2.example.net.", 2);
    let wanted = rr(
        owner,
        RecordType::NS,
        &["ns1.example.net.", "ns2.example.net.", "ns3.example.net."],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let mut numbers: Vec<(String, u32)> = control
        .records()
        .into_iter()
        .map(|r| (r.content, r.prio))
        .collect();
    numbers.sort();
    assert_eq!(
        numbers,
        [
            ("ns1.example.net.".to_owned(), 1),
            ("ns2.example.net.".to_owned(), 2),
            ("ns3.example.net.".to_owned(), 3),
        ]
    );
    // The removal of the middle one names its number.
    let fewer = rr(
        owner,
        RecordType::NS,
        &["ns1.example.net.", "ns3.example.net."],
    );
    client
        .set_rrset(&zone(), &fewer, Expect::Any)
        .await
        .unwrap();
    let removes = mock.log().matching(Some("POST"), REMOVE);
    assert_eq!(removes.len(), 1);
    assert_eq!(input_of(&removes[0])["content"], "ns2.example.net.");
    assert_eq!(input_of(&removes[0])["priority"], 2);
    // The zone's own NS set is listed and read, and not written.
    assert_eq!(
        client
            .get_rrset(&zone(), &zone(), RecordType::NS)
            .await
            .unwrap(),
        Some(zone_ns())
    );
}

/// A create is confirmed by a read for every type: an add the API answered `success` that the
/// listing does not show is `Protocol`, and the repeat converges.
#[tokio::test]
async fn regru_record_create_unconfirmed_is_protocol() {
    let (mock, client) = setup().await;
    for (path, set) in [
        (ADD_A, rr("u.example.org", RecordType::A, &["192.0.2.1"])),
        (
            ADD_MX,
            rr("u.example.org", RecordType::MX, &["10 mx.example.net."]),
        ),
        (
            ADD_CAA,
            rr(
                "u.example.org",
                RecordType::CAA,
                &["0 issue \"ca.example.net\""],
            ),
        ),
    ] {
        mock.faults()
            .push(Fault::on("POST", path).respond(200, domain_ok(json!({}))));
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{path}: {e:?}");
        assert!(e.maybe_applied());
        assert_eq!(
            client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
            SetOutcome::Created,
            "{path}"
        );
    }
}

/// Design item 24 and the other codes observed on 2026-12-06. A zone under a top-level domain the
/// registrar does not serve is answered `INVALID_DOMAIN_NAME_FORMAT` and a name the account does
/// not hold `DOMAIN_NOT_FOUND` (both the mock's own answers, worded as observed): each is "zone
/// not found" for `check` and for every operation. `IP_INVALID` is `InvalidInput` with its code.
#[tokio::test]
async fn regru_observed_error_codes() {
    let (mock, client) = setup().await;
    for missing in ["nosuch.invalid", "nosuch-example.ru"] {
        let missing = dn(missing);
        let report = client.check([&missing]).await.unwrap();
        assert!(report.credentials_verified);
        assert!(!report.zones[0].found && report.zones[0].detail.is_none());
        let e = client
            .get_rrset(&missing, &missing, RecordType::A)
            .await
            .unwrap_err();
        assert!(matches!(e, Error::ZoneNotFound { .. }), "{missing}: {e:?}");
        let e = client.list_rrsets(&missing).await.unwrap_err();
        assert!(matches!(e, Error::ZoneNotFound { .. }), "{missing}: {e:?}");
        let e = client
            .add_txt_value(&missing, &missing, &txt("AAA"), None)
            .await
            .unwrap_err();
        assert!(matches!(e, Error::ZoneNotFound { .. }), "{missing}: {e:?}");
    }
    assert_eq!(record_writes(&mock), 0);
    // The client sends only addresses, so the API's answer for text that is none is injected,
    // in the entry of the domain as it was observed.
    mock.faults().push(
        Fault::on("POST", ADD_A).respond(200, domain_error("IP_INVALID", "Invalid IP address")),
    );
    let e = client
        .set_rrset(
            &zone(),
            &rr("e.example.org", RecordType::A, &["192.0.2.1"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("IP_INVALID"));
}

/// The rate refusal as it was observed on 2026-12-06: status 200, the code at the top level of
/// the answer, no header that states a wait. It is `RateLimited` without a wait, and the client
/// sends nothing more: not a repeat of a read, which a transport-level failure would get, and not
/// the rest of the operation. A request during a refusal appeared to prolong it.
#[tokio::test]
async fn regru_rate_refusal_is_never_repeated() {
    let (mock, client) = setup().await;
    let refusal = || {
        json!({
            "charset": "utf-8", "error_code": "IP_EXCEEDED_ALLOWED_CONNECTION_RATE",
            "error_params": {"command_name": "nop"},
            "error_text": "IP exceeded allowed connection rate",
            "messagestore": null, "result": "error",
        })
        .to_string()
    };
    // The credentials call: one request, no zone call after it.
    mock.faults()
        .push(Fault::on("POST", NOP).times(5).respond(200, refusal()));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), None);
    assert!(!e.maybe_applied());
    assert_eq!(mock.log().len(), 1);
    mock.faults().clear();

    // A read: one request.
    mock.faults()
        .push(Fault::on("POST", READ).times(5).respond(200, refusal()));
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(mock.log().count(Some("POST"), READ), 1);
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(mock.log().count(Some("POST"), READ), 2);
    assert_eq!(writes(&mock), 0);
    mock.faults().clear();

    // The read that confirms an add: the add was sent, so the outcome is not known, and nothing
    // follows the refusal.
    mock.faults().push(
        Fault::on("POST", READ)
            .skip(1)
            .times(5)
            .respond(200, refusal()),
    );
    let before = mock.log().len();
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert!(e.maybe_applied());
    assert_eq!(mock.log().len(), before + 3);
    mock.faults().clear();
    // The repeat, once the refusal is over, finds the value.
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );

    // The same code in the entry of a domain, and the account's code.
    for body in [
        domain_error("IP_EXCEEDED_ALLOWED_CONNECTION_RATE", "slow down"),
        top_error("ACCOUNT_EXCEEDED_ALLOWED_CONNECTION_RATE", "slow down"),
    ] {
        mock.faults()
            .push(Fault::on("POST", REMOVE).times(5).respond(200, body));
        let removes = mock.log().count(Some("POST"), REMOVE);
        let e = remove(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
        assert_eq!(mock.log().count(Some("POST"), REMOVE), removes + 1);
        mock.faults().clear();
    }
}

/// A renderer that answers the reads like the API, with `rrs` as the zone's records, and every
/// other request with `errors`.
fn reads_with(errors: Render, rrs: Value) -> Render {
    Arc::new(move |e: &Echoed| {
        let body = if e.path.ends_with("/zone/get_resource_records") {
            domain_ok(json!({ "rrs": rrs }))
        } else if e.path.ends_with("/zone/nop") {
            domain_ok(json!({}))
        } else if e.path.ends_with("/nop") {
            json!({"result": "success", "answer": {"login": "u", "user_id": "1"}}).to_string()
        } else {
            return errors(e);
        };
        (
            StatusCode::OK,
            axum::Json(serde_json::from_str::<Value>(&body).unwrap()),
        )
            .into_response()
    })
}

/// The record-level writes against an echo that quotes every request back, for every dialect,
/// as an HTTP error and as the API's own envelope: an A create, an AAAA create, a TXT create and
/// a removal each reach the echo, and no canary is in the error.
#[tokio::test]
async fn regru_secret_echo_record_level() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    let existing = json!([{"subname": "www", "rectype": "A", "content": "192.0.2.1"}]);
    for dialect in dialects() {
        let mut renders: Vec<(String, u16, Render)> = [400, 401, 403, 500]
            .into_iter()
            .map(|status| (format!("{status}"), status, dialect.render.clone()))
            .collect();
        for style in styles(dialect.name) {
            renders.push((
                format!("{style:?} domain"),
                200,
                envelope(Level::Domain, "ECHO_ERROR", style),
            ));
            renders.push((
                format!("{style:?} top"),
                200,
                envelope(Level::Top, "ECHO_ERROR", style),
            ));
        }
        for (what, status, render) in renders {
            // One echo per rendering, every write against it: fewer listeners and connections.
            echo.reset(
                dialect
                    .echo(status)
                    .render(reads_with(render.clone(), existing.clone())),
            );
            let client = echo_client(&echo, &ctx);
            let www = "www.example.org";
            for (op, path) in [
                ("a", ADD_A),
                ("aaaa", ADD_AAAA),
                ("txt", ADD),
                ("remove", REMOVE),
            ] {
                let label = format!("{} {:?} {what} {op}", dialect.name, dialect.spelling);
                let result = match op {
                    "a" => client
                        .set_rrset(
                            &zone(),
                            &rr(www, RecordType::A, &["192.0.2.2"]),
                            Expect::Any,
                        )
                        .await
                        .map(|o| format!("{o:?}")),
                    "aaaa" => client
                        .set_rrset(
                            &zone(),
                            &rr(www, RecordType::AAAA, &["2001:db8::1"]),
                            Expect::Any,
                        )
                        .await
                        .map(|o| format!("{o:?}")),
                    "txt" => client
                        .set_rrset(
                            &zone(),
                            &rr(www, RecordType::TXT, &["\"AAA\""]),
                            Expect::Any,
                        )
                        .await
                        .map(|o| format!("{o:?}")),
                    _ => client
                        .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
                        .await
                        .map(|o| format!("{o:?}")),
                };
                let text = match result {
                    Ok(outcome) => panic!("{label}: the echo accepted a write: {outcome}"),
                    Err(e) => format!("{e} | {e:?} | {client:?}"),
                };
                assert!(
                    text.contains(REDACTED),
                    "{label}: the echo did not reach the error: {text}"
                );
                assert_clean(&label, &text, &[CANARY_PASSWORD, CANARY_KEY]);
                assert_eq!(echo.log().count(Some("POST"), path), 1, "{label}");
            }
        }
    }
}

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------
//
// The procedure is `TESTING_PROVIDERS.md`. Every request costs the interval of the client's
// pacing (`min_request_interval_ms`, 3000 ms by default): the API refuses bursts, and a refusal
// lasts long and is prolonged by every request sent during it. So no test repeats a request
// after a rate refusal, and a cleanup stops at the first one.

/// The connection check, the listings and `get_soa`; writes nothing (`common::live::read_only`).
/// Four requests: a few seconds.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_regru_read_only() {
    common::live::read_only(ProviderId::Regru).await;
}

/// The steps of `live_regru_read_only` against the mock, `get_soa` among them: four reads.
#[tokio::test]
async fn regru_read_only_holds_against_the_mock() {
    let (mock, client) = setup().await;
    common::live::read_only_at(&client, &zone(), || mock.log().len()).await;
    assert_eq!(mock.log().count(Some("POST"), READ), 2, "{:?}", mock.log());
    assert_eq!(mock.log().len(), 4, "{:?}", mock.log());
}

/// A zone the account does not hold, an AAAA and an NS set, the bounds of the TTL
/// (`common::live::probes`; the TTL cannot be set, so that part does not run). About 20
/// requests: about a minute.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_regru_probes() {
    common::live::probes(ProviderId::Regru).await;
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

/// True for a rate refusal, after which no request may follow; a refusal is also noted
/// (`common::live::note`): the API answers one with a `200`, which the request log does not
/// show as a refusal.
fn rate_refused<T>(result: &Result<T, Error>) -> bool {
    match result {
        Err(e) if e.kind() == ErrorKind::RateLimited => {
            common::live::note(e);
            true
        }
        _ => false,
    }
}

/// Deletes by name and type what a live test may have written, every name below its own
/// generated label: one listing shows which of `names` hold anything, and only those are
/// deleted, so that a run that went well pays one request here. Returns what could not be
/// deleted. After a rate refusal nothing more is sent (`common::live::cleanup_may_send`), and
/// every name not yet deleted is returned as not sent: a request during a refusal prolongs it.
async fn regru_cleanup(
    client: &AnyProvider,
    zone: &DomainName,
    names: &[(DomainName, RecordType)],
) -> Vec<String> {
    let mut left = Vec::new();
    let listing = if common::live::cleanup_may_send(&mut left, "the listing before the deletes") {
        let listing = client.list_rrsets(zone).await;
        rate_refused(&listing);
        Some(listing)
    } else {
        None
    };
    let present: Vec<&(DomainName, RecordType)> = match &listing {
        Some(Ok(listing)) => names
            .iter()
            .filter(|(name, rtype)| {
                listing
                    .rrsets
                    .iter()
                    .any(|s| s.name() == name && s.rtype() == *rtype)
                    || listing
                        .skipped
                        .iter()
                        .any(|s| &s.name == name && s.type_name == rtype.to_string())
            })
            .collect(),
        // Without a listing every name is deleted on its own.
        Some(Err(_)) | None => names.iter().collect(),
    };
    for (name, rtype) in present {
        if !common::live::cleanup_may_send(&mut left, &format!("{name} {rtype}")) {
            continue;
        }
        let outcome = client.delete_rrset(zone, name, *rtype, Expect::Any).await;
        rate_refused(&outcome);
        if let Err(e) = outcome {
            left.push(format!("{name} {rtype}: {e}"));
        }
    }
    left
}

/// A client of the live tests built from the variables, with `interval_factor` times the
/// configured pacing interval, and that interval. Each client has a context of its own. The
/// settings and the credentials are never printed.
fn live_regru_client(interval_factor: u64) -> (Arc<AnyProvider>, Duration) {
    let settings = live_env("ZONEWRIGHT_LIVE_REGRU_SETTINGS");
    let credentials = live_env("ZONEWRIGHT_LIVE_REGRU_CREDENTIALS");
    let mut parsed: Value =
        serde_json::from_str(&settings).expect("the settings variable is a JSON object");
    let default = ProviderId::Regru
        .meta()
        .fields
        .iter()
        .find(|f| f.key == "min_request_interval_ms")
        .and_then(|f| f.default)
        .and_then(|d| d.parse().ok())
        .unwrap_or(3000);
    let interval = parsed
        .get("min_request_interval_ms")
        .and_then(Value::as_u64)
        .unwrap_or(default);
    parsed["min_request_interval_ms"] = json!(interval * interval_factor);
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = AnyProvider::from_json(
        ProviderId::Regru,
        &parsed.to_string(),
        &SecretString::from(credentials),
        &ctx,
    )
    .unwrap();
    (Arc::new(client), Duration::from_millis(interval))
}

/// Adds and removes two values under a generated name `_zw-live-<16 hex digits>` in the zone the
/// maintainer names, asks every name server for exactly both values and then for none, and
/// removes what is left of them afterwards, also when the body failed. The values are
/// alphanumeric, the documented alphabet; `live_regru_assumptions` writes the other forms and
/// the other types.
///
/// 16 requests (48 s at the default interval) and two waits for the name servers, each up to
/// the provider's propagation timeout (600 s; 130 to 300 s observed). The run of 2026-12-07 took
/// 560 s. Leaves nothing behind by design. NOT APPLICABLE: nothing; NOT COVERED: nothing.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_regru_add_and_remove() {
    common::live::log();
    let (client, _) = live_regru_client(1);
    let zone = dn(&live_env("ZONEWRIGHT_LIVE_REGRU_ZONE"));
    let tag = random_u64();
    let name = zone.prepend(&format!("_zw-live-{tag:016x}")).unwrap();
    let values = [
        txt(&format!("zwlive{tag:016x}a")),
        txt(&format!("zwlive{tag:016x}b")),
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
            let add = |v: &Txt, outcome: AddOutcome| {
                let (client, zone, name, v) =
                    (client.clone(), zone.clone(), name.clone(), v.clone());
                async move {
                    common::live::settle_value(
                        "add_and_remove",
                        "add",
                        &client,
                        &zone,
                        &name,
                        &v,
                        true,
                        outcome,
                        || client.add_txt_value(&zone, &name, &v, None),
                    )
                    .await
                    .unwrap()
                }
            };
            let remove = |v: &Txt, outcome: RemoveOutcome| {
                let (client, zone, name, v) =
                    (client.clone(), zone.clone(), name.clone(), v.clone());
                async move {
                    common::live::settle_value(
                        "add_and_remove",
                        "removal",
                        &client,
                        &zone,
                        &name,
                        &v,
                        false,
                        outcome,
                        || client.remove_txt_value(&zone, &name, &v),
                    )
                    .await
                    .unwrap()
                }
            };
            assert_eq!(add(a, AddOutcome::Created).await, AddOutcome::Created);
            assert_eq!(add(b, AddOutcome::Appended).await, AddOutcome::Appended);
            assert_eq!(
                add(b, AddOutcome::AlreadyPresent).await,
                AddOutcome::AlreadyPresent
            );
            // What the API accepted is what the name servers serve.
            let served = values.iter().map(|v| v.to_data().unwrap()).collect();
            common::live::dns(
                ProviderId::Regru,
                &zone,
                &name,
                RecordType::TXT,
                Dns::Exact(served),
            )
            .await;
            assert_eq!(
                remove(a, RemoveOutcome::Removed).await,
                RemoveOutcome::Removed
            );
            assert_eq!(
                remove(a, RemoveOutcome::NotPresent).await,
                RemoveOutcome::NotPresent
            );
            assert_eq!(
                remove(b, RemoveOutcome::RrsetDeleted).await,
                RemoveOutcome::RrsetDeleted
            );
            common::live::dns(
                ProviderId::Regru,
                &zone,
                &name,
                RecordType::TXT,
                Dns::Exact(vec![]),
            )
            .await;
        })
    };
    let outcome = common::live::body_ended("add_and_remove", &[&name], body.await);

    // Cleanup: the TXT rrset of the generated name, which only this test wrote to.
    let left = regru_cleanup(&client, &zone, &[(name.clone(), RecordType::TXT)]).await;
    common::live::report_cleanup("add_and_remove", &left);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// A record-level round trip on its own, at a generated name `<prefix>-<16 hex digits>` in the
/// zone the maintainer names: an A set of two members and a TXT set are created, read back,
/// served exactly by every name server, set again unchanged, listed; the A set is replaced (one
/// member kept, one lost) and served as replaced; a change of the TTL alone is refused before
/// any request, since the API cannot set one; both sets are deleted, read as absent at once, and
/// then no name server serves either. Exactly those two rrsets are deleted afterwards, also when
/// the body failed. The name is new, so nothing else lives there.
///
/// About 30 requests (90 s at the default interval) and three waits for the name servers, one
/// per phase (written, replaced, deleted), each up to the provider's propagation timeout (600 s;
/// 130 to 300 s observed). The run of 2026-12-07, with five waits then, took 767 s; about 10 to
/// 15 minutes are expected. Leaves nothing behind by design. NOT APPLICABLE: the change of the
/// TTL alone, which the client refuses before any request (the API sets no TTL).
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_regru_record_round_trip() {
    common::live::log();
    let (client, _) = live_regru_client(1);
    let zone = dn(&live_env("ZONEWRIGHT_LIVE_REGRU_ZONE"));
    let prefix = live_env("ZONEWRIGHT_LIVE_REGRU_PREFIX");
    let tag = random_u64();
    let name = zone.prepend(&format!("{prefix}-{tag:016x}")).unwrap();
    let set = |rtype: RecordType, data: Vec<RecordData>| {
        RrSet::new(name.clone(), rtype, Some(RrsetTtl::ProviderDefault), data).unwrap()
    };
    let a1 = set(
        RecordType::A,
        vec![
            rdata(RecordType::A, "192.0.2.1"),
            rdata(RecordType::A, "192.0.2.2"),
        ],
    );
    let a2 = set(
        RecordType::A,
        vec![
            rdata(RecordType::A, "192.0.2.2"),
            rdata(RecordType::A, "192.0.2.3"),
        ],
    );
    // Alphanumeric values, the documented alphabet; `live_regru_assumptions` writes the others.
    let text = set(
        RecordType::TXT,
        vec![txt(&format!("zwlive{tag:016x}r")).to_data().unwrap()],
    );

    common::live::announce("record_round_trip", &[&name]);
    let body = {
        let (client, zone, name) = (client.clone(), zone.clone(), name.clone());
        let (a1, a2, text) = (a1.clone(), a2.clone(), text.clone());
        tokio::spawn(async move {
            // One wait for the sets of each phase: the provider's propagation timeout is above
            // five minutes.
            let dns = |sets: Vec<(RecordType, Vec<RecordData>)>| {
                let asked: Vec<Asked> = sets
                    .into_iter()
                    .map(|(rtype, records)| (name.clone(), rtype, records))
                    .collect();
                let zone = zone.clone();
                async move {
                    if let Err(e) = served_all(&zone, &asked).await {
                        panic!("dns: {e}");
                    }
                }
            };
            const TEST: &str = "record_round_trip";
            for set in [&a1, &text] {
                assert_eq!(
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
                    .unwrap(),
                    SetOutcome::Created
                );
                let read = client
                    .get_rrset(&zone, &name, set.rtype())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&read, set);
                common::live::stop_if_rate_refused(TEST);
                assert_eq!(
                    client.set_rrset(&zone, set, Expect::Any).await.unwrap(),
                    SetOutcome::Unchanged
                );
            }
            // What the API accepted is what the name servers serve.
            dns(vec![
                (RecordType::A, a1.records().to_vec()),
                (RecordType::TXT, text.records().to_vec()),
            ])
            .await;
            assert_eq!(
                common::live::settle(
                    TEST,
                    "replacement",
                    &client,
                    &zone,
                    &name,
                    RecordType::A,
                    |r| r.is_some_and(|r| r.same_records(&a2)),
                    SetOutcome::Replaced,
                    || client.set_rrset(&zone, &a2, Expect::Matches(&a1)),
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
            assert_eq!(read, a2);
            let listing = client.list_rrsets(&zone).await.unwrap();
            assert!(listing.rrsets.contains(&a2), "{:?}", listing.rrsets);
            assert!(listing.rrsets.contains(&text), "{:?}", listing.rrsets);
            dns(vec![(RecordType::A, a2.records().to_vec())]).await;
            // A change of the TTL alone: the API has no TTL, so the client refuses it before
            // any request.
            let log = common::live::log();
            let mark = log.mark();
            let retuned = a2
                .clone()
                .with_ttl(Some(RrsetTtl::from_secs(3600).unwrap()));
            let refused = client.set_rrset(&zone, &retuned, Expect::Any).await;
            assert_eq!(
                refused.as_ref().map_err(Error::kind).err(),
                Some(ErrorKind::InvalidInput),
                "{refused:?}"
            );
            assert!(log.since(mark).is_empty(), "the refusal sent a request");
            for (set, expected) in [(&a2, &read), (&text, &text)] {
                assert_eq!(
                    common::live::settle(
                        TEST,
                        "delete",
                        &client,
                        &zone,
                        &name,
                        set.rtype(),
                        |r| r.is_none(),
                        DeleteOutcome::Deleted,
                        || client.delete_rrset(
                            &zone,
                            &name,
                            set.rtype(),
                            Expect::Matches(expected)
                        ),
                    )
                    .await
                    .unwrap(),
                    DeleteOutcome::Deleted
                );
                assert_eq!(
                    client.get_rrset(&zone, &name, set.rtype()).await.unwrap(),
                    None
                );
            }
            dns(vec![(RecordType::A, vec![]), (RecordType::TXT, vec![])]).await;
        })
    };
    let outcome = common::live::body_ended("record_round_trip", &[&name], body.await);

    // Cleanup: the two rrsets of the generated name, which only this test wrote to.
    let left = regru_cleanup(
        &client,
        &zone,
        &[
            (name.clone(), RecordType::A),
            (name.clone(), RecordType::TXT),
        ],
    )
    .await;
    common::live::report_cleanup("record_round_trip", &left);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// The API functions that change nothing; every other request of the client is a write.
const READ_FUNCTIONS: [&str; 3] = ["nop", "zone/nop", "zone/get_resource_records"];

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

    /// The API function and the status of every request since `mark`.
    fn since(&self, mark: usize) -> Vec<(String, Option<u16>)> {
        let all: Vec<(String, Option<u16>)> = match self {
            Requests::Live(log) => log
                .since(mark)
                .into_iter()
                .map(|s| (s.path, s.status))
                .collect(),
            Requests::Mock(log) => log
                .entries()
                .into_iter()
                .skip(mark)
                .map(|r| (r.path, r.status))
                .collect(),
        };
        all.into_iter()
            .map(|(path, status)| {
                let function = path
                    .split_once("/regru2/")
                    .map_or(path.as_str(), |(_, f)| f);
                (function.to_owned(), status)
            })
            .collect()
    }

    /// The requests since `mark`, for the record of the run.
    fn sent(&self, mark: usize) -> String {
        let sent: Vec<String> = self
            .since(mark)
            .iter()
            .map(|(function, status)| match status {
                Some(status) => format!("{function} {status}"),
                None => format!("{function} no answer"),
            })
            .collect();
        format!("[{}]", sent.join(", "))
    }

    /// True when a request since `mark` was a write.
    fn wrote(&self, mark: usize) -> bool {
        self.since(mark)
            .iter()
            .any(|(function, _)| !READ_FUNCTIONS.contains(&function.as_str()))
    }
}

/// Everything one run of the assumptions test works with.
struct Run {
    /// The client of every step but those of two writers at once.
    client: Arc<AnyProvider>,
    /// Two clients with contexts, and so name locks, of their own, paced at twice the interval:
    /// the steps of two writers at once start the second one interval after the first, so that
    /// the account sees one request per interval, as from one client.
    pair: [Arc<AnyProvider>; 2],
    /// The pacing interval of `client`.
    interval: Duration,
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

    /// A TXT value of the record-level set, one of each class the client writes after the probe
    /// of 2026-12-07: `t1` and `t4` with `-` and `_`, `t2` with spaces, `;`, `=` and double
    /// quotes inside, `t3` more than 255 octets, `t5` exactly 255, `t6` a double quote at its
    /// start and two spaces in a row, `t7` a backslash, `t8` the control characters 0x01 and
    /// 0x7F inside.
    fn text(&self, which: &str) -> RecordData {
        let tag = &self.tag;
        let value = match which {
            "t2" => format!("v=zw1; say \"hi\" {tag}"),
            "t3" => format!("zw-live-{tag}-{}", "y".repeat(300)),
            "t5" => {
                let start = format!("zw-live-{tag}-");
                format!("{start}{}", "z".repeat(255 - start.len()))
            }
            "t6" => format!("\"zw-live  {tag} open"),
            "t7" => format!("zw-live-{tag}-back\\slash"),
            "t8" => format!("zw-live-{tag}-ctrl\u{1}\u{7f}-end"),
            other => format!("zw-live_{tag}-{other}"),
        };
        txt(&value).to_data().unwrap()
    }

    /// The values the value operations add at `values`: the second has spaces and a double
    /// quote inside, the third a double quote at its end.
    fn values(&self) -> [Txt; 3] {
        let tag = &self.tag;
        [
            txt(&format!("zw-live_{tag}-a")),
            txt(&format!("zw live \"{tag}\" b")),
            txt(&format!("zw-live_{tag}-c\"")),
        ]
    }

    /// The record-level sets, in the order of their creates: the address of the targets inside
    /// the zone first.
    fn sets(&self) -> Vec<RrSet> {
        let zone = self.zone.to_string();
        let host = self.owner("host").to_string();
        let set = |labels: &str, rtype: RecordType, texts: &[String]| {
            RrSet::new(
                self.owner(labels),
                rtype,
                Some(RrsetTtl::ProviderDefault),
                texts.iter().map(|t| rdata(rtype, t)),
            )
            .unwrap()
        };
        let s = |text: &str| text.to_owned();
        vec![
            set("host", RecordType::A, &[s("192.0.2.1"), s("192.0.2.2")]),
            set("*", RecordType::A, &[s("192.0.2.20")]),
            set(
                "",
                RecordType::AAAA,
                &[s("2001:db8::10"), s("2001:db8::11")],
            ),
            set(
                "caa",
                RecordType::CAA,
                &[
                    s("0 issue \"letsencrypt.org\""),
                    s("128 issuewild \"ca.example.net\""),
                    s("0 iodef \"mailto:security@example.net\""),
                ],
            ),
            // A value with a space and a semicolon.
            set(
                "caa-param",
                RecordType::CAA,
                &[s("0 issue \"ca.example.net; account=zw-live\"")],
            ),
            set("alias", RecordType::CNAME, &[s("target.example.net.")]),
            set("alias-in", RecordType::CNAME, std::slice::from_ref(&host)),
            set("alias-apex", RecordType::CNAME, std::slice::from_ref(&zone)),
            set(
                "mx",
                RecordType::MX,
                &[format!("10 {host}"), s("20 mx.example.net.")],
            ),
            set("mx-apex", RecordType::MX, &[format!("10 {zone}")]),
            // Delegations: two records with two record numbers at one name.
            set(
                "sub",
                RecordType::NS,
                &[host.clone(), s("ns.zw-live.example.net.")],
            ),
            set("sub-apex", RecordType::NS, std::slice::from_ref(&zone)),
            set(
                "_svc._tcp",
                RecordType::SRV,
                &[
                    format!("10 20 5060 {host}"),
                    s("20 0 5061 sip.example.net."),
                ],
            ),
            set(
                "_apex._tcp",
                RecordType::SRV,
                &[format!("10 20 5060 {zone}")],
            ),
            // The one set written without a TTL.
            RrSet::new(
                self.owner("txt"),
                RecordType::TXT,
                None,
                ["t1", "t2", "t3", "t5", "t6", "t7", "t8"].map(|t| self.text(t)),
            )
            .unwrap(),
        ]
    }

    /// Every name and type a run may write at: what the cleanup deletes. The inputs of the
    /// refusals are not here: the client never writes them.
    fn names(&self) -> Vec<(DomainName, RecordType)> {
        let mut names: Vec<(DomainName, RecordType)> = self
            .sets()
            .iter()
            .map(|s| (s.name().clone(), s.rtype()))
            .collect();
        names.push((self.owner("values"), RecordType::TXT));
        for label in ["asked-first", "*"] {
            names.push((self.experiment.prepend(label).unwrap(), RecordType::A));
        }
        names
    }

    /// Runs `first` at once and `second` one interval later, with an interval of quiet before
    /// and after: the two clients of `pair` act at once, and the account still sees one request
    /// per interval.
    async fn at_once<A, B>(
        &self,
        first: impl std::future::Future<Output = A>,
        second: impl std::future::Future<Output = B>,
    ) -> (A, B) {
        tokio::time::sleep(self.interval).await;
        let out = tokio::join!(first, async {
            tokio::time::sleep(self.interval).await;
            second.await
        });
        tokio::time::sleep(self.interval).await;
        out
    }
}

/// A rate refusal: the run stops without another request.
struct Stopped;

/// What the steps met that the client does not assume; the run goes on.
#[derive(Default)]
struct Notes {
    failed: Vec<String>,
    /// Waits for the name servers that failed. Each lasts the whole propagation timeout, so
    /// after [`DNS_FAILURES`] the remaining questions are not asked.
    dns_failures: usize,
}

/// Failed waits for the name servers after which the remaining questions are not asked.
const DNS_FAILURES: usize = 2;

/// A set the name servers are asked for: its name, its type and every record it must hold.
type Asked = (DomainName, RecordType, Vec<RecordData>);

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
        let mut asked = Vec::new();
        for (name, rtype, records) in sets {
            if rtype == RecordType::NS && name != run.zone {
                eprintln!(
                    "live: assumptions: NOT APPLICABLE: {name} {rtype} at the name servers: a \
                     delegation is answered with a referral; read through the API only"
                );
            } else {
                asked.push((name, rtype, records));
            }
        }
        if asked.is_empty() {
            return;
        }
        if self.dns_failures >= DNS_FAILURES {
            for (name, rtype, _) in &asked {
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
                asked.len()
            );
            return;
        }
        if let Err(e) = served_all(&run.zone, &asked).await {
            self.dns_failures += 1;
            self.note(
                false,
                format!("the name servers do not serve the sets {what}: {e}"),
            );
        }
    }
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
        Condition, Expectation, Inspector, InspectorConfig, InspectorError, Question, Report,
        WaitOptions,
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
        .or(ProviderId::Regru.meta().default_propagation_timeout)
        .unwrap_or(Duration::from_secs(300));
    let inspector = Inspector::new(InspectorConfig::default()).map_err(|e| format!("{e:?}"))?;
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

/// A TXT value as its text, for the record of a run.
fn shown(value: &Txt) -> String {
    String::from_utf8_lossy(value.as_bytes()).into_owned()
}

/// The index of the set at `name` and `rtype` in `state`.
fn position(state: &[RrSet], name: &DomainName, rtype: RecordType) -> Option<usize> {
    state
        .iter()
        .position(|s| s.name() == name && s.rtype() == rtype)
}

/// `set` with other members, its name, type and TTL kept.
fn with_records(set: &RrSet, records: impl IntoIterator<Item = RecordData>) -> RrSet {
    RrSet::new(set.name().clone(), set.rtype(), set.ttl(), records).unwrap()
}

/// What the name servers are asked for a set: its name, its type and its records.
fn asked(set: &RrSet) -> Asked {
    (set.name().clone(), set.rtype(), set.records().to_vec())
}

/// The items of `live_regru_assumptions`, in the order its documentation gives. `state` is what
/// the zone holds below the label as far as the items know: every write that held.
#[allow(clippy::print_stderr, clippy::too_many_lines)]
async fn assumptions_steps(run: &Run, notes: &mut Notes) -> Result<(), Stopped> {
    const TEST: &str = "assumptions";
    let (client, zone, requests) = (&run.client, &run.zone, &run.requests);
    let start = requests.mark();
    let capabilities = ProviderId::Regru.meta().capabilities;
    let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
        panic!("the client's record types are not a list");
    };
    let writable: Vec<RecordType> = types
        .iter()
        .copied()
        .filter(|t| capabilities.can_write(*t))
        .collect();
    let default_ttl = Some(RrsetTtl::ProviderDefault);
    let timeout = ProviderId::Regru
        .meta()
        .default_propagation_timeout
        .unwrap_or(Duration::from_secs(300));

    // 1. The zone itself, read only; its NS rrset at the name servers is an observation.
    let mark = requests.mark();
    let report = client.check([zone]).await;
    eprintln!(
        "live: {TEST}: check: {:?}, sent {}",
        report
            .as_ref()
            .map(|r| (r.credentials_verified, r.zones[0].found)),
        requests.sent(mark)
    );
    notes.go_on("check", &report)?;
    notes.note(
        matches!(&report, Ok(r) if r.credentials_verified && r.zones[0].found),
        format!("check of the zone: {report:?}"),
    );
    let mark = requests.mark();
    let soa = client.get_rrset(zone, zone, RecordType::SOA).await;
    eprintln!(
        "live: {TEST}: the zone's SOA as the client reads it: {soa:?}, sent {} (the API lists \
         no SOA record, so the client offers no SOA rrset; `get_soa` reads the zone's SOA \
         times, `live_regru_apex`)",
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
    match &apex_ns {
        Ok(Some(ns)) => {
            notes.note(
                ns.records().iter().all(RecordData::is_canonical),
                "the zone's NS rrset holds non-canonical data".to_owned(),
            );
            if run.dns {
                live_observe(
                    zone,
                    zone,
                    RecordType::NS,
                    ns.records().to_vec(),
                    Duration::from_secs(2),
                )
                .await;
            }
        }
        other => {
            notes.note(
                false,
                format!("the zone's NS rrset cannot be read: {other:?}"),
            );
        }
    }

    // 2. Every set: created, read back equal and canonical, unchanged on a repeat.
    let mut state: Vec<RrSet> = Vec::new();
    let sets = run.sets();
    for rtype in &writable {
        notes.note(
            sets.iter().any(|s| s.rtype() == *rtype),
            format!("no set of the writable type {rtype}"),
        );
    }
    for set in &sets {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        let outcome = common::live::settle(
            "assumptions",
            "create",
            client,
            zone,
            name,
            rtype,
            |r| r.is_some_and(|r| r.same_records(set)),
            SetOutcome::Created,
            || client.set_rrset(zone, set, Expect::Absent),
        )
        .await;
        eprintln!(
            "live: {TEST}: create {name} {rtype} {:?} with TTL {:?}: {outcome:?}, sent {}",
            set.records(),
            set.ttl(),
            requests.sent(mark)
        );
        notes.go_on("create", &outcome)?;
        if !notes.note(
            matches!(outcome, Ok(SetOutcome::Created)),
            format!("create {name} {rtype}: {outcome:?}"),
        ) {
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
        let equal = matches!(&read, Ok(Some(r)) if r.same_records(set)
            && r.records().iter().all(RecordData::is_canonical));
        notes.note(
            equal,
            format!("{name} {rtype} does not read back as written: {read:?}"),
        );
        // Written with the provider's TTL or with none, a set reads with the provider's.
        notes.note(
            matches!(&read, Ok(Some(r)) if r.ttl() == default_ttl),
            format!(
                "{name} {rtype} written with TTL {:?} reads with {:?}",
                set.ttl(),
                read.as_ref().ok().and_then(Option::as_ref).map(RrSet::ttl)
            ),
        );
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

    // 8. TXT value operations on a set they create, and two writers of different contexts
    // adding one value at once.
    let values_name = run.owner("values");
    let values = run.values();
    let [a, b, c] = &values;
    let (shown_a, shown_c) = (shown(a), shown(c));
    let mut values_added = true;
    for (value, expected) in [(a, AddOutcome::Created), (b, AddOutcome::Appended)] {
        let shown_value = shown(value);
        let mark = requests.mark();
        let data = value.to_data().unwrap();
        let added = common::live::settle(
            "assumptions",
            "add",
            client,
            zone,
            &values_name,
            RecordType::TXT,
            |r| r.is_some_and(|r| r.contains(&data)),
            expected,
            || client.add_txt_value(zone, &values_name, value, None),
        )
        .await;
        eprintln!(
            "live: {TEST}: add \"{shown_value}\" at {values_name}: {added:?}, sent {}",
            requests.sent(mark)
        );
        notes.go_on("add a value", &added)?;
        values_added &= notes.note(
            matches!(&added, Ok(o) if *o == expected),
            format!("add \"{shown_value}\" at {values_name}: {added:?}"),
        );
    }
    let [first, second] = &run.pair;
    let mark = requests.mark();
    common::live::stop_if_rate_refused(TEST);
    let (one, two) = run
        .at_once(
            first.add_txt_value(zone, &values_name, c, None),
            second.add_txt_value(zone, &values_name, c, None),
        )
        .await;
    eprintln!(
        "live: {TEST}: two clients add \"{shown_c}\" at {values_name} at once: {one:?} and \
         {two:?}, sent {}",
        requests.sent(mark)
    );
    notes.go_on("add one value at once", &one)?;
    notes.go_on("add one value at once", &two)?;
    let joined = |o: &Result<AddOutcome, Error>| {
        matches!(o, Ok(AddOutcome::Appended | AddOutcome::AlreadyPresent))
    };
    values_added &= notes.note(
        joined(&one) && joined(&two),
        format!("two clients adding one value at once: {one:?} and {two:?}"),
    );
    let value_set = RrSet::new(
        values_name.clone(),
        RecordType::TXT,
        default_ttl,
        values.iter().map(|v| v.to_data().unwrap()),
    )
    .unwrap();
    let read = client.get_rrset(zone, &values_name, RecordType::TXT).await;
    eprintln!("live: {TEST}: the values at {values_name} read {read:?}");
    notes.go_on("read the values", &read)?;
    notes.note(
        matches!(&read, Ok(Some(r)) if r.same_records(&value_set)),
        format!("the values at {values_name} do not read back as added, once each: {read:?}"),
    );
    if values_added {
        state.push(value_set);
    }

    // 8. A value operation on the set the record level wrote: the value joins it.
    let txt_name = run.owner("txt");
    let joined_value = txt(&format!("zw-live_{}-joined", run.tag));
    let mut joined_set = None;
    if let Some(at) = position(&state, &txt_name, RecordType::TXT) {
        let before = state[at].clone();
        let mark = requests.mark();
        let data = joined_value.to_data().unwrap();
        let added = common::live::settle(
            "assumptions",
            "add",
            client,
            zone,
            &txt_name,
            RecordType::TXT,
            |r| r.is_some_and(|r| r.contains(&data)),
            AddOutcome::Appended,
            || client.add_txt_value(zone, &txt_name, &joined_value, None),
        )
        .await;
        eprintln!(
            "live: {TEST}: a value added to {txt_name} TXT: {added:?}, sent {}",
            requests.sent(mark)
        );
        notes.go_on("join a value", &added)?;
        let with = with_records(
            &before,
            before
                .records()
                .iter()
                .cloned()
                .chain([joined_value.to_data().unwrap()]),
        );
        let read = client.get_rrset(zone, &txt_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: with the value {txt_name} TXT reads {read:?}");
        notes.go_on("read the joined set", &read)?;
        if notes.note(
            matches!(added, Ok(AddOutcome::Appended))
                && matches!(&read, Ok(Some(r)) if r.same_records(&with)),
            format!("a value added to the record-level TXT set: {added:?}, then {read:?}"),
        ) {
            joined_set = Some(before);
            state[at] = with;
        }
    }

    // 3. The listing: every set under the same name and type with the same records, and
    // nothing else under the label. No set has an explicit TTL, so none is compared.
    let mark = requests.mark();
    let listing = client.list_rrsets(zone).await;
    eprintln!(
        "live: {TEST}: the listing: {:?}, {} requests: {}",
        listing
            .as_ref()
            .map(|l| (l.rrsets.len(), l.skipped.len()))
            .map_err(ToString::to_string),
        requests.since(mark).len(),
        requests.sent(mark)
    );
    notes.go_on("the listing", &listing)?;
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
                .filter(|l| l.name() == &run.base || l.name().is_within(&run.base))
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
                notes.note(
                    below.iter().any(|l| l.same_records(set)),
                    format!(
                        "{} {} is not in the listing as written",
                        set.name(),
                        set.rtype()
                    ),
                );
            }
            notes.note(
                below.len() == state.len(),
                format!(
                    "the listing holds {} rrsets under the label, the steps wrote {}",
                    below.len(),
                    state.len()
                ),
            );
        }
        Err(e) => {
            notes.note(false, format!("the listing failed: {e:?}"));
        }
    }

    // 4. The name servers serve exactly each set, in one wait; the wildcard is asked by its
    // own name.
    notes
        .ask_all(run, state.iter().map(asked).collect(), "as written")
        .await;

    // 6. A change of the TTL alone cannot be made: the API sets no TTL. Its refusal is in 7.
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a change of the TTL alone: the API has no function that \
         sets a TTL; the refusal of a requested TTL is item 7"
    );

    // 7. What the client refuses before any write, through `set_rrset` and, for TXT, through
    // `add_txt_value` as well: the reads before the refusal are allowed, a write is not.
    let refused = run.owner("refused");
    let outside = dn("zw-live.example.net");
    for (what, value) in [
        ("a double quote at both ends", "\"zw-live\""),
        ("a space at the start", " zw-live"),
        ("a space at the end", "zw-live "),
        ("text outside ASCII", "zw-live-юникод"),
        ("a tab", "zw\tlive"),
        ("a line feed", "zw\nlive"),
        ("a control character not tried", "zw\u{3}live"),
        ("no text", ""),
    ] {
        let value = txt(value);
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let added = client.add_txt_value(zone, &refused, &value, None).await;
        notes.go_on("a refused value", &added)?;
        let set = RrSet::new(
            refused.clone(),
            RecordType::TXT,
            default_ttl,
            [value.to_data().unwrap()],
        )
        .unwrap();
        common::live::stop_if_rate_refused(TEST);
        let written = client.set_rrset(zone, &set, Expect::Any).await;
        eprintln!(
            "live: {TEST}: a TXT value with {what}: add_txt_value {:?}, set_rrset {:?}, sent {}",
            added.as_ref().map_err(Error::kind),
            written.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        notes.go_on("a refused set", &written)?;
        notes.note(
            matches!(&added, Err(e) if e.kind() == ErrorKind::InvalidInput)
                && matches!(&written, Err(e) if e.kind() == ErrorKind::InvalidInput)
                && !requests.wrote(mark),
            format!(
                "a TXT value with {what} was not refused before a write: {added:?}, {written:?}"
            ),
        );
    }
    let explicit = Some(RrsetTtl::from_secs(3600).unwrap());
    let mut refusals: Vec<(String, RrSet)> = [
        (RecordType::MX, "0 ."),
        (RecordType::SRV, "0 0 0 ."),
        (RecordType::CAA, "0 issue \"quo\\\"te\""),
        (RecordType::CAA, "0 issuemail \"ca.example.net\""),
        (RecordType::CAA, "1 issue \"ca.example.net\""),
        (RecordType::HTTPS, "1 . alpn=\"h2\""),
    ]
    .into_iter()
    .map(|(rtype, text)| {
        (
            format!("{rtype} {text}"),
            RrSet::new(refused.clone(), rtype, default_ttl, [rdata(rtype, text)]).unwrap(),
        )
    })
    .collect();
    refusals.push((
        "an SRV set at a name without service and protocol labels".to_owned(),
        RrSet::new(
            run.owner("srv-plain"),
            RecordType::SRV,
            default_ttl,
            [rdata(RecordType::SRV, "10 0 443 sip.example.net.")],
        )
        .unwrap(),
    ));
    refusals.push((
        "a name outside the zone".to_owned(),
        RrSet::new(
            outside,
            RecordType::A,
            default_ttl,
            [rdata(RecordType::A, "192.0.2.40")],
        )
        .unwrap(),
    ));
    // A requested TTL, on a set of every writable type.
    for rtype in &writable {
        if let Some(set) = state.iter().find(|s| s.rtype() == *rtype) {
            refusals.push((
                format!("a TTL of 3600 on {} {rtype}", set.name()),
                set.clone().with_ttl(explicit),
            ));
        } else {
            notes.note(false, format!("no {rtype} set to ask a TTL for"));
        }
    }
    for (what, set) in &refusals {
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(zone, set, Expect::Any).await;
        eprintln!(
            "live: {TEST}: set_rrset of {what}: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        notes.go_on("a refused set", &outcome)?;
        notes.note(
            matches!(&outcome, Err(e) if matches!(e.kind(),
                ErrorKind::InvalidInput
                    | ErrorKind::UnsupportedRecordType
                    | ErrorKind::NameOutsideZone))
                && !requests.wrote(mark),
            format!("{what} was not refused before a write: {outcome:?}"),
        );
    }

    // 8. The joined value leaves the record-level set, and the others stay; one value leaves
    // the set the value operations made.
    if let (Some(before), Some(at)) = (joined_set, position(&state, &txt_name, RecordType::TXT)) {
        let mark = requests.mark();
        let data = joined_value.to_data().unwrap();
        let removed = common::live::settle(
            "assumptions",
            "removal",
            client,
            zone,
            &txt_name,
            RecordType::TXT,
            |r| !r.is_some_and(|r| r.contains(&data)),
            RemoveOutcome::Removed,
            || client.remove_txt_value(zone, &txt_name, &joined_value),
        )
        .await;
        eprintln!(
            "live: {TEST}: the value removed from {txt_name} TXT: {removed:?}, sent {}",
            requests.sent(mark)
        );
        notes.go_on("remove the joined value", &removed)?;
        let read = client.get_rrset(zone, &txt_name, RecordType::TXT).await;
        notes.go_on("read the set", &read)?;
        if notes.note(
            matches!(removed, Ok(RemoveOutcome::Removed))
                && matches!(&read, Ok(Some(r)) if r.same_records(&before)),
            format!("the value removed from the record-level TXT set: {removed:?}, then {read:?}"),
        ) {
            state[at] = before;
        }
    }
    let mut remaining: Vec<Txt> = values.to_vec();
    if let Some(at) = position(&state, &values_name, RecordType::TXT) {
        let mark = requests.mark();
        let data = a.to_data().unwrap();
        let removed = common::live::settle(
            "assumptions",
            "removal",
            client,
            zone,
            &values_name,
            RecordType::TXT,
            |r| !r.is_some_and(|r| r.contains(&data)),
            RemoveOutcome::Removed,
            || client.remove_txt_value(zone, &values_name, a),
        )
        .await;
        eprintln!(
            "live: {TEST}: remove \"{shown_a}\" at {values_name}: {removed:?}, sent {}",
            requests.sent(mark)
        );
        notes.go_on("remove a value", &removed)?;
        let read = client.get_rrset(zone, &values_name, RecordType::TXT).await;
        notes.go_on("read the values", &read)?;
        if matches!(removed, Ok(RemoveOutcome::Removed)) {
            remaining.retain(|v| v != a);
            state[at] = with_records(&state[at], remaining.iter().map(|v| v.to_data().unwrap()));
        }
        notes.note(
            matches!(removed, Ok(RemoveOutcome::Removed))
                && matches!(&read, Ok(Some(r)) if r.same_records(&state[at])),
            format!("remove \"{shown_a}\" at {values_name}: {removed:?}, then {read:?}"),
        );
    }

    // 5. Replacements that keep the TTL: a set that keeps one member and loses another, a
    // target, a priority alone, a port alone, one TXT value.
    let host = run.owner("host").to_string();
    let replace = |labels: &str, rtype: RecordType, ttl, texts: Vec<RecordData>| {
        RrSet::new(run.owner(labels), rtype, ttl, texts).unwrap()
    };
    let replacements = [
        replace(
            "host",
            RecordType::A,
            default_ttl,
            vec![
                rdata(RecordType::A, "192.0.2.2"),
                rdata(RecordType::A, "192.0.2.3"),
            ],
        ),
        replace(
            "alias",
            RecordType::CNAME,
            default_ttl,
            vec![rdata(RecordType::CNAME, "target2.example.net.")],
        ),
        replace(
            "mx",
            RecordType::MX,
            default_ttl,
            vec![
                rdata(RecordType::MX, &format!("30 {host}")),
                rdata(RecordType::MX, "20 mx.example.net."),
            ],
        ),
        replace(
            "_svc._tcp",
            RecordType::SRV,
            default_ttl,
            vec![
                rdata(RecordType::SRV, &format!("10 20 5060 {host}")),
                rdata(RecordType::SRV, "20 0 5062 sip.example.net."),
            ],
        ),
        replace(
            "txt",
            RecordType::TXT,
            None,
            ["t4", "t2", "t3", "t5", "t6", "t7", "t8"]
                .map(|t| run.text(t))
                .to_vec(),
        ),
    ];
    let mut changed: Vec<usize> = Vec::new();
    for after in &replacements {
        let (name, rtype) = (after.name(), after.rtype());
        let Some(at) = position(&state, name, rtype) else {
            notes.note(
                false,
                format!("{name} {rtype} was not written, so not replaced"),
            );
            continue;
        };
        let before = state[at].clone();
        let mark = requests.mark();
        let outcome = common::live::settle(
            "assumptions",
            "replacement",
            client,
            zone,
            name,
            rtype,
            |r| r.is_some_and(|r| r.same_records(after)),
            SetOutcome::Replaced,
            || client.set_rrset(zone, after, Expect::Matches(&before)),
        )
        .await;
        eprintln!(
            "live: {TEST}: replace {name} {rtype} with {:?}: {outcome:?}, sent {}",
            after.records(),
            requests.sent(mark)
        );
        notes.go_on("replace", &outcome)?;
        let read = client.get_rrset(zone, name, rtype).await;
        eprintln!("live: {TEST}: after the replacement {name} {rtype} reads {read:?}");
        notes.go_on("read the replacement", &read)?;
        if notes.note(
            matches!(outcome, Ok(SetOutcome::Replaced))
                && matches!(&read, Ok(Some(r)) if r.same_records(after) && r.ttl() == default_ttl),
            format!("the replacement of {name} {rtype} did not hold: {outcome:?}, {read:?}"),
        ) {
            state[at] = after.clone();
            changed.push(at);
        } else {
            eprintln!("live: dns: NOT ASKED: {name} {rtype} as replaced: the replacement failed");
        }
    }
    // The value operations of item 8 changed these two as well.
    for name in [&txt_name, &values_name] {
        if let Some(at) = position(&state, name, RecordType::TXT)
            && !changed.contains(&at)
        {
            changed.push(at);
        }
    }
    let changed_sets: Vec<Asked> = changed.iter().map(|at| asked(&state[*at])).collect();
    notes.ask_all(run, changed_sets, "as changed").await;

    // 11. The experiment, first half: `asked-first` is asked for before it exists, then it and
    // a wildcard next to it are created; they are observed during the wait of item 9.
    let experiment = [
        RrSet::new(
            run.experiment.prepend("asked-first").unwrap(),
            RecordType::A,
            default_ttl,
            [rdata(RecordType::A, "192.0.2.30")],
        )
        .unwrap(),
        RrSet::new(
            run.experiment.prepend("*").unwrap(),
            RecordType::A,
            default_ttl,
            [rdata(RecordType::A, "192.0.2.31")],
        )
        .unwrap(),
    ];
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
        let outcome = common::live::settle(
            "assumptions",
            "create",
            client,
            zone,
            set.name(),
            set.rtype(),
            |r| r.is_some_and(|r| r.same_records(set)),
            SetOutcome::Created,
            || client.set_rrset(zone, set, Expect::Absent),
        )
        .await;
        eprintln!(
            "live: {TEST}: experiment: create {} A: {outcome:?}",
            set.name()
        );
        notes.go_on("experiment: create", &outcome)?;
        if notes.note(
            matches!(outcome, Ok(SetOutcome::Created)),
            format!("experiment: create {} A: {outcome:?}", set.name()),
        ) {
            experimented.push(set.clone());
        }
    }

    // 9. Deletes: the record-level TXT set by two clients at once, the values one by one,
    // every other set by one client with `Expect::Matches`; a read at once after each finds
    // nothing; then one wait for the absence of every set whose delete held.
    let mut deleted: Vec<Asked> = Vec::new();
    for set in &state {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        let held = if name == &values_name {
            let mut held = true;
            for (index, value) in remaining.iter().enumerate() {
                let shown_value = shown(value);
                let data = value.to_data().unwrap();
                let expected = if index + 1 == remaining.len() {
                    RemoveOutcome::RrsetDeleted
                } else {
                    RemoveOutcome::Removed
                };
                let removed = common::live::settle(
                    "assumptions",
                    "removal",
                    client,
                    zone,
                    name,
                    RecordType::TXT,
                    |r| !r.is_some_and(|r| r.contains(&data)),
                    expected,
                    || client.remove_txt_value(zone, name, value),
                )
                .await;
                eprintln!(
                    "live: {TEST}: remove \"{shown_value}\" at {name}: {removed:?}, sent {}",
                    requests.sent(mark)
                );
                notes.go_on("remove a value", &removed)?;
                let expected = if index + 1 == remaining.len() {
                    RemoveOutcome::RrsetDeleted
                } else {
                    RemoveOutcome::Removed
                };
                held &= notes.note(
                    matches!(&removed, Ok(o) if *o == expected),
                    format!("remove \"{shown_value}\" at {name}: {removed:?}"),
                );
            }
            held
        } else if name == &txt_name && rtype == RecordType::TXT {
            common::live::stop_if_rate_refused(TEST);
            // Two clients that do not share a lock: both read the records and remove them. The
            // slower is answered that a record is not there, which its read confirms; or, when
            // its read after a removal finds that the other client took a record it had read,
            // it reports that loss (`Protocol`, which says another writer may have caused it).
            let (one, two) = run
                .at_once(
                    first.delete_rrset(zone, name, rtype, Expect::Any),
                    second.delete_rrset(zone, name, rtype, Expect::Any),
                )
                .await;
            eprintln!(
                "live: {TEST}: two deletes of {name} {rtype} at once: {one:?} and {two:?}, \
                 sent {}",
                requests.sent(mark)
            );
            notes.go_on("delete at once", &one)?;
            notes.go_on("delete at once", &two)?;
            let done = |o: &Result<DeleteOutcome, Error>| {
                matches!(o, Ok(DeleteOutcome::Deleted | DeleteOutcome::NotPresent))
                    || matches!(o, Err(e) if e.kind() == ErrorKind::Protocol)
            };
            notes.note(
                done(&one)
                    && done(&two)
                    && (matches!(one, Ok(DeleteOutcome::Deleted))
                        || matches!(two, Ok(DeleteOutcome::Deleted))),
                format!("two deletes of {name} {rtype} at once: {one:?} and {two:?}"),
            )
        } else {
            let expected = set.clone().with_ttl(None);
            let outcome = common::live::settle(
                "assumptions",
                "delete",
                client,
                zone,
                name,
                rtype,
                |r| r.is_none(),
                DeleteOutcome::Deleted,
                || client.delete_rrset(zone, name, rtype, Expect::Matches(&expected)),
            )
            .await;
            eprintln!(
                "live: {TEST}: delete {name} {rtype}: {outcome:?}, sent {}",
                requests.sent(mark)
            );
            notes.go_on("delete", &outcome)?;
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
        if !run.dns {
            return;
        }
        for set in &experimented {
            eprintln!(
                "live: {TEST}: experiment: {} A ({}), observed during the wait for the deletes",
                set.name(),
                if set.name() == asked_first.name() {
                    "asked for before it existed"
                } else {
                    "never asked for, next to the name that was"
                }
            );
        }
        let (first, second) = (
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
        tokio::join!(first, second);
    };
    let (_, ()) = tokio::join!(
        async {
            if experimented.len() == experiment.len() {
                observed.await;
            }
        },
        notes.ask_all(run, deleted, "as deleted"),
    );

    // 11. The experiment, second half: its sets are deleted; their removal is not waited for.
    for set in &experimented {
        let outcome = common::live::settle(
            "assumptions",
            "delete",
            client,
            zone,
            set.name(),
            set.rtype(),
            |r| r.is_none(),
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
    let left = regru_cleanup(&run.client, &run.zone, &names).await;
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

/// Exercises what the client assumes and the documentation does not show (design section 13,
/// items 17 and 21, and the comments in `src/providers/regru/` that say "not observed", "not
/// tried" or "inferred"), in the zone `ZONEWRIGHT_LIVE_REGRU_ZONE` under one generated label
/// `<ZONEWRIGHT_LIVE_REGRU_PREFIX>-<16 hex digits>`; it writes nothing at the zone itself. Every
/// item prints what it met (`live: assumptions: ...`); a check that does not hold is recorded as
/// `FAILED` and the run goes on, and the test fails at its end with the list. The items are
/// `assumptions_steps`, which `regru_assumptions_steps_hold_against_the_mock` runs against the
/// mock without the name servers.
///
/// The API sets no TTL: every set asks for the provider's TTL (`ProviderDefault`), the TXT set
/// for none, and each must read back with the provider's.
///
/// 1. The zone itself, read only: SOA (the API lists none, so the client offers none, and the
///    item prints that) and the NS rrset through `get_rrset`; the NS rrset at the name servers as
///    an observation of one round.
/// 2. One set or more of every writable type (A, AAAA, TXT, CNAME, MX, NS, SRV, CAA), each
///    created with `Expect::Absent`, read back equal and canonical with `get_rrset`, and
///    `Unchanged` without a write when set again. Names: the label itself (AAAA), names below
///    it, a wildcard (A), `_svc._tcp` and `_apex._tcp` (SRV). Two members for A, AAAA, MX, NS
///    and SRV, three for CAA, five for TXT. CNAME, MX, NS and SRV targets outside the zone,
///    inside it (`host`, written first) and the zone itself. CAA with `issue`, `issuewild` and
///    `iodef`, flags 0 and 128, and a value with a space and a `;`. TXT, every class the client
///    writes after the probes of 2026-12-07: `-` and `_`; spaces, `;`, `=` and double quotes
///    inside; a double quote at one end and two spaces in a row; exactly 255 octets; more than
///    255; a backslash; the control characters 0x01 and 0x7F inside.
/// 3. `list_rrsets` holds every one of those sets with the same records, and nothing else under
///    the label; what it skipped and its requests are printed.
/// 4. Every name server serves exactly each set, in one wait for the phase (the provider's
///    propagation timeout is above five minutes), the wildcard asked by its own name.
/// 5. Replacements that keep the TTL, each read back: an A set that keeps one member and
///    loses another, a CNAME target, an MX priority alone, an SRV port alone, one TXT value; then
///    one wait for every changed set.
/// 6. NOT APPLICABLE: a change of the TTL alone (the API has no function that sets a TTL); the
///    refusal of a requested TTL is in item 7.
/// 7. Refused before any write: TXT values with a double quote at both ends, a space at either
///    end, text outside ASCII, a tab, a line feed, a control character not tried, and an empty
///    one, each through `add_txt_value` and `set_rrset`; a null MX and an SRV with the root as
///    target, a CAA value with a quote, a CAA tag and flags the API refuses, an HTTPS set (read
///    only), an SRV set at a name without service and protocol labels, a name outside the zone,
///    and a requested TTL on a set of every writable type.
/// 8. TXT value operations: two values added at a name of their own (`Created`, `Appended`), a
///    third by two clients of different contexts at once (each `Appended` or `AlreadyPresent`,
///    and the name holds it once); a value joins the record-level TXT set and leaves it, and the
///    others stay; one value leaves the set the value operations made.
/// 9. Deletes: the record-level TXT set by two clients of different contexts at once (one may
///    be answered that a record is gone, which its read confirms, or report the record the
///    other took as a loss), the values one by one, every other set by one client with
///    `Expect::Matches`; a read at once afterwards finds nothing; then one wait for the absence
///    of every set whose delete held.
/// 10. The unobserved assumptions of the client are checks above, or NOT COVERED below.
/// 11. The experiment, an observation under a second generated label: `asked-first` A is asked
///     for before it exists; it and a wildcard next to it are created and observed during the
///     wait of item 9, for up to the propagation timeout, with each server's time printed
///     (`live: observe: ...`); both are deleted and their removal is not waited for.
///
/// NOT APPLICABLE: a change of the TTL alone (no function sets a TTL); NS rrsets below the zone
/// at the name servers (delegations, answered with a referral: read through the API only).
///
/// NOT COVERED, because the client never sends it or an ordinary account cannot show it, each
/// shown instead by a probe of plain calls (`live-probe-std-regru`, 2026-12-07) where it can be:
/// a `prio` the listing states as a string and a listing that states a record without a content
/// (never seen; pinned against the mock); a removal that takes more than the record named (the
/// probe `remove` found exact matching; pinned against the mock); writing HTTPS (the client reads
/// it only; probe `https`); `ACCOUNT_EXCEEDED_ALLOWED_CONNECTION_RATE` (not reached; probes
/// `rate`, `rate2`, `rate3`); the API's answers to inputs the client never sends: record numbers
/// 0 and repeated (probe `ns`), other SRV labels (`srv`), the exact `TEXT_TOOLONG` limit between
/// 1025 and 1099 (`txt2`), other control characters, a blank or differently spelled removal
/// content (`remove`), a target name without the trailing dot (`targets`).
///
/// About 270 requests, one per interval of the client's pacing (3 s by default), about 14
/// minutes; the items of two clients at once keep that rate. Three waits for the name servers
/// (as written, as changed, as deleted, the experiment observed during the last), each up to the
/// provider's propagation timeout of 600 s. The run of 2026-12-07 (one wait per set then, and the
/// experiment waited for on its own) took 1394 s; this one is expected to take 25 to 35 minutes.
/// Run it alone, and not right after another test. A rate refusal ends the run at once without
/// the cleanup; the names it announced are then removed by hand once the refusal has ended.
/// Otherwise everything it created is deleted afterwards by name and type, also when an item
/// failed; it touches nothing else and leaves nothing behind by design.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_regru_assumptions() {
    let log = common::live::log();
    let (client, interval) = live_regru_client(1);
    let pair = [live_regru_client(2).0, live_regru_client(2).0];
    let zone = dn(&live_env("ZONEWRIGHT_LIVE_REGRU_ZONE"));
    let prefix = live_env("ZONEWRIGHT_LIVE_REGRU_PREFIX");
    let tag = format!("{:016x}", random_u64());
    let base = zone.prepend(&format!("{prefix}-{tag}")).unwrap();
    let experiment = zone
        .prepend(&format!("{prefix}-{:016x}", random_u64()))
        .unwrap();
    assert!(base != zone && experiment != base);
    assumptions(Run {
        client,
        pair,
        interval,
        zone,
        base,
        experiment,
        tag,
        requests: Requests::Live(log),
        dns: true,
    })
    .await;
}

/// The items of `live_regru_assumptions` rehearsed against the mock, without the name servers,
/// with a short pacing interval so that the two clients at once interleave as they do live:
/// every item holds, and the cleanup leaves nothing under the labels.
#[tokio::test]
async fn regru_assumptions_steps_hold_against_the_mock() {
    const INTERVAL_MS: u64 = 10;
    let mock = RegruMock::start(Seed::standard()).await;
    let build = |interval_ms: u64| {
        let settings = json!({
            "username": USER,
            "base_url": mock.base_url(),
            "min_request_interval_ms": interval_ms,
        })
        .to_string();
        Arc::new(
            AnyProvider::from_json(
                ProviderId::Regru,
                &settings,
                &SecretString::from(json!({ "password": PASSWORD }).to_string()),
                &context(),
            )
            .unwrap(),
        )
    };
    let zone = zone();
    let base = zone.prepend("zw-live-0123456789abcdef").unwrap();
    let experiment = zone.prepend("zw-live-fedcba9876543210").unwrap();
    // Two answers lost after the API applied the request, as one was live on 2026-12-07: the
    // create of the first CNAME (the client settles it with a read) and the removal of the MX at
    // `mx-apex` (the test settles it with `settle`).
    common::live::settle_injected_losses();
    let control = mock.control().clone();
    mock.faults().push(
        Fault::on("POST", "/api/regru2/zone/add_cname")
            .when(|r| r.contains("alias.zw-live-0123456789abcdef"))
            .run(move || {
                control.add_record(
                    "example.org",
                    "alias.zw-live-0123456789abcdef",
                    "CNAME",
                    "target.example.net.",
                );
            })
            .drop_connection(),
    );
    let control = mock.control().clone();
    mock.faults().push(
        Fault::on("POST", REMOVE)
            .when(|r| r.contains("mx-apex.zw-live-0123456789abcdef"))
            .run(move || {
                control.remove_records("example.org", "mx-apex.zw-live-0123456789abcdef", "MX");
            })
            .drop_connection(),
    );
    assumptions(Run {
        client: build(INTERVAL_MS),
        pair: [build(2 * INTERVAL_MS), build(2 * INTERVAL_MS)],
        interval: Duration::from_millis(INTERVAL_MS),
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
        .filter(|r| r.sub.contains("zw-live-"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    assert_eq!(mock.faults().pending(), 0, "an answer was not lost");
}

// ---- Served over DNS ---------------------------------------------------------------------------

/// What the mock holds, answered by a DNS mock through a link.
#[cfg(feature = "inspector")]
mod over_dns {
    use zonewright::{Expect, Provider, RecordType};
    use zonewright_mock::dns::{DnsMock, Role};
    use zonewright_mock::link::{LinkOptions, link};

    use super::common::link::{ask, is_absent, rd, txt, values};
    use super::{NAME, SUB, add, remove, rr, setup, zone};

    #[tokio::test]
    async fn regru_txt_value_is_served_over_dns() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        // A value with a hyphen and an underscore, as a DNS-01 value has them, and one with a
        // double quote inside, which is served as written.
        let link = link(&mock, &dns, LinkOptions::new());
        add(&client, "round-trip_1").await.unwrap();
        add(&client, "quo\"te").await.unwrap();
        link.settled().await;
        let mut served = values(ask(dns.addr(), NAME, RecordType::TXT).await);
        served.sort();
        assert_eq!(
            served,
            [rd(RecordType::TXT, "\"quo\\\"te\""), txt("round-trip_1")]
        );
        remove(&client, "quo\"te").await.unwrap();
        remove(&client, "round-trip_1").await.unwrap();
        link.settled().await;
        let answer = ask(dns.addr(), NAME, RecordType::TXT).await;
        assert!(is_absent(&answer), "{answer:?}");
        // The API has no TTL: what the client writes is published with the TTL the provider's
        // name servers were observed to serve (86400), and a value the API answers quoted is
        // served the same.
        mock.control().set_quoted(true);
        client
            .set_rrset(
                &zone(),
                &rr("www.example.org", RecordType::A, &["192.0.2.10"]),
                Expect::Absent,
            )
            .await
            .unwrap();
        add(&client, "abc123").await.unwrap();
        // A CNAME through the client, and an MX with its preference.
        client
            .set_rrset(
                &zone(),
                &rr(
                    "alias.example.org",
                    RecordType::CNAME,
                    &["target.example.net."],
                ),
                Expect::Absent,
            )
            .await
            .unwrap();
        client
            .set_rrset(
                &zone(),
                &rr("mail.example.org", RecordType::MX, &["10 mx.example.net."]),
                Expect::Absent,
            )
            .await
            .unwrap();
        // What the name servers were observed to do with a backslash: a text another writer
        // stored with one is served without it.
        mock.control()
            .add_record("example.org", "b", "TXT", "back\\slash");
        // A domain on other name servers is not published.
        mock.control()
            .add_record("elsewhere.example", SUB, "TXT", "elsewhere");
        link.settled().await;
        assert_eq!(
            values(ask(dns.addr(), "www.example.org", RecordType::A).await),
            [rd(RecordType::A, "192.0.2.10")]
        );
        assert_eq!(
            values(ask(dns.addr(), NAME, RecordType::TXT).await),
            [txt("abc123")]
        );
        assert_eq!(
            values(ask(dns.addr(), "alias.example.org", RecordType::CNAME).await),
            [rd(RecordType::CNAME, "target.example.net.")]
        );
        let published = zonewright_mock::changes::ChangeSource::published(&mock);
        assert_eq!(published.zones, ["example.org"]);
        assert!(published.rrsets.iter().all(|c| c.zone == "example.org"));
        assert_eq!(
            values(ask(dns.addr(), "b.example.org", RecordType::TXT).await),
            [txt("backslash")]
        );
        assert_eq!(
            values(ask(dns.addr(), "mail.example.org", RecordType::MX).await),
            [rd(RecordType::MX, "10 mx.example.net.")]
        );
        assert!(
            published
                .rrsets
                .iter()
                .all(|c| c.rrset.as_ref().unwrap().ttl == Some(86_400))
        );
        assert_eq!(link.skipped(), 0);
    }

    #[tokio::test]
    async fn regru_reset_returns_the_mock_to_its_seed() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        add(&client, "beforereset").await.unwrap();
        link.settled().await;
        assert!(!is_absent(&ask(dns.addr(), NAME, RecordType::TXT).await));

        mock.control().reset();
        link.settled().await;
        assert!(mock.control().txt("example.org", SUB).is_empty());
        assert!(mock.control().calls().is_empty());
        let answer = ask(dns.addr(), NAME, RecordType::TXT).await;
        assert!(is_absent(&answer), "{answer:?}");
        assert!(mock.log().is_empty());

        add(&client, "afterreset").await.unwrap();
        assert_eq!(mock.control().txt("example.org", SUB), ["afterreset"]);
    }
}

// ---- The SOA times ------------------------------------------------------------------------------

/// The API function of `zone/update_soa` in a fault pattern.
const UPDATE_SOA: &str = "/api/regru2/zone/update_soa";

/// An SOA update of the given fields.
fn soa_update(minimum: Option<u32>, ttl: Option<u32>) -> zonewright::SoaFields {
    zonewright::SoaFields {
        minimum,
        ttl: ttl.map(|secs| RrsetTtl::from_secs(secs).unwrap()),
        ..zonewright::SoaFields::default()
    }
}

/// The SOA fields a read reports: the TTL of the zone and MINIMUM, nothing else.
fn soa_read(minimum: u32, ttl: u32) -> zonewright::SoaFields {
    soa_update(Some(minimum), Some(ttl))
}

/// `get_soa` reads the zone's `soa` object, `1d` and `3h` as listed live, as the TTL of the zone
/// and MINIMUM in seconds, every other field `None`, with one read. A time in a form not seen
/// (`30m`) is `Error::Protocol`; a zone the account does not hold is `ZoneNotFound`.
#[tokio::test]
async fn regru_get_soa() {
    let (mock, client) = setup().await;
    let soa = client.get_soa(&zone()).await.unwrap();
    assert_eq!(soa, soa_read(10_800, 86_400));
    assert_eq!(mock.log().count(Some("POST"), READ), 1);
    assert_eq!(mock.log().len(), 1);

    mock.control().set_soa("example.org", "2h", "30m");
    let e = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");

    let e = client.get_soa(&dn("unknown.example")).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");
}

/// The offered field, MINIMUM, in whole hours or days: sent with the TTL of the zone as read
/// (both times are always in the request), read back, and a repeat is `Unchanged` without a
/// write. The TTL of the zone, which every record of the zone is published with, is not
/// offered: an update that names it is refused before any request.
#[tokio::test]
async fn regru_update_soa_fields() {
    use zonewright_mock::changes::ChangeSource as _;
    let (mock, client) = setup().await;
    add(&client, "soarecord").await.unwrap();

    let before = mock.log().len();
    let outcome = client
        .update_soa(&zone(), &soa_update(Some(7200), None))
        .await
        .unwrap();
    assert_eq!(outcome, SetOutcome::Replaced);
    assert_eq!(
        mock.control().soa("example.org"),
        ("1d".into(), "2h".into())
    );
    let calls: Vec<_> = mock
        .control()
        .calls()
        .into_iter()
        .filter(|c| c.function == "zone/update_soa")
        .collect();
    assert_eq!(calls.len(), 1);
    let input = &calls[0].fields["input_data"];
    assert_eq!(input["ttl"], "1d");
    assert_eq!(input["minimum_ttl"], "2h");
    assert_eq!(input["domains"], json!([{"dname": "example.org"}]));
    // The read, the write and the read after it.
    assert_eq!(mock.log().len() - before, 3);
    assert_eq!(
        client.get_soa(&zone()).await.unwrap(),
        soa_read(7200, 86_400)
    );

    let before = mock.log().len();
    let outcome = client
        .update_soa(&zone(), &soa_update(Some(7200), None))
        .await
        .unwrap();
    assert_eq!(outcome, SetOutcome::Unchanged);
    assert_eq!(mock.log().len() - before, 1);
    assert_eq!(mock.log().count(Some("POST"), UPDATE_SOA), 1);

    // The TTL of the zone is not offered: it is the TTL of every record of the zone.
    let before = mock.log().len();
    let e = client
        .update_soa(&zone(), &soa_update(Some(3600), Some(90_000)))
        .await
        .unwrap_err();
    assert_eq!(
        e.unsupported_part(),
        Some(zonewright::OperationPart::SoaField(
            zonewright::SoaField::Ttl
        ))
    );
    assert_eq!(mock.log().len(), before);
    assert_eq!(
        mock.control().soa("example.org"),
        ("1d".into(), "2h".into())
    );
    let published = mock.published();
    assert!(!published.rrsets.is_empty());
    assert!(
        published
            .rrsets
            .iter()
            .all(|c| c.rrset.as_ref().unwrap().ttl == Some(86_400)),
        "{published:?}"
    );
    // No record changed.
    assert_eq!(mock.control().txt("example.org", SUB), ["soarecord"]);

    // The TTL of the zone goes back exactly as read, whatever it is: another value than `1d`.
    mock.control().set_soa("example.org", "3h", "2h");
    let outcome = client
        .update_soa(&zone(), &soa_update(Some(3600), None))
        .await
        .unwrap();
    assert_eq!(outcome, SetOutcome::Replaced);
    let calls: Vec<_> = mock
        .control()
        .calls()
        .into_iter()
        .filter(|c| c.function == "zone/update_soa")
        .collect();
    let input = &calls.last().unwrap().fields["input_data"];
    assert_eq!(input["ttl"], "3h");
    assert_eq!(input["minimum_ttl"], "1h");
    assert_eq!(
        mock.control().soa("example.org"),
        ("3h".into(), "1h".into())
    );
}

/// Refused before any request: every field the client does not change (`Unsupported` with the field
/// as the part: those the API does not carry, and the TTL of the zone), a MINIMUM that is not a
/// whole number of hours or is zero, an empty update, the root as the zone. A refusal by the API in
/// the domain's entry is `Rejected` with its code, and nothing is read after it.
#[tokio::test]
async fn regru_update_soa_refusals() {
    let (mock, client) = setup().await;
    let host = zonewright::TargetName::parse("ns9.example.net.").unwrap();
    let unoffered = [
        (
            zonewright::SoaField::Mname,
            zonewright::SoaFields {
                mname: Some(host.clone()),
                ..zonewright::SoaFields::default()
            },
        ),
        (
            zonewright::SoaField::Rname,
            zonewright::SoaFields {
                rname: Some(host),
                ..zonewright::SoaFields::default()
            },
        ),
        (
            zonewright::SoaField::Serial,
            zonewright::SoaFields {
                serial: Some(2),
                ..zonewright::SoaFields::default()
            },
        ),
        (
            zonewright::SoaField::Refresh,
            zonewright::SoaFields {
                refresh: Some(3600),
                ..zonewright::SoaFields::default()
            },
        ),
        (
            zonewright::SoaField::Retry,
            zonewright::SoaFields {
                retry: Some(600),
                ..zonewright::SoaFields::default()
            },
        ),
        (
            zonewright::SoaField::Expire,
            zonewright::SoaFields {
                expire: Some(604_800),
                ..zonewright::SoaFields::default()
            },
        ),
        (zonewright::SoaField::Ttl, soa_update(None, Some(7200))),
        (
            zonewright::SoaField::Ttl,
            zonewright::SoaFields {
                ttl: Some(RrsetTtl::ProviderDefault),
                ..zonewright::SoaFields::default()
            },
        ),
    ];
    for (field, update) in unoffered {
        // Named together with an offered field, the unoffered one still refuses the whole update.
        let update = zonewright::SoaFields {
            minimum: Some(3600),
            ..update
        };
        let e = client.update_soa(&zone(), &update).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{field}: {e:?}");
        assert_eq!(
            e.unsupported_part(),
            Some(zonewright::OperationPart::SoaField(field))
        );
    }
    for update in [
        soa_update(Some(0), None),
        soa_update(Some(90), None),
        soa_update(Some(5400), None),
        zonewright::SoaFields::default(),
    ] {
        let e = client.update_soa(&zone(), &update).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{update:?}: {e:?}");
    }
    let e = client
        .update_soa(&DomainName::root(), &soa_update(Some(3600), None))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());

    // A refusal in the domain's entry (the code is invented: the API's answer to a time it does
    // not take was not observed).
    mock.faults().push(
        Fault::on("POST", UPDATE_SOA).respond(
            200,
            json!({"result": "success", "answer": {"domains": [{
                "dname": "example.org", "result": "error", "error_code": "INVALID_TTL",
                "error_text": "TTL is invalid", "service_id": "1",
            }]}})
            .to_string(),
        ),
    );
    let e = client
        .update_soa(&zone(), &soa_update(Some(7200), None))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("INVALID_TTL"));
    assert!(!e.maybe_applied(), "{e:?}");
    // The read and the refused write; no read after it.
    assert_eq!(mock.log().len(), 2);
    assert_eq!(
        mock.control().soa("example.org"),
        ("1d".into(), "3h".into())
    );
}

/// A write the API answers with success and does not apply is found by the read after it:
/// `Rejected` with `maybe_applied` true, naming the field.
#[tokio::test]
async fn regru_update_soa_read_back() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("POST", UPDATE_SOA).respond(200, domain_ok(json!({}))));
    let e = client
        .update_soa(&zone(), &soa_update(Some(7200), None))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert!(e.to_string().contains("minimum"), "{e}");
    assert_eq!(mock.log().count(Some("POST"), READ), 2);
    assert_eq!(
        mock.control().soa("example.org"),
        ("1d".into(), "3h".into())
    );

    // The value the API was seen to answer `success` for and not apply (MINIMUM `4h`, observed
    // on 2026-12-09; the mock drops it as the API did): the read after the write finds MINIMUM
    // unchanged, `Rejected` with `maybe_applied` true; nothing is retried.
    let before = mock.log().len();
    let e = client
        .update_soa(&zone(), &soa_update(Some(4 * 3600), None))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert!(e.to_string().contains("minimum"), "{e}");
    // The read, the one write, the read after it.
    assert_eq!(mock.log().len() - before, 3);
    assert_eq!(mock.log().count(Some("POST"), UPDATE_SOA), 2);
    let input = &mock
        .control()
        .calls()
        .into_iter()
        .rfind(|c| c.function == "zone/update_soa")
        .unwrap()
        .fields["input_data"];
    assert_eq!(input["minimum_ttl"], "4h");
    assert_eq!(input["ttl"], "1d");
    assert_eq!(
        client.get_soa(&zone()).await.unwrap(),
        soa_read(10_800, 86_400)
    );
}

/// The API refuses `minimum_ttl` without `ttl` in the domain's entry (`NO_PARAM`, observed on
/// 2026-12-09); the mock does the same, and the client never sends one without the other. A
/// refusal of that shape is `Rejected` with its code, nothing read after it.
#[tokio::test]
async fn regru_update_soa_sends_the_ttl_the_api_requires() {
    let (mock, client) = setup().await;
    client
        .update_soa(&zone(), &soa_update(Some(3600), None))
        .await
        .unwrap();
    let calls: Vec<_> = mock
        .control()
        .calls()
        .into_iter()
        .filter(|c| c.function == "zone/update_soa")
        .collect();
    assert!(
        calls
            .iter()
            .all(|c| c.fields["input_data"]["ttl"].as_str() == Some("1d")),
        "{calls:?}"
    );
    // The answer the API gave to a call without `ttl`.
    mock.faults().push(
        Fault::on("POST", UPDATE_SOA).respond(
            200,
            json!({"result": "success", "answer": {"domains": [{
                "dname": "example.org", "result": "error", "error_code": "NO_PARAM",
                "error_params": {"ttl": null}, "error_text": "", "service_id": "1",
            }]}, "charset": "utf-8", "messagestore": null})
            .to_string(),
        ),
    );
    let before = mock.log().len();
    let e = client
        .update_soa(&zone(), &soa_update(Some(7200), None))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("NO_PARAM"));
    assert_eq!(mock.log().len() - before, 2);
    assert_eq!(
        mock.control().soa("example.org"),
        ("1d".into(), "1h".into())
    );
}

/// What reg.ru does not offer is `Unsupported` before any request: the kept reading of TXT
/// (its API carries a record as one text), and a write of the NS rrset at the zone apex (the
/// provider's own servers).
#[tokio::test]
async fn regru_extras_not_offered_send_nothing() {
    let (mock, client) = setup().await;
    let kept = RrSet::new_txt_kept(
        name(),
        None,
        [zonewright::CharacterStrings::new(["a", "b"]).unwrap()],
    )
    .unwrap();
    let e = client
        .get_rrset_with(
            &zone(),
            &name(),
            RecordType::TXT,
            zonewright::TxtBoundaries::Kept,
        )
        .await
        .unwrap_err();
    assert_eq!(
        e.unsupported_part(),
        Some(zonewright::OperationPart::TxtBoundariesKept)
    );
    let e = client
        .list_rrsets_with(&zone(), zonewright::TxtBoundaries::Kept)
        .await
        .unwrap_err();
    assert_eq!(
        e.unsupported_part(),
        Some(zonewright::OperationPart::TxtBoundariesKept)
    );
    let e = client
        .set_rrset(&zone(), &kept, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(
        e.unsupported_part(),
        Some(zonewright::OperationPart::TxtBoundariesKept)
    );
    let apex = rr(
        "example.org",
        RecordType::NS,
        &["ns1.reg.ru.", "ns2.reg.ru."],
    );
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

/// MINIMUM of the SOA of the zone the maintainer names (`ZONEWRIGHT_LIVE_REGRU_ZONE`), changed and
/// set back (`common::live::apex_at`): the SOA times are read; MINIMUM, the one field `update_soa`
/// offers, is changed by an hour and read back, and a repeat is `Unchanged`; every other field, the
/// TTL of the zone included, and an apex NS write are refused before any request (NOT APPLICABLE);
/// MINIMUM is set back afterwards, also when the body failed, and printed so that it can be set
/// back by hand when the cleanup cannot.
///
/// This is the one apex test in a delegated zone (`TESTING_PROVIDERS.md`, section 14): reg.ru
/// has no throwaway zone (a zone exists only for a registered domain), and the maintainer allowed
/// this write of the SOA timers of its test zone, set back at the end. The TTL of the zone is never
/// written: it is the TTL every record of the zone is served with.
///
/// About 10 requests (30 s at the default interval). NOT COVERED: MINIMUM as the name servers serve
/// it (the TTL of negative answers). The test does not ask the name servers: they served an
/// applied MINIMUM 20 to 280 seconds after the change (probe of 2026-12-09), longer than this
/// test runs, so a check of the served SOA here would fail on time alone.
///
/// After a rate refusal nothing more is sent, the restore included (`TESTING_PROVIDERS.md`, section
/// 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_regru_apex() {
    let (client, _) = live_regru_client(1);
    let zone = dn(&live_env("ZONEWRIGHT_LIVE_REGRU_ZONE"));
    common::live::apex_at(client, zone).await;
}

/// The steps of `live_regru_apex` against the mock (`common::apex::twin`), and the restore of
/// the live test after a body that stopped half-way.
#[tokio::test]
async fn regru_apex_steps_hold_against_the_mock() {
    let (mock, client) = setup().await;
    let log = mock.log().clone();
    common::apex::twin(&client, &zone(), move || log.len()).await;
    assert_eq!(
        mock.control().soa("example.org"),
        ("1d".into(), "3h".into())
    );
}
