//! Tests of the Azure DNS client (`azure_dns`) against its mock (`zonewright_mock::azure_dns`).
//! No network; fixtures are synthetic. The live tests at the end are `#[ignore]` and run only by
//! the maintainer.
#![cfg(feature = "azure_dns")]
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
use zonewright::providers::azure_dns::{AzureDns, AzureDnsConfig, AzureDnsCredentials};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    OperationPart, Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl,
    SetOutcome, SkipReason, SoaField, SoaFields, TargetName, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::axum;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::azure_dns::{AzureDnsMock, Paging, Seed};
use zonewright_mock::echo::{EchoServer, Echoed, Render};

use common::echo::{
    CANARY_KEY, CANARY_PASSWORD, Dialect, LogCapture, REDACTED, assert_clean, dialects,
};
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

assert_not_impl!(AzureDns: std::fmt::Display, serde::Serialize);
assert_not_impl!(AzureDnsCredentials: std::fmt::Display, serde::Serialize);

// ---- Fixtures ----------------------------------------------------------------------------------

/// The client secret of the standard seed.
const SECRET: &str = "test-only-secret";

/// The owner name most tests write to.
const NAME: &str = "_acme-challenge.example.org";

/// The owner name the record-level tests write to.
const REC: &str = "rec.example.org";

/// Path patterns of the mock.
const TOKEN_PATH: &str = "/*/oauth2/v2.0/token";
const ZONES: &str = "/subscriptions/*/resourceGroups/*/providers/Microsoft.Network/dnsZones";
const ZONE: &str = "/subscriptions/*/resourceGroups/*/providers/Microsoft.Network/dnsZones/*";
const RECORDSETS: &str =
    "/subscriptions/*/resourceGroups/*/providers/Microsoft.Network/dnsZones/*/recordsets";
const TXT_SET: &str =
    "/subscriptions/*/resourceGroups/*/providers/Microsoft.Network/dnsZones/*/TXT/*";
const ANY_SET: &str =
    "/subscriptions/*/resourceGroups/*/providers/Microsoft.Network/dnsZones/*/*/*";
const REC_A: &str =
    "/subscriptions/*/resourceGroups/*/providers/Microsoft.Network/dnsZones/*/A/rec";

fn zone() -> DomainName {
    dn("example.org")
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// A TXT record object of one string.
fn txt_record(value: &str) -> Value {
    json!({ "value": [value] })
}

fn config_for(seed: &Seed, login: String, management: String) -> AzureDnsConfig {
    let mut config = AzureDnsConfig::new(
        seed.tenant_id.clone(),
        seed.client_id.clone(),
        seed.subscription_id.clone(),
        seed.resource_group.clone(),
    );
    config.login_url = login;
    config.management_url = management;
    config
}

fn client_for(mock: &AzureDnsMock, seed: &Seed, secret: &str, ctx: &Context) -> AzureDns {
    AzureDns::new(
        config_for(seed, mock.login_url(), mock.management_url()),
        AzureDnsCredentials::new(SecretString::from(secret.to_owned())),
        ctx,
    )
    .unwrap()
}

async fn setup() -> (AzureDnsMock, AzureDns) {
    let mock = AzureDnsMock::start(Seed::standard()).await;
    let client = client_for(&mock, &Seed::standard(), SECRET, &context());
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

/// Number of write requests the mock received: `PUT` and `DELETE` of record sets.
fn writes(mock: &AzureDnsMock) -> usize {
    let log = mock.log();
    log.count(Some("PUT"), ANY_SET) + log.count(Some("DELETE"), ANY_SET)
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

/// Every `PUT` and `DELETE` of a record set the server received carried exactly one condition:
/// `If-Match` or `If-None-Match` (a `DELETE` only `If-Match`).
fn assert_conditional(log: &zonewright_mock::RequestLog) {
    for entry in log.entries() {
        let write = entry.matches(Some("PUT"), ANY_SET) || entry.matches(Some("DELETE"), ANY_SET);
        if !write {
            continue;
        }
        let matched = entry.header("if-match").is_some();
        let none = entry.header("if-none-match") == Some("*");
        assert!(
            matched != none,
            "a write without exactly one condition: {entry:?}"
        );
        if entry.method == Method::DELETE {
            assert!(matched, "a delete without If-Match: {entry:?}");
        }
    }
}

/// The strings of the TXT records at [`NAME`].
fn stored_txt(mock: &AzureDnsMock) -> Vec<Vec<String>> {
    mock.control().txt(NAME)
}

fn strings(values: &[&str]) -> Vec<Vec<String>> {
    values.iter().map(|v| vec![(*v).to_owned()]).collect()
}

// ---- Secrets (design section 12.2) -------------------------------------------------------------

/// What the echo's record set read answers: no record set, one with a foreign value, or one
/// with the value `v1`.
#[derive(Clone, Copy, Debug)]
enum Existing {
    Nothing,
    Foreign,
    Ours,
}

/// Which requests the echo answers like the API; the others are the echo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answered {
    /// None: the zone listing of `check` is the echo.
    Nothing,
    /// The zone listing, the zone and the record set reads: the request of the operation is
    /// the echo.
    Reads,
}

fn ok(body: Value) -> axum::response::Response {
    (StatusCode::OK, axum::Json(body)).into_response()
}

/// A renderer that answers like the API what `answered` says, and every other request with
/// `errors`.
fn answering(errors: Render, existing: Existing, answered: Answered) -> Render {
    Arc::new(move |e: &Echoed| {
        if e.method != Method::GET {
            return errors(e);
        }
        let segments: Vec<&str> = e.path.trim_matches('/').split('/').collect();
        match (answered, segments.get(7..).unwrap_or_default()) {
            (Answered::Reads, []) => ok(json!({ "value": [{ "name": "example.org" }] })),
            (Answered::Reads, [zone]) => ok(json!({ "name": zone })),
            (Answered::Reads, [_, rtype, set]) => {
                let value = match existing {
                    Existing::Nothing => {
                        return (
                            StatusCode::NOT_FOUND,
                            axum::Json(json!({"error": {"code": "NotFound", "message": "x"}})),
                        )
                            .into_response();
                    }
                    Existing::Foreign => "foreign",
                    Existing::Ours => "v1",
                };
                ok(json!({
                    "name": set, "type": format!("Microsoft.Network/dnsZones/{rtype}"),
                    "etag": "e-1",
                    "properties": { "TTL": 3600, "TXTRecords": [{ "value": [value] }] },
                }))
            }
            _ => errors(e),
        }
    })
}

/// A client of the echo: Resource Manager below `/`, the identity platform below
/// `/echo-token`, which the echo answers with a token unless the case says otherwise.
fn echo_client(echo: &EchoServer, ctx: &Context) -> AzureDns {
    let seed = Seed::standard();
    AzureDns::new(
        config_for(&seed, echo.url("/echo-token"), echo.url("")),
        AzureDnsCredentials::new(SecretString::from(CANARY_PASSWORD.to_owned())),
        ctx,
    )
    .unwrap()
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

async fn run(client: &AzureDns, op: Op) -> Result<String, Error> {
    let ours = rrset(NAME, RecordType::TXT, None, &["\"v1\""]);
    match op {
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
    }
}

/// The canaries of the echo tests: the client secret and the token the echo issues.
fn echo_secrets(echo: &EchoServer) -> [String; 2] {
    [CANARY_PASSWORD.to_owned(), echo.issued_token().to_owned()]
}

fn assert_echo_clean(label: &str, text: &str, echo: &EchoServer) {
    let secrets = echo_secrets(echo);
    let secrets: Vec<&str> = secrets.iter().map(String::as_str).collect();
    assert_clean(label, text, &secrets);
}

/// Every case of one dialect, on a server of its own.
async fn echo_dialect(dialect: Dialect) {
    let ctx = context();
    let echo = EchoServer::start(200).await;
    // The token endpoint repeats the token request, client secret included.
    for status in [400, 401, 403] {
        let label = format!("{} {:?} {status} token", dialect.name, dialect.spelling);
        echo.reset(dialect.echo(status).token_path("/no-token-endpoint"));
        let client = echo_client(&echo, &ctx);
        let e = client.check(&[zone()]).await.unwrap_err();
        let text = format!("{e} | {e:?} | {client:?}");
        assert!(text.contains(REDACTED), "{label}: {text}");
        assert_echo_clean(&label, &text, &echo);
        assert_eq!(
            echo.log()
                .count(Some("POST"), "/echo-token/*/oauth2/v2.0/token"),
            1,
            "{label}"
        );
    }
    // The zone listing of `check`, with a token the echo issued.
    for status in [400, 401, 403, 404] {
        let label = format!("{} {:?} {status} zones", dialect.name, dialect.spelling);
        echo.reset(dialect.echo(status).render(answering(
            dialect.render.clone(),
            Existing::Nothing,
            Answered::Nothing,
        )));
        let client = echo_client(&echo, &ctx);
        let e = client.check(&[zone()]).await.unwrap_err();
        let text = format!("{e} | {e:?} | {client:?}");
        assert!(text.contains(REDACTED), "{label}: {text}");
        assert_echo_clean(&label, &text, &echo);
        // The token `check` obtained is cached, so a 401 replaces it once for the read.
        let expected = if status == 401 { 2 } else { 1 };
        assert_eq!(echo.log().count(Some("GET"), ZONES), expected, "{label}");
    }
    // The request of each operation. A 401 to a write is not repeated and ends in a constant
    // text (the cached token was refused), so it is covered by the reads.
    for (existing, op, statuses) in [
        (
            Existing::Nothing,
            Op::Add,
            [400, 403, 404, 409, 412, 500].as_slice(),
        ),
        (
            Existing::Foreign,
            Op::Add,
            [400, 403, 409, 412, 500].as_slice(),
        ),
        (Existing::Ours, Op::Remove, [400, 403, 412, 500].as_slice()),
        (Existing::Nothing, Op::List, [400, 401, 403].as_slice()),
        (Existing::Foreign, Op::Set, [400, 403, 412, 500].as_slice()),
        (Existing::Foreign, Op::Delete, [400, 403, 412].as_slice()),
    ] {
        for &status in statuses {
            let label = format!(
                "{} {:?} {status} {op:?} {existing:?}",
                dialect.name, dialect.spelling
            );
            echo.reset(dialect.echo(status).render(answering(
                dialect.render.clone(),
                existing,
                Answered::Reads,
            )));
            let client = echo_client(&echo, &ctx);
            let report = client.check(&[zone()]).await.unwrap();
            assert!(report.zones[0].found, "{label}");
            let text = match run(&client, op).await {
                Ok(outcome) => panic!("{label}: the echo accepted the operation: {outcome}"),
                Err(e) => format!("{e} | {e:?} | {client:?}"),
            };
            assert!(
                text.contains(REDACTED),
                "{label}: the echo did not reach the error: {text}"
            );
            assert_echo_clean(&label, &text, &echo);
            let (method, path) = match (op, existing) {
                (Op::Add | Op::Set, _) => ("PUT", TXT_SET),
                (Op::Remove | Op::Delete, _) => ("DELETE", TXT_SET),
                (Op::List, _) => ("GET", RECORDSETS),
            };
            // A refused cached token is replaced once for a read.
            let expected = if matches!(op, Op::List) && status == 401 {
                2
            } else {
                1
            };
            assert_eq!(
                echo.log().count(Some(method), path),
                expected,
                "{label}: the request did not reach the echo exactly once"
            );
            assert_conditional(echo.log());
        }
    }
}

/// The token request, `check` and every kind of request against an echo that repeats it, for
/// every dialect, each on a server of its own: the token endpoint answering with the client
/// secret echoed, the zone listing, and the write (or listing) of each operation. Every error
/// shows the redaction marker, no canary appears, and each echoed request was sent once.
#[tokio::test]
async fn azure_dns_secret_echo() {
    let tasks: Vec<_> = dialects()
        .into_iter()
        .map(|dialect| tokio::spawn(echo_dialect(dialect)))
        .collect();
    for task in tasks {
        if let Err(e) = task.await {
            std::panic::resume_unwind(e.into_panic());
        }
    }
}

/// A `TRACE` capture over successes, a 401 with a token the mock no longer accepts, a 500, an
/// expired token and a wrong secret: the transport's events are there, and no canary and no
/// issued token is.
#[tokio::test(flavor = "current_thread")]
async fn azure_dns_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.client_secret = CANARY_PASSWORD.into();
    let mock = AzureDnsMock::start(seed.clone()).await;
    let client = client_for(&mock, &seed, CANARY_PASSWORD, &context());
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
        .push(Fault::on("GET", TXT_SET).always().status(401));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?}"));
    mock.faults().clear();

    mock.faults().push(Fault::on("PUT", TXT_SET).status(500));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    mock.control().expire_tokens();
    add(&client, "v3").await.unwrap();

    let wrong = client_for(&mock, &seed, CANARY_KEY, &context());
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
            "azure_dns logs and errors",
            text,
            &[CANARY_PASSWORD, CANARY_KEY],
        );
        assert!(
            !text.contains("azure-mock-token"),
            "an issued token leaks: {text}"
        );
    }
    assert_conditional(mock.log());
}

/// The token request is the documented form at `/{tenant}/oauth2/v2.0/token` without an
/// `Authorization` header; every Resource Manager request carries the token as `Bearer` and
/// `api-version=2018-05-01`, and no secret in a path or a query.
#[tokio::test]
async fn azure_dns_request_shapes() {
    let (mock, client) = setup().await;
    client.check(&[zone()]).await.unwrap();
    add(&client, "v1").await.unwrap();
    client.list_rrsets(&zone()).await.unwrap();
    let entries = mock.log().entries();
    let token = entries
        .iter()
        .find(|e| e.matches(Some("POST"), TOKEN_PATH))
        .unwrap();
    assert_eq!(token.path, "/test-tenant.example/oauth2/v2.0/token");
    assert_eq!(token.header("authorization"), None);
    assert!(
        token
            .header("content-type")
            .unwrap()
            .starts_with("application/x-www-form-urlencoded")
    );
    assert_eq!(
        token.body_str(),
        "client_id=zw-test-client&scope=https%3A%2F%2Fmanagement.azure.com%2F%2F.default\
         &client_secret=test-only-secret&grant_type=client_credentials"
    );
    let api: Vec<_> = entries
        .iter()
        .filter(|e| e.path.starts_with("/subscriptions/"))
        .collect();
    assert!(api.len() >= 4, "{api:?}");
    for entry in api {
        assert_eq!(
            entry.header("authorization"),
            Some("Bearer azure-mock-token-1"),
            "{entry:?}"
        );
        assert_eq!(
            entry.query.as_deref(),
            Some("api-version=2018-05-01"),
            "{entry:?}"
        );
        assert!(entry.path.starts_with(
            "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/zw-test-rg/\
             providers/Microsoft.Network/dnsZones"
        ));
        assert!(!entry.contains(SECRET), "{entry:?}");
    }
    // The create carries `If-None-Match: *`, the documented body and the configured TTL.
    let put = mock.log().matching(Some("PUT"), TXT_SET).pop().unwrap();
    assert_eq!(put.header("if-none-match"), Some("*"));
    assert_eq!(put.header("if-match"), None);
    assert_eq!(
        put.body_json().unwrap(),
        json!({"properties": {"TTL": 60, "TXTRecords": [{"value": ["v1"]}]}})
    );
    assert!(
        put.path
            .ends_with("/dnsZones/example.org/TXT/_acme-challenge")
    );
    // A change carries `If-Match` with the etag read.
    let etag = mock.control().rrset(NAME, "TXT").unwrap().etag;
    add(&client, "v2").await.unwrap();
    let put = mock.log().matching(Some("PUT"), TXT_SET).pop().unwrap();
    assert_eq!(put.header("if-match"), Some(etag.as_str()));
    assert_eq!(put.header("if-none-match"), None);
    // Removing one of two values rewrites the set under its etag; removing the last deletes it
    // under the etag read just before.
    let etag = mock.control().rrset(NAME, "TXT").unwrap().etag;
    remove(&client, "v1").await.unwrap();
    let put = mock.log().matching(Some("PUT"), TXT_SET).pop().unwrap();
    assert_eq!(put.header("if-match"), Some(etag.as_str()));
    let etag = mock.control().rrset(NAME, "TXT").unwrap().etag;
    remove(&client, "v2").await.unwrap();
    let delete = mock.log().matching(Some("DELETE"), TXT_SET).pop().unwrap();
    assert_eq!(delete.header("if-match"), Some(etag.as_str()));
    assert_eq!(delete.header("if-none-match"), None);
    // The apex is `@` in a path.
    let apex = rrset(
        "example.org",
        RecordType::MX,
        None,
        &["10 mail.example.org."],
    );
    client.set_rrset(&zone(), &apex, Expect::Any).await.unwrap();
    let put = mock.log().matching(Some("PUT"), ANY_SET).pop().unwrap();
    assert!(put.path.ends_with("/dnsZones/example.org/MX/@"), "{put:?}");
    assert_conditional(mock.log());
}

/// One token serves every request until it is refused or due; `check` always obtains a new
/// one. A token the service refuses is replaced once for a read; for a write the operation
/// ends with `Transient` and its repeat obtains a new one.
#[tokio::test]
async fn azure_dns_token_is_cached_and_renewed() {
    let (mock, client) = setup().await;
    add(&client, "v1").await.unwrap();
    add(&client, "v2").await.unwrap();
    client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(mock.control().tokens_issued(), 1);
    client.check(&[zone()]).await.unwrap();
    assert_eq!(mock.control().tokens_issued(), 2);

    mock.control().expire_tokens();
    client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap();
    assert_eq!(mock.control().tokens_issued(), 3);

    // A write refused for its cached token is not repeated.
    mock.faults().push(Fault::on("PUT", TXT_SET).status(401));
    let puts = mock.log().count(Some("PUT"), TXT_SET);
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(mock.log().count(Some("PUT"), TXT_SET), puts + 1);
    assert_eq!(add(&client, "v3").await.unwrap(), AddOutcome::Appended);
    assert_eq!(mock.control().tokens_issued(), 4);
    assert_conditional(mock.log());
}

/// A wrong secret (`401 invalid_client`), another tenant and a scope the endpoint refuses
/// (`400`) are `Auth`, with the identity platform's description.
#[tokio::test]
async fn azure_dns_token_refusals_are_auth() {
    let mock = AzureDnsMock::start(Seed::standard()).await;
    let seed = Seed::standard();
    let wrong = client_for(&mock, &seed, "not-the-secret", &context());
    let e = wrong.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert!(e.to_string().contains("AADSTS7000215"), "{e}");
    let mut other = seed.clone();
    other.tenant_id = "other-tenant.example".into();
    let e = client_for(&mock, &other, SECRET, &context())
        .check(&[zone()])
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    let mut config = config_for(&seed, mock.login_url(), mock.management_url());
    config.scope = "https://management.azure.com/.default".into();
    let client = AzureDns::new(
        config,
        AzureDnsCredentials::new(SecretString::from(SECRET)),
        &context(),
    )
    .unwrap();
    let e = add(&client, "v1").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert!(e.to_string().contains("AADSTS70011"), "{e}");
    assert_eq!(writes(&mock), 0);
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request, token requests included.
#[tokio::test]
async fn azure_dns_name_outside_zone_sends_nothing() {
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
async fn azure_dns_add_is_idempotent() {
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
    assert_eq!(stored_txt(&mock), strings(&["AAA", "BBB"]));
    assert_conditional(mock.log());
}

/// Removing an absent value next to foreign ones writes nothing; adding and removing our value
/// leaves the foreign records (one with two strings, one outside the client's rule), the TTL and
/// the metadata as they were. A single foreign value is never a reason to delete the set.
#[tokio::test]
async fn azure_dns_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let foreign = json!([
        {"value": ["foreign"]},
        {"value": ["two", "strings"]},
        {"value": ["quo\"ted"]},
    ]);
    control.insert_rrset(NAME, "TXT", 7200, foreign.clone());
    control.edit_rrset(NAME, "TXT", |set| {
        set.properties
            .insert("metadata".into(), json!({"owner": "someone"}));
    });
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
    assert_eq!(during.ttl(), Some(7200));
    let mut expected = foreign.as_array().unwrap().clone();
    expected.push(txt_record("ours"));
    assert_eq!(
        during.properties["TXTRecords"],
        Value::Array(expected.clone())
    );
    let put = mock.log().matching(Some("PUT"), TXT_SET).pop().unwrap();
    assert_eq!(
        put.body_json().unwrap(),
        json!({"properties": {
            "TTL": 7200, "metadata": {"owner": "someone"}, "TXTRecords": expected,
        }})
    );
    assert_eq!(
        client
            .remove_txt_value(&zone(), &name(), &ours)
            .await
            .unwrap(),
        RemoveOutcome::Removed
    );
    let after = control.rrset(NAME, "TXT").unwrap();
    assert_eq!(after.properties, original.properties);
    // "two" + "strings" is the value "twostrings", not "two".
    assert_eq!(
        remove(&client, "two").await.unwrap(),
        RemoveOutcome::NotPresent
    );

    // A single foreign value: nothing is deleted.
    let other = "_acme-challenge.www.example.org";
    control.insert_rrset(other, "TXT", 3600, json!([{"value": ["foreign"]}]));
    let before = writes(&mock);
    assert_eq!(
        client
            .remove_txt_value(&zone(), &dn(other), &ours)
            .await
            .unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), before);
    assert_eq!(control.txt(other), strings(&["foreign"]));
    assert_conditional(mock.log());
}

#[tokio::test]
async fn azure_dns_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().rrset(NAME, "TXT").is_none());
    assert_eq!(mock.log().count(Some("DELETE"), TXT_SET), 1);
    assert_eq!(mock.log().count(Some("PUT"), TXT_SET), 1);
    assert_conditional(mock.log());
}

#[tokio::test]
async fn azure_dns_remove_is_idempotent() {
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
    assert_conditional(mock.log());
}

/// Two clients sharing a `Context` add to one name at once, the first create delayed: both
/// values end up in the record set, without a refused condition.
#[tokio::test]
async fn azure_dns_concurrent_adds_are_serialized() {
    let mock = AzureDnsMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_for(&mock, &Seed::standard(), SECRET, &ctx);
    let b = client_for(&mock, &Seed::standard(), SECRET, &ctx);
    mock.faults()
        .push(Fault::on("PUT", TXT_SET).delay(Duration::from_millis(300)));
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
    assert_eq!(values, strings(&["AAA", "BBB"]));
    assert_eq!(mock.log().count(Some("PUT"), TXT_SET), 2);
    assert_conditional(mock.log());
}

/// Another writer changes the record set between the client's read and its write: the service
/// refuses the conditional write, the client reads again, sees another etag, and runs the
/// operation once more; the foreign value is kept. When the record set changes before every
/// write, the second refusal is `Conflict` and nothing of ours was written. The same for a
/// create meeting a record set created meanwhile, for a delete, and for `set_rrset`. The status
/// of a failed condition is not documented: the cases run under several, since the client
/// decides by its new read, not by the status.
#[tokio::test]
async fn azure_dns_concurrent_change_is_conflict() {
    for (status, code) in [
        (412, "PreconditionFailed"),
        (409, "Conflict"),
        (400, "BadRequest"),
    ] {
        concurrent_change(status, code).await;
    }
}

async fn concurrent_change(status: u16, code: &str) {
    let (mock, client) = setup().await;
    mock.control().set_failed_condition(status, code);
    add(&client, "AAA").await.unwrap();
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("PUT", TXT_SET).pass().run(move || {
            hook.edit_rrset(NAME, "TXT", |set| {
                set.properties.insert(
                    "TXTRecords".into(),
                    json!([{"value": ["AAA"]}, {"value": ["foreign"]}]),
                );
            });
        }));
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    assert_eq!(stored_txt(&mock), strings(&["AAA", "foreign", "BBB"]));
    // Two PUTs: the refused one and the repeat; three reads of the set.
    assert_eq!(mock.log().count(Some("PUT"), TXT_SET), 3);

    // A change before every write: `Conflict` after the repeat.
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("PUT", TXT_SET).pass().always().run(move || {
            hook.edit_rrset(NAME, "TXT", |_| {});
        }));
    let puts = mock.log().count(Some("PUT"), TXT_SET);
    let e = add(&client, "CCC").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(mock.log().count(Some("PUT"), TXT_SET), puts + 2);
    assert_eq!(stored_txt(&mock), strings(&["AAA", "foreign", "BBB"]));
    // Removing one of three values is a rewrite, refused the same way.
    let puts = mock.log().count(Some("PUT"), TXT_SET);
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(mock.log().count(Some("PUT"), TXT_SET), puts + 2);
    assert_eq!(stored_txt(&mock), strings(&["AAA", "foreign", "BBB"]));
    mock.faults().clear();

    // The record level, and a delete under a changed set.
    mock.control()
        .insert_rrset(REC, "A", 3600, json!([{"ipv4Address": "192.0.2.1"}]));
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("DELETE", REC_A).pass().always().run(move || {
            hook.edit_rrset(REC, "A", |_| {});
        }));
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(mock.log().count(Some("DELETE"), REC_A), 2);
    assert!(mock.control().rrset(REC, "A").is_some());
    mock.faults().clear();

    // A create meets a record set another writer created after the read.
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("PUT", "**/TXT/other").pass().run(move || {
            hook.insert_rrset(
                "other.example.org",
                "TXT",
                300,
                json!([{"value": ["foreign"]}]),
            );
        }));
    let other = dn("other.example.org");
    assert_eq!(
        client
            .add_txt_value(&zone(), &other, &txt("ours"), None)
            .await
            .unwrap(),
        AddOutcome::Appended
    );
    assert_eq!(
        mock.control().txt("other.example.org"),
        strings(&["foreign", "ours"])
    );
    assert_eq!(
        mock.control()
            .rrset("other.example.org", "TXT")
            .unwrap()
            .ttl(),
        Some(300)
    );

    // `set_rrset` replacing a set another writer changes after the read: the repeat reads the
    // change; `Expect::Any` then writes over it, `Expect::Matches` of the first state fails.
    let first = rrset(REC, RecordType::A, Some(3600), &["192.0.2.1"]);
    let wanted = rrset(REC, RecordType::A, None, &["192.0.2.2"]);
    let changed = || {
        let hook = mock.control().clone();
        Fault::on("PUT", REC_A).pass().run(move || {
            hook.edit_rrset(REC, "A", |set| {
                set.properties
                    .insert("ARecords".into(), json!([{"ipv4Address": "192.0.2.9"}]));
            });
        })
    };
    mock.faults().push(changed());
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Matches(&first))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    assert_eq!(
        mock.control().rrset(REC, "A").unwrap().records(),
        [json!({"ipv4Address": "192.0.2.9"})]
    );
    mock.control()
        .insert_rrset(REC, "A", 3600, json!([{"ipv4Address": "192.0.2.1"}]));
    mock.faults().push(changed());
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        mock.control().rrset(REC, "A").unwrap().records(),
        [json!({"ipv4Address": "192.0.2.2"})]
    );
    // `set_rrset` creating a set another writer creates after the read.
    let created = || {
        let hook = mock.control().clone();
        Fault::on("PUT", "**/A/new").pass().run(move || {
            hook.insert_rrset(
                "new.example.org",
                "A",
                600,
                json!([{"ipv4Address": "192.0.2.7"}]),
            );
        })
    };
    let new = rrset("new.example.org", RecordType::A, None, &["192.0.2.8"]);
    mock.faults().push(created());
    let e = client
        .set_rrset(&zone(), &new, Expect::Absent)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    assert_eq!(
        mock.control()
            .rrset("new.example.org", "A")
            .unwrap()
            .records(),
        [json!({"ipv4Address": "192.0.2.7"})]
    );
    mock.control().delete_rrset("new.example.org", "A");
    mock.faults().push(created());
    assert_eq!(
        client.set_rrset(&zone(), &new, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        mock.control().rrset("new.example.org", "A").unwrap().ttl(),
        Some(600)
    );
    assert_conditional(mock.log());
}

/// Every write is sent once: a 502, a 429 (throttled, and the documented lock of another
/// operation) and a 401 on the create, the change and the delete are the operation's error,
/// with exactly one such request each; the repeat starts with a read and converges.
#[tokio::test]
async fn azure_dns_writes_are_sent_once() {
    let (mock, client) = setup().await;
    for (method, op) in [("PUT", "create"), ("PUT", "change"), ("DELETE", "remove")] {
        if op == "change" {
            add(&client, "AAA").await.unwrap();
        }
        let mut sent = mock.log().count(Some(method), TXT_SET);
        for (fault, kind) in [
            (Fault::on(method, TXT_SET).status(502), ErrorKind::Transient),
            (
                Fault::on(method, TXT_SET).rate_limited("1"),
                ErrorKind::RateLimited,
            ),
            (Fault::on(method, TXT_SET).status(401), ErrorKind::Transient),
        ] {
            mock.faults().push(fault);
            let e = match op {
                "remove" => remove(&client, "AAA").await.map(drop),
                _ => add(&client, "BBB").await.map(drop),
            }
            .unwrap_err();
            assert_eq!(e.kind(), kind, "{op}: {e:?}");
            sent += 1;
            assert_eq!(mock.log().count(Some(method), TXT_SET), sent, "{op}");
        }
        // The documented lock of another operation: `429` with its code.
        mock.control().set_locked(Some(2));
        let e = match op {
            "remove" => remove(&client, "AAA").await.map(drop),
            _ => add(&client, "BBB").await.map(drop),
        }
        .unwrap_err();
        assert!(
            matches!(
                e,
                Error::RateLimited {
                    retry_after: Some(d),
                    ..
                } if d == Duration::from_secs(2)
            ),
            "{op}: {e:?}"
        );
        assert_eq!(mock.log().count(Some(method), TXT_SET), sent + 1, "{op}");
        mock.control().set_locked(None);
        if op == "create" {
            assert!(mock.control().rrset(NAME, "TXT").is_none());
        }
    }
    assert_eq!(stored_txt(&mock), strings(&["AAA"]));

    // The delete is answered 502 and not applied; meanwhile another writer adds a value. The
    // repeat reads the new state and removes only our value.
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("DELETE", TXT_SET)
            .run(move || {
                hook.edit_rrset(NAME, "TXT", |set| {
                    set.properties.insert(
                        "TXTRecords".into(),
                        json!([{"value": ["AAA"]}, {"value": ["foreign"]}]),
                    );
                });
            })
            .status(502),
    );
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(stored_txt(&mock), strings(&["foreign"]));

    // The record level: a create, a change and a delete are each sent once for a 502, a 429, a
    // 401 and a refusal the new read does not explain, and leave the record set as it was.
    let set = |texts: &[&str]| rrset(REC, RecordType::A, None, texts);
    for status in [502, 429, 401, 400] {
        let control = mock.control();
        control.delete_rrset(REC, "A");
        let expected = match status {
            429 => ErrorKind::RateLimited,
            400 => ErrorKind::Rejected,
            _ => ErrorKind::Transient,
        };
        let inject = |method: &str| {
            let fault = Fault::on(method, REC_A);
            mock.faults().push(match status {
                429 => fault.rate_limited("1"),
                400 => fault.respond(
                    400,
                    r#"{"error":{"code":"BadRequest","message":"refused"}}"#,
                ),
                _ => fault.status(status),
            });
        };
        let puts = mock.log().count(Some("PUT"), REC_A);
        inject("PUT");
        let e = client
            .set_rrset(&zone(), &set(&["192.0.2.1"]), Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), expected, "{status}: {e:?}");
        assert_eq!(mock.log().count(Some("PUT"), REC_A), puts + 1);
        assert!(control.rrset(REC, "A").is_none());
        client
            .set_rrset(&zone(), &set(&["192.0.2.1"]), Expect::Absent)
            .await
            .unwrap();

        let puts = mock.log().count(Some("PUT"), REC_A);
        inject("PUT");
        let e = client
            .set_rrset(&zone(), &set(&["192.0.2.2"]), Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), expected, "{status}: {e:?}");
        assert_eq!(mock.log().count(Some("PUT"), REC_A), puts + 1);
        assert_eq!(
            control.rrset(REC, "A").unwrap().records(),
            [json!({"ipv4Address": "192.0.2.1"})]
        );

        let deletes = mock.log().count(Some("DELETE"), REC_A);
        inject("DELETE");
        let e = client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), expected, "{status}: {e:?}");
        assert_eq!(mock.log().count(Some("DELETE"), REC_A), deletes + 1);
        assert!(control.rrset(REC, "A").is_some());
    }
    assert_conditional(mock.log());
}

/// `Expect::Absent` on an existing set and `Expect::Matches` on a changed one are
/// `PreconditionFailed` and write nothing; `Expect::Absent` on a delete is `InvalidInput`.
#[tokio::test]
async fn azure_dns_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(REC, "A", 7200, json!([{"ipv4Address": "192.0.2.1"}]));
    let current = rrset(REC, RecordType::A, Some(7200), &["192.0.2.1"]);
    let stale = rrset(REC, RecordType::A, Some(7200), &["192.0.2.9"]);
    let wanted = rrset(REC, RecordType::A, None, &["192.0.2.2"]);
    for e in [
        client
            .set_rrset(&zone(), &wanted, Expect::Absent)
            .await
            .unwrap_err(),
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&stale))
            .await
            .unwrap_err(),
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Matches(&stale))
            .await
            .unwrap_err(),
        client
            .set_rrset(
                &zone(),
                &wanted,
                Expect::Matches(&rrset(REC, RecordType::A, Some(3600), &["192.0.2.1"])),
            )
            .await
            .unwrap_err(),
    ] {
        assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    }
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
    assert_eq!(writes(&mock), 0);
    control.insert_rrset(REC, "A", 7200, json!([{"ipv4Address": "192.0.2.1"}]));
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&current))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let set = control.rrset(REC, "A").unwrap();
    assert_eq!(set.records(), [json!({"ipv4Address": "192.0.2.2"})]);
    assert_eq!(set.ttl(), Some(7200));
    assert_conditional(mock.log());
}

/// The listing holds every record set of the zone, the apex SOA and NS included, values
/// canonical where the record has the documented form; an alias is skipped as not plain, a name
/// the crate cannot hold as an unsupported name, and two records of a singleton type cannot be
/// one rrset. Content outside the client's rule is non-canonical. One `WARN` event names the
/// number of skipped sets.
#[tokio::test]
async fn azure_dns_listing_reports_skipped_sets() {
    let (capture, _guard) = LogCapture::install();
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(
        REC,
        "A",
        3600,
        json!([{"ipv4Address": "192.0.2.1"}, {"ipv4Address": "192.0.2.2"}]),
    );
    control.insert_rrset(
        REC,
        "TXT",
        7200,
        json!([{"value": ["v=spf1 -all"]}, {"value": ["a\\b"]}]),
    );
    control.insert_alias(
        "www.example.org",
        "A",
        60,
        "/subscriptions/x/resourceGroups/y/providers/Microsoft.Network/trafficManagerProfiles/z",
    );
    control.insert_rrset(
        "bad name.example.org",
        "A",
        60,
        json!([{"ipv4Address": "192.0.2.3"}]),
    );
    control.insert_rrset(
        "c.example.org",
        "CNAME",
        60,
        json!({"cname": "target.example.net"}),
    );
    // An empty record set lists as nothing.
    control.insert_rrset("empty.example.org", "TXT", 60, json!([]));
    // A type the stable API version does not have (the preview version's DS): its record
    // property is not documented for this version.
    control.insert_rrset("ds.example.org", "TXT", 60, json!([{"value": ["x"]}]));
    control.edit_rrset("ds.example.org", "TXT", |set| set.rtype = "DS".into());

    let listing = client.list_rrsets(&zone()).await.unwrap();
    let find = |name: &str, rtype: RecordType| {
        listing
            .rrsets
            .iter()
            .find(|s| s.name() == &dn(name) && s.rtype() == rtype)
            .cloned()
    };
    assert_eq!(
        find(REC, RecordType::A),
        Some(rrset(
            REC,
            RecordType::A,
            Some(3600),
            &["192.0.2.1", "192.0.2.2"]
        ))
    );
    let txt_set = find(REC, RecordType::TXT).unwrap();
    assert_eq!(txt_set.ttl(), Some(RrsetTtl::from_secs(7200).unwrap()));
    assert!(
        txt_set
            .records()
            .contains(&rd(RecordType::TXT, "\"v=spf1 -all\""))
    );
    assert_eq!(
        txt_set
            .records()
            .iter()
            .filter(|r| !r.is_canonical())
            .count(),
        1
    );
    assert!(find("example.org", RecordType::SOA).is_some());
    let ns = find("example.org", RecordType::NS).unwrap();
    assert_eq!(ns.records().len(), 4);
    assert!(
        ns.records()
            .contains(&rd(RecordType::NS, "ns1.dns-one.example."))
    );
    assert_eq!(
        find("c.example.org", RecordType::CNAME),
        Some(rrset(
            "c.example.org",
            RecordType::CNAME,
            Some(60),
            &["target.example.net."]
        ))
    );
    assert!(find("empty.example.org", RecordType::TXT).is_none());
    let skipped: Vec<(String, String, SkipReason)> = listing
        .skipped
        .iter()
        .map(|s| (s.name.to_string(), s.type_name.clone(), s.reason))
        .collect();
    assert_eq!(skipped.len(), 3, "{skipped:?}");
    assert!(skipped.contains(&(
        "ds.example.org.".to_owned(),
        "DS".to_owned(),
        SkipReason::NotPlainRecords
    )));
    assert!(skipped.contains(&(
        "www.example.org.".to_owned(),
        "A".to_owned(),
        SkipReason::NotPlainRecords
    )));
    assert!(skipped.contains(&(
        "example.org.".to_owned(),
        "A".to_owned(),
        SkipReason::UnsupportedName
    )));
    let warnings: Vec<_> = capture
        .entries()
        .into_iter()
        .filter(|e| e.level == tracing::Level::WARN && e.target == "zonewright::rrsets")
        .collect();
    assert_eq!(warnings.len(), 1, "{}", capture.text());
    assert_eq!(warnings[0].field("skipped"), Some("3"));

    // Two records in a CNAME property that holds one object: an answer the client cannot read.
    control.insert_rrset(
        "c.example.org",
        "CNAME",
        60,
        json!([{"cname": "a.example.net"}, {"cname": "b.example.net"}]),
    );
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

/// An alias record set is refused by every operation on its name and type after the read,
/// before any write; a record set with a property the client does not know is read but not
/// written.
#[tokio::test]
async fn azure_dns_protected_sets_send_nothing() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_alias("www.example.org", "A", 60, "/subscriptions/x/resource");
    let www = dn("www.example.org");
    let set = rrset("www.example.org", RecordType::A, None, &["192.0.2.1"]);
    for e in [
        client
            .get_rrset(&zone(), &www, RecordType::A)
            .await
            .unwrap_err(),
        client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err(),
        client
            .delete_rrset(&zone(), &www, RecordType::A, Expect::Any)
            .await
            .unwrap_err(),
    ] {
        assert!(matches!(e, Error::Rejected { status: None, .. }), "{e:?}");
    }
    control.insert_rrset(NAME, "TXT", 60, json!([{"value": ["foreign"]}]));
    control.edit_rrset(NAME, "TXT", |set| {
        set.properties
            .insert("futureFeature".into(), json!({"x": 1}));
    });
    let read = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap();
    assert!(read.is_some());
    let e = add(&client, "ours").await.unwrap_err();
    assert!(matches!(e, Error::Rejected { status: None, .. }), "{e:?}");
    let e = client
        .set_rrset(
            &zone(),
            &rrset(NAME, RecordType::TXT, None, &["\"x\""]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Rejected { status: None, .. }), "{e:?}");
    assert_eq!(writes(&mock), 0);

    // The apex NS set is written only under `Expect::Matches` (since 0.5, design section 3.4),
    // and SOA never through `set_rrset`.
    let ns = rrset("example.org", RecordType::NS, None, &["ns.example.net."]);
    let e = client
        .set_rrset(&zone(), &ns, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    let e = client
        .delete_rrset(&zone(), &zone(), RecordType::SOA, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{e:?}");
    let e = client
        .get_rrset(&zone(), &zone(), RecordType::TLSA)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// A refusal carries `error.code` of the `CloudError` as the provider code, after the new read
/// shows that no concurrent change explains it.
#[tokio::test]
async fn azure_dns_refusal_carries_the_provider_code() {
    let (mock, client) = setup().await;
    // The mock refuses a CNAME next to other data with its code.
    mock.control()
        .insert_rrset(REC, "A", 60, json!([{"ipv4Address": "192.0.2.1"}]));
    let cname = rrset(REC, RecordType::CNAME, None, &["target.example.net."]);
    let e = client
        .set_rrset(&zone(), &cname, Expect::Any)
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            Error::Rejected {
                status: Some(409),
                ..
            }
        ),
        "{e:?}"
    );
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("Conflict"));
    // A refusal the documentation leaves open, injected.
    mock.faults().push(Fault::on("PUT", TXT_SET).respond(
        400,
        r#"{"error":{"code":"InvalidTxtRecord","message":"The TXT record is not valid.","details":[]}}"#,
    ));
    let e = add(&client, "v1").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(
        e.provider_code().map(|c| c.as_str()),
        Some("InvalidTxtRecord")
    );
    assert!(
        e.to_string().contains("The TXT record is not valid."),
        "{e}"
    );
    assert_conditional(mock.log());
}

/// A code that holds the client secret, in any spelling the scrubber knows, is dropped; the
/// message is scrubbed.
#[tokio::test]
async fn azure_dns_provider_code_never_carries_a_credential() {
    let secret = "zwSecretCode42";
    let mut seed = Seed::standard();
    seed.client_secret = secret.into();
    let mock = AzureDnsMock::start(seed.clone()).await;
    let client = client_for(&mock, &seed, secret, &context());
    for code in [secret.to_owned(), secret.to_uppercase(), hex(secret)] {
        mock.faults().push(Fault::on("PUT", TXT_SET).respond(
            400,
            json!({"error": {"code": code, "message": format!("bad {secret}")}}).to_string(),
        ));
        let e = add(&client, "v1").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
        assert_eq!(e.provider_code(), None, "{code}: {e:?}");
        let text = format!("{e} | {e:?}");
        assert!(text.contains(REDACTED), "{text}");
        assert!(!text.contains(secret), "{text}");
    }
    assert_conditional(mock.log());
}

fn hex(text: &str) -> String {
    text.bytes().map(|b| format!("{b:02x}")).collect()
}

// ---- Zones -------------------------------------------------------------------------------------

/// `check` obtains a new token and lists the zones of the resource group; `list_zones` reads
/// every page.
#[tokio::test]
async fn azure_dns_check_and_list_zones() {
    let (mock, client) = setup().await;
    for zone in ["b.example", "a.example", "c.example"] {
        mock.control().insert_zone(zone);
    }
    mock.control().set_page_size(1);
    let report = client
        .check(&[zone(), dn("missing.example")])
        .await
        .unwrap();
    assert!(report.credentials_verified);
    assert!(report.zones[0].found);
    assert!(!report.zones[1].found);
    assert_eq!(mock.log().count(Some("POST"), TOKEN_PATH), 1);
    assert_eq!(mock.log().count(Some("GET"), ZONES), 4);
    let zones: Vec<String> = client
        .list_zones()
        .await
        .unwrap()
        .iter()
        .map(|z| z.name.to_string())
        .collect();
    assert_eq!(
        zones,
        ["a.example.", "b.example.", "c.example.", "example.org."]
    );
    // Every page after the first carries `$skipToken`, spelled as the documentation does.
    let pages = mock.log().matching(Some("GET"), ZONES);
    assert!(
        pages
            .iter()
            .any(|p| p.query.as_deref() == Some("api-version=2018-05-01&$skipToken=2")),
        "{pages:?}"
    );
}

/// The listings end under every paging reading the documentation allows, and fail on the
/// readings that would not end: a link without `$skipToken`, a token that does not advance, a
/// page that repeats.
#[tokio::test]
async fn azure_dns_listing_ends_under_every_paging_reading() {
    let (mock, client) = setup().await;
    for i in 0..5 {
        mock.control().insert_rrset(
            &format!("h{i}.example.org"),
            "A",
            60,
            json!([{"ipv4Address": "192.0.2.1"}]),
        );
    }
    mock.control().set_page_size(2);
    // SOA, NS and five A sets: four pages.
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets.len(), 7);
    assert_eq!(mock.log().count(Some("GET"), RECORDSETS), 4);
    mock.control().set_paging(Paging::EmptyLastPage);
    assert_eq!(client.list_rrsets(&zone()).await.unwrap().rrsets.len(), 7);
    // An empty page that carries a `nextLink` is not the end.
    mock.control().set_paging(Paging::EmptyPageBetween);
    assert_eq!(client.list_rrsets(&zone()).await.unwrap().rrsets.len(), 7);
    // The zone listing pages the same way: five zones, pages of two.
    for zone in ["a.example", "b.example", "c.example", "d.example"] {
        mock.control().insert_zone(zone);
    }
    for (paging, text) in [
        (Paging::IgnoreToken, "repeated a page"),
        (Paging::RepeatToken, "did not advance"),
        (Paging::NoTokenInLink, "nextLink"),
    ] {
        mock.control().set_paging(paging);
        let e = client.list_rrsets(&zone()).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{paging:?}: {e:?}");
        assert!(e.to_string().contains(text), "{paging:?}: {e}");
        let e = client.list_zones().await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{paging:?}: {e:?}");
        assert!(e.to_string().contains(text), "{paging:?}: {e}");
    }
    mock.control().set_paging(Paging::EmptyPageBetween);
    assert_eq!(client.list_zones().await.unwrap().len(), 5);
}

/// A zone the resource group does not hold is `ZoneNotFound` for the reads and the writes; a
/// zone removed between the read and the write is found out by the new read after the refusal.
#[tokio::test]
async fn azure_dns_zone_not_found() {
    let (mock, client) = setup().await;
    let other = dn("other.example");
    let e = client
        .get_rrset(&other, &dn("www.other.example"), RecordType::A)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    // The record set read, then the zone read that tells the two apart.
    assert_eq!(mock.log().count(Some("GET"), ZONE), 1);
    let e = client.list_rrsets(&other).await.unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    let e = client
        .add_txt_value(
            &other,
            &dn("_acme-challenge.other.example"),
            &txt("v"),
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("PUT", TXT_SET)
            .pass()
            .run(move || hook.remove_zone("example.org")),
    );
    let e = add(&client, "v1").await.unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    assert_eq!(writes(&mock), 1);
    assert_conditional(mock.log());
}

/// Throttled reads are repeated after `Retry-After`; a throttle longer than the transport waits
/// is `RateLimited`. A 5xx to a read is repeated and then `Transient`.
#[tokio::test]
async fn azure_dns_throttled_and_failing_reads() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", TXT_SET).rate_limited("0"));
    assert!(
        client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap()
            .is_none()
    );
    mock.control().set_throttled(Some(120));
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert!(
        matches!(e, Error::RateLimited { retry_after: Some(d), .. } if d == Duration::from_secs(120)),
        "{e:?}"
    );
    mock.control().set_throttled(None);
    mock.log().clear();
    mock.faults()
        .push(Fault::on("GET", RECORDSETS).times(3).status(503));
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), RECORDSETS), 3);
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn azure_dns_from_json_builds_the_client() {
    let (mock, _) = setup().await;
    let seed = Seed::standard();
    let settings = json!({
        "tenant_id": seed.tenant_id, "client_id": seed.client_id,
        "subscription_id": seed.subscription_id, "resource_group": seed.resource_group,
        "management_url": mock.management_url(), "login_url": mock.login_url(), "ttl": 7200,
    })
    .to_string();
    let client = AnyProvider::from_json(
        ProviderId::AzureDns,
        &settings,
        &SecretString::from(json!({ "client_secret": SECRET }).to_string()),
        &context(),
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::AzureDns);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.control().rrset(NAME, "TXT").unwrap().ttl(), Some(7200));
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let minimal = json!({
        "tenant_id": "t", "client_id": "c", "subscription_id": "s", "resource_group": "g",
    });
    let client = AnyProvider::from_json(
        ProviderId::AzureDns,
        &minimal.to_string(),
        &SecretString::from(json!({ "client_secret": SECRET }).to_string()),
        &ctx,
    )
    .unwrap();
    let debug = format!("{client:?}");
    assert!(debug.contains("https://management.azure.com"), "{debug}");
    assert!(
        debug.contains("https://login.microsoftonline.com"),
        "{debug}"
    );
    assert!(
        debug.contains("https://management.azure.com//.default"),
        "{debug}"
    );
    assert!(!debug.contains(SECRET), "{debug}");
    assert_conditional(mock.log());
}

/// Configuration errors name the key and never the value.
#[test]
fn azure_dns_config_errors_name_no_value() {
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let canary = "canary-Value-9d1e";
    let base = json!({
        "tenant_id": "t", "client_id": "c", "subscription_id": "s", "resource_group": "g",
    });
    let with = |key: &str, value: Value| {
        let mut settings = base.clone();
        settings[key] = value;
        settings
    };
    for (settings, credentials, key) in [
        (
            with("ttl", json!(0)),
            json!({"client_secret": canary}),
            "ttl",
        ),
        (
            with("ttl", json!("provider_default")),
            json!({"client_secret": canary}),
            "ttl",
        ),
        (
            with("tenant_id", json!(format!("{canary}/x"))),
            json!({"client_secret": canary}),
            "tenant_id",
        ),
        (
            with("subscription_id", json!(format!("{canary} x"))),
            json!({"client_secret": canary}),
            "subscription_id",
        ),
        (
            with("resource_group", json!(format!("{canary}/x"))),
            json!({"client_secret": canary}),
            "resource_group",
        ),
        (
            with("client_id", json!(format!("{canary} x"))),
            json!({"client_secret": canary}),
            "client_id",
        ),
        (
            with("scope", json!(format!("{canary} x"))),
            json!({"client_secret": canary}),
            "scope",
        ),
        (
            with(
                "management_url",
                json!(format!("https://user:{canary}@example.net")),
            ),
            json!({"client_secret": canary}),
            "management_url",
        ),
        (
            with("login_url", json!(format!("http://{canary}.example.net"))),
            json!({"client_secret": canary}),
            "login_url",
        ),
        (base.clone(), json!({"client_secret": ""}), "client_secret"),
        (base.clone(), json!({"secret": canary}), "client_secret"),
        (
            with("zz", json!(canary)),
            json!({"client_secret": canary}),
            "line",
        ),
    ] {
        let e = AnyProvider::from_json(
            ProviderId::AzureDns,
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
}

// ---- Record level ------------------------------------------------------------------------------

/// Every writable type is written in the documented form, read back canonical, and an identical
/// repeat is `Unchanged` without a write; the TTL is the record set's, a new set gets the
/// configured one, and a replacement keeps the `metadata`.
#[tokio::test]
async fn azure_dns_record_round_trips() {
    let (mock, client) = setup().await;
    let long = format!("\"{}\" \"{}\"", "x".repeat(255), "x".repeat(45));
    let sets = [
        rrset(REC, RecordType::A, Some(300), &["192.0.2.1", "192.0.2.2"]),
        rrset(REC, RecordType::AAAA, None, &["2001:db8::1"]),
        rrset(
            REC,
            RecordType::CAA,
            None,
            &[
                "0 issue \"letsencrypt.org\"",
                "128 iodef \"mailto:x@example.org\"",
            ],
        ),
        rrset(
            "alias.example.org",
            RecordType::CNAME,
            None,
            &["target.example.net."],
        ),
        rrset(
            REC,
            RecordType::MX,
            None,
            &["10 mail.example.org.", "20 mx2.example.net."],
        ),
        rrset(
            "deleg.example.org",
            RecordType::NS,
            None,
            &["ns1.example.net."],
        ),
        rrset(
            "1.example.org",
            RecordType::PTR,
            None,
            &["host.example.org."],
        ),
        rrset(
            "_sip._tcp.example.org",
            RecordType::SRV,
            None,
            &["10 20 5060 sip.example.org."],
        ),
        rrset(
            REC,
            RecordType::TXT,
            None,
            &["\"v=spf1 include:example.net -all\"", &long],
        ),
        rrset("*.wild.example.org", RecordType::A, None, &["192.0.2.9"]),
    ];
    for set in &sets {
        let what = format!("{} {}", set.name(), set.rtype());
        assert_eq!(
            client
                .set_rrset(&zone(), set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{what}"
        );
        let read = client
            .get_rrset(&zone(), set.name(), set.rtype())
            .await
            .unwrap()
            .unwrap();
        assert!(set.same_records(&read), "{what}: {read:?}");
        let ttl = set.ttl().unwrap_or(RrsetTtl::from_secs(60).unwrap());
        assert_eq!(read.ttl(), Some(ttl), "{what}");
        let before = writes(&mock);
        assert_eq!(
            client
                .set_rrset(&zone(), &read, Expect::Matches(&read))
                .await
                .unwrap(),
            SetOutcome::Unchanged,
            "{what}"
        );
        assert_eq!(writes(&mock), before, "{what}");
    }
    let stored = mock.control().rrset(REC, "TXT").unwrap();
    assert_eq!(
        stored.records()[1],
        json!({"value": ["x".repeat(255), "x".repeat(45)]})
    );
    assert!(mock.control().rrset("*.wild.example.org", "A").is_some());
    let listing = client.list_rrsets(&zone()).await.unwrap();
    for set in &sets {
        let ttl = set.ttl().or(Some(RrsetTtl::from_secs(60).unwrap()));
        assert!(
            listing.rrsets.contains(&set.clone().with_ttl(ttl)),
            "{set:?} {listing:?}"
        );
    }

    // A replacement keeps the metadata and states the TTL as read.
    mock.control().edit_rrset(REC, "A", |set| {
        set.properties
            .insert("metadata".into(), json!({"team": "dns"}));
    });
    let replaced = rrset(REC, RecordType::A, None, &["192.0.2.3"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &replaced, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let stored = mock.control().rrset(REC, "A").unwrap();
    assert_eq!(stored.properties["metadata"], json!({"team": "dns"}));
    assert_eq!(stored.ttl(), Some(300));
    let put = mock.log().matching(Some("PUT"), REC_A).pop().unwrap();
    assert_eq!(
        put.body_json().unwrap(),
        json!({"properties": {
            "TTL": 300, "metadata": {"team": "dns"}, "ARecords": [{"ipv4Address": "192.0.2.3"}],
        }})
    );
    assert_eq!(
        client
            .delete_rrset(
                &zone(),
                &dn(REC),
                RecordType::A,
                Expect::Matches(&stored_a())
            )
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(mock.control().rrset(REC, "A").is_none());
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
    assert_conditional(mock.log());
}

fn stored_a() -> RrSet {
    rrset(REC, RecordType::A, Some(300), &["192.0.2.3"])
}

/// TXT values with spaces and longer than 255 octets are sent as split strings; a value with
/// `"`, `\` or bytes outside printable ASCII is refused before any request, by both levels.
#[tokio::test]
async fn azure_dns_txt_values_and_their_rule() {
    let (mock, client) = setup().await;
    let long = "y".repeat(300);
    assert_eq!(
        add(&client, "with space").await.unwrap(),
        AddOutcome::Created
    );
    assert_eq!(add(&client, &long).await.unwrap(), AddOutcome::Appended);
    assert_eq!(
        stored_txt(&mock),
        [
            vec!["with space".to_owned()],
            vec!["y".repeat(255), "y".repeat(45)],
        ]
    );
    assert_eq!(
        add(&client, &long).await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        remove(&client, &long).await.unwrap(),
        RemoveOutcome::Removed
    );
    let before = mock.log().len();
    for value in ["quo\"te", "back\\slash", "ключ", ""] {
        let e = client
            .add_txt_value(&zone(), &name(), &Txt::new(value).unwrap(), None)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value}: {e:?}");
    }
    assert_eq!(mock.log().len(), before);
    let set = RrSet::new(
        dn(REC),
        RecordType::TXT,
        None,
        [Txt::new("quo\"te").unwrap().to_data().unwrap()],
    )
    .unwrap();
    let e = client
        .set_rrset(&zone(), &set, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), 3);
    assert_conditional(mock.log());
}

/// A TXT record set without records (kept by the service for its metadata) takes an added value
/// under its etag, metadata kept.
#[tokio::test]
async fn azure_dns_empty_txt_set_is_written_into() {
    let (mock, client) = setup().await;
    mock.control().insert_rrset(NAME, "TXT", 900, json!([]));
    mock.control().edit_rrset(NAME, "TXT", |set| {
        set.properties.insert("metadata".into(), json!({"k": "v"}));
    });
    let etag = mock.control().rrset(NAME, "TXT").unwrap().etag;
    assert_eq!(add(&client, "v1").await.unwrap(), AddOutcome::Created);
    let put = mock.log().matching(Some("PUT"), TXT_SET).pop().unwrap();
    assert_eq!(put.header("if-match"), Some(etag.as_str()));
    let stored = mock.control().rrset(NAME, "TXT").unwrap();
    assert_eq!(stored.properties["metadata"], json!({"k": "v"}));
    assert_eq!(stored.ttl(), Some(60));
    assert_eq!(stored_txt(&mock), strings(&["v1"]));
    assert_conditional(mock.log());
}

/// Two `set_rrset` calls on one name from two clients sharing a `Context` do not interleave.
#[tokio::test]
async fn azure_dns_concurrent_sets_are_serialized() {
    let mock = AzureDnsMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_for(&mock, &Seed::standard(), SECRET, &ctx);
    let b = client_for(&mock, &Seed::standard(), SECRET, &ctx);
    mock.faults()
        .push(Fault::on("PUT", REC_A).delay(Duration::from_millis(300)));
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
    assert_eq!(
        mock.control().rrset(REC, "A").unwrap().records(),
        [json!({"ipv4Address": "192.0.2.2"})]
    );
    assert_conditional(mock.log());
}

// ---- Conditions and their edges ----------------------------------------------------------------

/// A record set read without an etag, or with an empty one, is never written: every operation
/// that would write ends in `Protocol` before any `PUT` or `DELETE`.
#[tokio::test]
async fn azure_dns_set_without_etag_is_not_written() {
    for etag in [None, Some("")] {
        let (mock, client) = setup().await;
        let answer = |name: &str, rtype: &str, key: &str, records: Value| {
            let mut body = json!({
                "name": name,
                "type": format!("Microsoft.Network/dnsZones/{rtype}"),
                "properties": { "TTL": 60, key: records },
            });
            if let Some(etag) = etag {
                body["etag"] = Value::from(etag);
            }
            body.to_string()
        };
        let txt_answer = answer(
            "_acme-challenge",
            "TXT",
            "TXTRecords",
            json!([{"value": ["v1"]}]),
        );
        let a_answer = answer(
            "rec",
            "A",
            "ARecords",
            json!([{"ipv4Address": "192.0.2.1"}]),
        );
        let mut errors = Vec::new();
        mock.faults()
            .push(Fault::on("GET", TXT_SET).respond(200, txt_answer.clone()));
        errors.push(add(&client, "v2").await.unwrap_err());
        mock.faults()
            .push(Fault::on("GET", TXT_SET).respond(200, txt_answer.clone()));
        errors.push(remove(&client, "v1").await.unwrap_err());
        mock.faults()
            .push(Fault::on("GET", REC_A).respond(200, a_answer.clone()));
        errors.push(
            client
                .set_rrset(
                    &zone(),
                    &rrset(REC, RecordType::A, None, &["192.0.2.2"]),
                    Expect::Any,
                )
                .await
                .unwrap_err(),
        );
        mock.faults()
            .push(Fault::on("GET", REC_A).respond(200, a_answer.clone()));
        errors.push(
            client
                .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
                .await
                .unwrap_err(),
        );
        for e in errors {
            assert_eq!(e.kind(), ErrorKind::Protocol, "{etag:?}: {e:?}");
        }
        assert_eq!(writes(&mock), 0, "{etag:?}");
    }
}

/// Removing the last value deletes the record set under its etag. When another writer adds a
/// value before the `DELETE` arrives, the service refuses it, the new read shows the foreign
/// value, and the repeat rewrites the set without ours: the foreign value stays. When the set
/// changes before every `DELETE`, the result is `Conflict` and the set is intact.
#[tokio::test]
async fn azure_dns_last_value_delete_racing_a_foreign_add() {
    let (mock, client) = setup().await;
    add(&client, "v1").await.unwrap();
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("DELETE", TXT_SET).pass().run(move || {
            hook.edit_rrset(NAME, "TXT", |set| {
                set.properties.insert(
                    "TXTRecords".into(),
                    json!([{"value": ["v1"]}, {"value": ["foreign"]}]),
                );
            });
        }));
    assert_eq!(remove(&client, "v1").await.unwrap(), RemoveOutcome::Removed);
    assert_eq!(stored_txt(&mock), strings(&["foreign"]));
    assert_eq!(mock.log().count(Some("DELETE"), TXT_SET), 1);
    assert_eq!(mock.log().count(Some("PUT"), TXT_SET), 2);

    mock.control().delete_rrset(NAME, "TXT");
    add(&client, "v1").await.unwrap();
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("DELETE", TXT_SET).pass().always().run(move || {
            hook.edit_rrset(NAME, "TXT", |_| {});
        }));
    let deletes = mock.log().count(Some("DELETE"), TXT_SET);
    let e = remove(&client, "v1").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(mock.log().count(Some("DELETE"), TXT_SET), deletes + 2);
    assert_eq!(stored_txt(&mock), strings(&["v1"]));
    assert_conditional(mock.log());
}

/// The answers a write can meet when the state changed under it: a `DELETE` answered `204`
/// because the set vanished meanwhile is done; a `DELETE` meeting a zone removed meanwhile is
/// `ZoneNotFound`; a `PUT` with `If-Match` on a set removed meanwhile is refused, and the
/// repeat creates the set.
#[tokio::test]
async fn azure_dns_writes_meet_a_changed_state() {
    let (mock, client) = setup().await;
    add(&client, "v1").await.unwrap();
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("DELETE", TXT_SET)
            .pass()
            .run(move || hook.delete_rrset(NAME, "TXT")),
    );
    assert_eq!(
        remove(&client, "v1").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    mock.control()
        .insert_rrset(REC, "A", 60, json!([{"ipv4Address": "192.0.2.1"}]));
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("DELETE", REC_A)
            .pass()
            .run(move || hook.delete_rrset(REC, "A")),
    );
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );

    // A replace whose set another writer removed: refused, read again, created.
    add(&client, "v1").await.unwrap();
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("PUT", TXT_SET)
            .pass()
            .run(move || hook.delete_rrset(NAME, "TXT")),
    );
    let puts = mock.log().count(Some("PUT"), TXT_SET);
    assert_eq!(add(&client, "v2").await.unwrap(), AddOutcome::Created);
    assert_eq!(stored_txt(&mock), strings(&["v2"]));
    assert_eq!(mock.log().count(Some("PUT"), TXT_SET), puts + 2);
    let puts = mock.log().matching(Some("PUT"), TXT_SET);
    assert!(puts[puts.len() - 2].header("if-match").is_some());
    assert_eq!(puts[puts.len() - 1].header("if-none-match"), Some("*"));

    // A delete meeting a zone removed meanwhile.
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("DELETE", TXT_SET)
            .pass()
            .run(move || hook.remove_zone("example.org")),
    );
    let e = remove(&client, "v2").await.unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    assert_conditional(mock.log());
}

/// A replacement sends exactly `TTL`, the kept `metadata` and the type's records: an empty
/// `targetResource`, a `null` `metadata` and empty lists of other types carry nothing and are
/// left out; the read-only `fqdn` and `provisioningState` are never sent.
#[tokio::test]
async fn azure_dns_replacement_body_is_exact() {
    let (mock, client) = setup().await;
    mock.control()
        .insert_rrset(NAME, "TXT", 60, json!([{"value": ["foreign"]}]));
    mock.control().edit_rrset(NAME, "TXT", |set| {
        set.properties.insert("targetResource".into(), json!({}));
        set.properties.insert("metadata".into(), Value::Null);
        set.properties.insert("ARecords".into(), json!([]));
        set.properties.insert("CNAMERecord".into(), Value::Null);
    });
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    let put = mock.log().matching(Some("PUT"), TXT_SET).pop().unwrap();
    assert_eq!(
        put.body_json().unwrap(),
        json!({"properties": {
            "TTL": 60, "TXTRecords": [{"value": ["foreign"]}, {"value": ["ours"]}],
        }})
    );
    assert_conditional(mock.log());
}

/// The etag goes back byte for byte, a quoted and a weak one included; one that cannot be a
/// header value is `Protocol` with nothing written.
#[tokio::test]
async fn azure_dns_etag_spellings() {
    let (mock, client) = setup().await;
    add(&client, "v1").await.unwrap();
    for (etag, value) in [("\"q-1\"", "v2"), ("W/\"w-1\"", "v3")] {
        mock.control().set_etag(NAME, "TXT", etag);
        assert_eq!(add(&client, value).await.unwrap(), AddOutcome::Appended);
        let put = mock.log().matching(Some("PUT"), TXT_SET).pop().unwrap();
        assert_eq!(put.header("if-match"), Some(etag));
    }
    mock.control().set_etag(NAME, "TXT", "bad\netag");
    let before = writes(&mock);
    let e = add(&client, "v4").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), before);
    assert_conditional(mock.log());
}

/// More writes sent once: the lock of another operation at the record level, the rewrite that
/// removes one value, a `500` on the last-value delete, a `503`, and a write that times out.
#[tokio::test]
async fn azure_dns_more_writes_are_sent_once() {
    let (mock, client) = setup().await;
    mock.control().set_locked(Some(1));
    let puts = mock.log().count(Some("PUT"), REC_A);
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.1"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(mock.log().count(Some("PUT"), REC_A), puts + 1);
    mock.control().set_locked(None);

    add(&client, "AAA").await.unwrap();
    add(&client, "BBB").await.unwrap();
    mock.faults().push(Fault::on("PUT", TXT_SET).status(503));
    let puts = mock.log().count(Some("PUT"), TXT_SET);
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(mock.log().count(Some("PUT"), TXT_SET), puts + 1);
    remove(&client, "AAA").await.unwrap();

    mock.faults().push(Fault::on("DELETE", TXT_SET).status(500));
    let e = remove(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(mock.log().count(Some("DELETE"), TXT_SET), 1);
    assert_eq!(stored_txt(&mock), strings(&["BBB"]));

    // A write that times out is not repeated.
    let mut options = zonewright::ContextOptions::default();
    options.loopback_only = true;
    options.request_timeout = Duration::from_millis(300);
    let ctx = Context::new(options).unwrap();
    let slow = client_for(&mock, &Seed::standard(), SECRET, &ctx);
    mock.faults()
        .push(Fault::on("PUT", TXT_SET).delay(Duration::from_millis(1500)));
    let puts = mock.log().count(Some("PUT"), TXT_SET);
    let e = add(&slow, "CCC").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(mock.log().count(Some("PUT"), TXT_SET), puts + 1);
    assert_conditional(mock.log());
}

/// The answers of the token endpoint the client reads: an empty token and a token of another
/// type are `Protocol`; `expires_in` as text is read; a `5xx` is repeated, then `Transient`.
/// The credentials type prints no secret.
#[tokio::test]
async fn azure_dns_token_answers() {
    let (mock, client) = setup().await;
    for body in [
        json!({"access_token": "", "token_type": "Bearer", "expires_in": 3599}),
        json!({"access_token": "t", "token_type": "MAC", "expires_in": 3599}),
        json!({"token_type": "Bearer"}),
    ] {
        mock.faults()
            .push(Fault::on("POST", TOKEN_PATH).respond(200, body.to_string()));
        let e = client.check(&[zone()]).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
    }
    // `expires_in` as text: the token (one the mock issued to another client) is used.
    let other = client_for(&mock, &Seed::standard(), SECRET, &context());
    other.check(&[zone()]).await.unwrap();
    mock.faults().push(Fault::on("POST", TOKEN_PATH).respond(
        200,
        json!({"access_token": "azure-mock-token-1", "token_type": "Bearer", "expires_in": "3599"})
            .to_string(),
    ));
    client.list_zones().await.unwrap();
    mock.log().clear();
    mock.faults()
        .push(Fault::on("POST", TOKEN_PATH).times(3).status(503));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(mock.log().count(Some("POST"), TOKEN_PATH), 3);
    let credentials = AzureDnsCredentials::new(SecretString::from(SECRET));
    assert!(!format!("{credentials:?}").contains(SECRET));
}

/// A listing whose `nextLink` names another host still reads every page from the configured
/// endpoint, with the link's `$skipToken`: the other host gets no request.
#[tokio::test]
async fn azure_dns_next_link_host_is_never_requested() {
    let (mock, client) = setup().await;
    let other = AzureDnsMock::start(Seed::standard()).await;
    for i in 0..5 {
        mock.control().insert_rrset(
            &format!("h{i}.example.org"),
            "A",
            60,
            json!([{"ipv4Address": "192.0.2.1"}]),
        );
    }
    mock.control().set_page_size(2);
    mock.control().set_link_base(Some(&other.management_url()));
    assert_eq!(client.list_rrsets(&zone()).await.unwrap().rrsets.len(), 7);
    assert!(other.log().is_empty(), "{:?}", other.log().entries());
    let pages = mock.log().matching(Some("GET"), RECORDSETS);
    assert_eq!(pages.len(), 4);
    assert_eq!(
        pages[1].query.as_deref(),
        Some("api-version=2018-05-01&$skipToken=2")
    );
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
    async fn azure_dns_txt_value_is_served_over_dns() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        txt_round_trip(&mock, &client, &dns).await;
    }

    /// Names inside values are published fully qualified.
    #[tokio::test]
    async fn azure_dns_names_in_values_are_served() {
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
    async fn azure_dns_reset_returns_the_mock_to_its_seed() {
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
        assert_eq!(
            mock.control().rrsets().len(),
            2,
            "the apex SOA and NS of the seed"
        );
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
// The five tests of the standard, by their fixed names. Every TTL a test writes a set that changes
// with is 1, the smallest the client accepts ("Azure DNS supports any TTL value between 1 and
// 2,147,483,647 seconds", dns-zones-records). One more live test lives with the client
// (`src/providers/azure_dns/live.rs`, `azure_dns_live_conditions_are_enforced`): it sends writes
// with a stale etag through the client's own primitives, which the public API cannot do.

/// The provider of the live tests.
const ID: ProviderId = ProviderId::AzureDns;

/// The TTL the live tests write sets that change with: the smallest the client accepts. A changed
/// or deleted set can be served from caches for the TTL it had, so the smallest is used.
const LIVE_TTL: u32 = 1;

/// The TTL the changes of the TTL alone ask for.
const LIVE_RAISED_TTL: u32 = 5;

/// The TTL of a new set written without one when the settings name none (the `ttl` field of the
/// metadata, default `60`).
const DEFAULT_TTL: u32 = 60;

/// The wait of the experiment's observations: the provider's propagation timeout.
const EXPERIMENT_WAIT: Duration = Duration::from_secs(120);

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
fn label(zone: &DomainName, prefix: &str) -> DomainName {
    zone.prepend(&format!("{prefix}-{:016x}", common::live::random_u64()))
        .unwrap()
}

/// The label prefix of the live tests (`ZONEWRIGHT_LIVE_AZURE_DNS_PREFIX`).
fn live_prefix() -> String {
    common::live::env("ZONEWRIGHT_LIVE_AZURE_DNS_PREFIX")
}

/// The TTL the client gives a new set written without one: the `ttl` of the live settings, or
/// [`DEFAULT_TTL`] when they name none.
fn live_default_ttl() -> u32 {
    serde_json::from_str::<Value>(&common::live::env("ZONEWRIGHT_LIVE_AZURE_DNS_SETTINGS"))
        .ok()
        .and_then(|settings| settings.get("ttl").and_then(Value::as_u64))
        .and_then(|ttl| u32::try_from(ttl).ok())
        .unwrap_or(DEFAULT_TTL)
}

/// Prints that the name servers are not asked for a delegation (TESTING_PROVIDERS.md, section 5,
/// item 4).
fn live_delegation_skipped(test: &str, name: &DomainName) {
    eprintln!(
        "live: {test}: NOT APPLICABLE: the name servers for {name} NS: an NS rrset below the zone \
         is a delegation, answered with a referral; it is read through the API only"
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
            eprintln!("live: observe: {name} {rtype}: the name servers were not asked: {e:?}")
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
/// Requests: one token exchange, the zone listing of `check` and of `list_zones` (one per page),
/// the record listing (one per page of up to 100 record sets). No name-server wait. Expected
/// duration (estimate): a few seconds. Leaves nothing behind.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_azure_dns_read_only() {
    common::live::read_only(ID).await;
}

/// The apex test in the throwaway zone the maintainer names in
/// `ZONEWRIGHT_LIVE_AZURE_DNS_APEX_ZONE` (`common::live::apex`): refused when it equals, contains
/// or lies within the zone of the series, or when the public DNS delegates it; the steps of
/// `common::apex::apex_steps`; everything they changed put back afterwards, also when the body
/// failed. The SOA fields RNAME, the serial, REFRESH, RETRY, EXPIRE, MINIMUM and the TTL (`PUT
/// …/SOA/@` under the etag read), and the apex NS record set widened by a name server outside the
/// zone and put back, always with the name servers Azure DNS assigned to the zone. No run exists:
/// about 40 requests, a minute (an estimate).
///
/// After a rate refusal nothing more is sent, the cleanup included (`TESTING_PROVIDERS.md`, section
/// 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_azure_dns_apex() {
    common::live::apex(ProviderId::AzureDns).await;
}

/// The probes of the standard (`common::live::probes`), under `<prefix>-<16 hex digits>`:
///
/// - `check` of a zone the resource group does not hold (`zw-live-<random>.invalid`) reports it
///   as not found, and a read in it finds nothing; the statuses are printed;
/// - an AAAA set at `v6` and an NS set at `sub` (a delegation to a name outside the zone) are
///   created with the configured TTL and read back equal;
/// - A sets at `ttl-min` with TTL 1 and at `ttl-max` with TTL 2147483647, the bounds the client
///   accepts (the documented range): each printed as written or refused (`InvalidInput` or
///   `Rejected`).
///
/// About 15 requests; no name-server wait (TESTING_PROVIDERS.md, section 4, rule 7). Expected
/// duration (estimate): under 30 seconds. Everything it created is deleted afterwards by name and
/// type, also when a step failed; it leaves nothing behind.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_azure_dns_probes() {
    common::live::probes(ID).await;
}

/// Two TXT values at one generated name `<prefix>-<16 hex digits>` with the value operations:
/// `add_txt_value` gives `Created` (a `PUT` with `If-None-Match: *`), `Appended` (a `PUT` with
/// `If-Match`) and `AlreadyPresent` (no write); the name servers serve exactly both values;
/// `remove_txt_value` gives `Removed`, `NotPresent` (no write) and `RrsetDeleted` (a `DELETE` with
/// `If-Match`); the name servers serve no TXT set at the name. The set is written with TTL 1.
///
/// About 20 requests (a read before every operation, the zone read after a read that found
/// nothing) and 2 name-server waits, each usually seconds and at most 120 s (the provider's
/// propagation timeout). Expected duration (estimate): under a minute. The cleanup removes
/// exactly the two values it added, also when the body failed; it leaves nothing behind.
///
/// Not applicable: none. Not covered: none.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_azure_dns_add_and_remove() {
    const TEST: &str = "add_and_remove";
    let (client, zone) = common::live::client(ID);
    let name = label(&zone, &live_prefix());
    let values = [txt("zw-live-value-a"), txt("zw-live-value-b")];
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
                        || client.add_txt_value(&zone, &name, &value, ttl),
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
            let read = client
                .get_rrset(&zone, &name, RecordType::TXT)
                .await
                .unwrap()
                .unwrap();
            eprintln!("live: {TEST}: {name} TXT reads {read:?}");
            assert_eq!(read.records().len(), 2, "{read:?}");
            assert_eq!(read.ttl(), ttl, "{read:?}");
            common::live::dns(
                ID,
                &zone,
                &name,
                RecordType::TXT,
                Dns::Exact(values.iter().map(|v| v.to_data().unwrap()).collect()),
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
        if !common::live::cleanup_may_send(&mut left, &format!("{name} TXT")) {
            continue;
        }
        if let Err(e) = client.remove_txt_value(&zone, &name, value).await {
            common::live::note(&e);
            left.push(format!("{name} TXT: {e}"));
        }
    }
    common::live::report_cleanup(TEST, &left);
    if let Err(e) = body {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// A record-level round trip on an A rrset at one generated name `<prefix>-<16 hex digits>`:
/// create with TTL 1 and two records (`Expect::Absent`, a `PUT` with `If-None-Match: *`), read
/// back equal, found in the listing, served by the name servers; a replacement without a TTL that
/// keeps one record and loses one (`Expect::Matches`, a `PUT` with `If-Match`), read back with the
/// TTL kept, an unchanged repeat with no write request, served; a change of the TTL alone to 5,
/// read back with the records as they were, served; a delete with `Expect::Matches` (a `DELETE`
/// with `If-Match`), a read at once finds nothing, and no name server serves the set.
///
/// About 20 requests (and one listing request per 100 record sets of the zone) and 4 name-server
/// waits, each usually seconds and at most 120 s. Expected duration (estimate): under a minute.
/// The cleanup deletes that rrset, the only one the test wrote, also when the body failed; it
/// leaves nothing behind.
///
/// Not applicable: none (the TTL can be set). Not covered: none.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_azure_dns_record_round_trip() {
    const TEST: &str = "record_round_trip";
    let (client, zone) = common::live::client(ID);
    let name = label(&zone, &live_prefix());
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
            let requests = Requests::Live;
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
            eprintln!("live: {TEST}: {name} A reads {read:?}");
            assert_eq!(read.as_ref(), Some(&first));
            let listing = client.list_rrsets(&zone).await.unwrap();
            assert!(listing.rrsets.contains(&first), "{:?}", listing.rrsets);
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
            let mark = requests.mark();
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
            eprintln!(
                "live: {TEST}: the unchanged repeat sent {}",
                requests.sent(mark)
            );
            assert!(!requests.wrote(mark), "the unchanged repeat wrote");
            served(second.records()).await;
            // The TTL alone.
            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "TTL change",
                    &client,
                    &zone,
                    &third,
                    SetOutcome::Replaced,
                    || client.set_rrset(&zone, &third, Expect::Matches(&read))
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
    /// exchange (a `POST` to the identity platform that changes nothing in the zone).
    fn wrote(&self, mark: usize) -> bool {
        self.since(mark)
            .iter()
            .any(|(method, path, _)| method != "GET" && !path.ends_with("/oauth2/v2.0/token"))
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
    sets: Vec<RrSet>,
    /// The TTL a set written without one reads with: the configured `ttl`.
    default_ttl: u32,
    /// The TXT values of every class the client writes, added one by one at `value_name`.
    txt_values: Vec<Txt>,
    txt_name: DomainName,
    value_name: DomainName,
    race_value_name: DomainName,
    race_values_name: DomainName,
    refused_name: DomainName,
    raced: DomainName,
    experiment: [RrSet; 2],
}

impl Plan {
    /// The plan of a run in `zone` under labels that begin with `prefix`, for a client whose
    /// configured TTL is `default_ttl`. Checks that every type the capabilities call writable has
    /// a set and that nothing is written at the zone itself.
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
        // Every class of TXT value the client writes (`content.rs`: printable ASCII without `"`
        // and `\`, split into strings of at most 255 octets).
        let txt_values = vec![
            txt("zw-live-plain"),
            txt("zw-live two words"),
            txt("v=spf1 include:example.net -all; k=v"),
            txt("zw-live  two  spaces"),
            txt(" zw-live edge spaces "),
            txt(&"x".repeat(255)),
            txt(&"y".repeat(300)),
        ];
        let txt_name = owner("txt");
        let value_name = owner("txt-values");
        let race_value_name = owner("txt-race");
        let race_values_name = owner("txt-race-many");
        let refused_name = owner("refused");
        let raced = owner("race");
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
                    "0 issuewild \"ca.example.net; account=zw-live\"".to_owned(),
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
            live_set(
                &owner("ptr"),
                RecordType::PTR,
                ttl,
                &[host.to_string(), "host.example.net.".to_owned()],
            ),
            live_set(
                &owner("ptr-apex"),
                RecordType::PTR,
                ttl,
                &[zone.to_string()],
            ),
            RrSet::new(
                txt_name.clone(),
                RecordType::TXT,
                Some(RrsetTtl::from_secs(LIVE_TTL).unwrap()),
                [
                    txt("zw-live-plain"),
                    txt("v=spf1 include:example.net -all; k=v"),
                    txt(&"x".repeat(255)),
                    txt(&"y".repeat(300)),
                ]
                .iter()
                .map(|v| v.to_data().unwrap()),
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
            base,
            host,
            sets,
            default_ttl,
            txt_values,
            txt_name,
            value_name,
            race_value_name,
            race_values_name,
            refused_name,
            raced,
            experiment,
        }
    }

    /// Every name and type a run may write at, for the announcement and the cleanup. The inputs
    /// of the refusals (at `refused`) are not in it: the client never writes them.
    fn created(&self) -> Vec<(DomainName, RecordType)> {
        let mut created: Vec<(DomainName, RecordType)> = self
            .sets
            .iter()
            .map(|s| (s.name().clone(), s.rtype()))
            .collect();
        created.push((self.raced.clone(), RecordType::A));
        created.push((self.value_name.clone(), RecordType::TXT));
        created.push((self.race_value_name.clone(), RecordType::TXT));
        created.push((self.race_values_name.clone(), RecordType::TXT));
        created.extend(
            self.experiment
                .iter()
                .map(|s| (s.name().clone(), s.rtype())),
        );
        created
    }

    /// The generated labels of the run.
    fn labels(&self) -> [DomainName; 2] {
        [
            self.base.clone(),
            self.experiment[0].name().parent().unwrap(),
        ]
    }
}

/// The items of the assumptions (`TESTING_PROVIDERS.md`, section 6), run by
/// `live_azure_dns_assumptions` against the live API and by
/// `azure_dns_assumptions_steps_hold_against_the_mock` against the mock. Returns what did not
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
    /// Name-server questions that may fail before the rest are skipped: each failed one waits
    /// for the whole propagation timeout.
    const DNS_FAILURES: usize = 2;

    let capabilities = ID.meta().capabilities;
    let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
        panic!("the client's record types are not a list");
    };
    let Plan {
        zone,
        base,
        host,
        sets,
        default_ttl,
        txt_values,
        txt_name,
        value_name,
        race_value_name,
        race_values_name,
        refused_name,
        raced,
        experiment,
    } = plan;
    let tag = base.to_string();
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
    let not_asked = |name: &DomainName, rtype: RecordType| {
        eprintln!("live: {TEST}: NOT ASKED: {name} {rtype} at the name servers (two waits failed)");
    };
    let secs = |n: u32| Some(RrsetTtl::from_secs(n).unwrap());
    let below = |name: &DomainName| name.is_within(&base);
    eprintln!("live: {TEST}: works below {tag}");

    // 1. The zone itself, read only.
    let report = client.check([&zone]).await.unwrap();
    eprintln!("live: {TEST}: check of the zone: {report:?}");
    assert!(
        report.credentials_verified && report.zones[0].found,
        "{report:?}"
    );
    let soa = client.get_rrset(&zone, &zone, RecordType::SOA).await;
    eprintln!("live: {TEST}: the zone's SOA reads as {soa:?}");
    note(
        matches!(&soa, Ok(Some(soa)) if soa.records().len() == 1
            && soa.records().iter().all(RecordData::is_canonical)),
        format!("the zone's SOA does not read as one canonical record: {soa:?}"),
    );
    let apex_ns = client.get_rrset(&zone, &zone, RecordType::NS).await;
    eprintln!("live: {TEST}: the zone's NS rrset reads as {apex_ns:?}");
    if let Ok(Some(apex_ns)) = &apex_ns {
        note(
            apex_ns.records().iter().all(RecordData::is_canonical),
            "the zone's NS rrset holds non-canonical data".to_owned(),
        );
        // An observation (section 5, item 5): one round of questions, never a failing wait.
        eprintln!("live: {TEST}: the zone's NS rrset at the name servers, an observation");
        observe(
            dns,
            &zone,
            &zone,
            RecordType::NS,
            apex_ns.records().to_vec(),
            Duration::from_secs(1),
        )
        .await;
    } else {
        note(false, "the zone's NS rrset cannot be read".to_owned());
    }

    // 2. Every set: created, read back equal and canonical, unchanged on a repeat.
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a set with the provider's default TTL: the client offers \
         none (the API documents no default; a set without a TTL gets the configured one)"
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
            eprintln!(
                "live: {TEST}: NOT ASKED: {name} {rtype} at the name servers (its create failed)"
            );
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
        written.push(stands.clone());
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
            format!("a repeat of {name} {rtype} is not unchanged: {repeat:?}"),
        );
    }
    // Two creates of one name and type by clients that do not share a lock: the slower one's
    // `If-None-Match: *` fails, the client reads again and finds the set (`Conflict`), and the
    // record layer runs the operation once more from the read (`Replaced`).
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
    note(
        a.is_ok() || b.is_ok(),
        format!("neither racing create of {raced} A held"),
    );
    if let Ok(Some(raced_set)) = client.get_rrset(&zone, &raced, RecordType::A).await {
        eprintln!("live: {TEST}: after the race {raced} A reads {raced_set:?}");
        note(
            raced_set.same_records(&first) || raced_set.same_records(&second),
            format!("after the race {raced} A holds neither set: {raced_set:?}"),
        );
        written.push(raced_set);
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
        if dns_failures >= DNS_FAILURES {
            not_asked(name, rtype);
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

    // 5. Replacements without a TTL, each read back and asked at the name servers. A
    // replacement that held takes the place of its set in `written`.
    let replacements = [
        // One member kept, one lost.
        live_set(
            &host,
            RecordType::A,
            None,
            &["192.0.2.2".to_owned(), "192.0.2.3".to_owned()],
        ),
        // A target change.
        live_set(
            &owner("alias"),
            RecordType::CNAME,
            None,
            &[host.to_string()],
        ),
        // A priority alone.
        live_set(
            &owner("mx"),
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
        RrSet::new(
            txt_name.clone(),
            RecordType::TXT,
            None,
            [
                txt("zw-live-changed"),
                txt("v=spf1 include:example.net -all; k=v"),
                txt(&"x".repeat(255)),
                txt(&"y".repeat(300)),
            ]
            .iter()
            .map(|v| v.to_data().unwrap()),
        )
        .unwrap(),
    ];
    for after in &replacements {
        let (name, rtype) = (after.name(), after.rtype());
        let Some(position) = written
            .iter()
            .position(|w| w.name() == name && w.rtype() == rtype)
        else {
            eprintln!(
                "live: {TEST}: the replacement of {name} {rtype} is not tried: its create failed"
            );
            continue;
        };
        let before_ttl = written.get(position).and_then(RrSet::ttl);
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
                read.ttl() == before_ttl,
                format!(
                    "{name} {rtype} replaced without a TTL reads {:?}, the set had {before_ttl:?}",
                    read.ttl()
                ),
            );
        }
        if !ok {
            eprintln!(
                "live: {TEST}: NOT ASKED: {name} {rtype} at the name servers (its replacement failed)"
            );
            continue;
        }
        let now = after.clone().with_ttl(before_ttl);
        if let Some(slot) = written.get_mut(position) {
            *slot = now.clone();
        }
        if dns_failures >= DNS_FAILURES {
            not_asked(name, rtype);
        } else if !served(dns, &zone, name, rtype, now.records().to_vec()).await {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve {name} {rtype} as replaced"),
            );
        }
    }

    // 6. A change of the TTL alone, on one set of every writable type.
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a TTL change from the provider's default to a number and \
         back: the client offers no provider default"
    );
    let mut retuned_types = Vec::new();
    for (name, rtype) in [
        (host.clone(), RecordType::A),
        (owner("v6"), RecordType::AAAA),
        (base.clone(), RecordType::CAA),
        (owner("alias-in"), RecordType::CNAME),
        (owner("mx-apex"), RecordType::MX),
        (owner("sub"), RecordType::NS),
        (owner("ptr"), RecordType::PTR),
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
        note(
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
        if rtype == RecordType::NS {
            live_delegation_skipped(TEST, &name);
        } else if dns_failures >= DNS_FAILURES {
            not_asked(&name, rtype);
        } else if !served(dns, &zone, &name, rtype, retuned.records().to_vec()).await {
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

    // 7. What the client refuses before any write.
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a TTL above the bound: the client's largest TTL, \
         2147483647, is the largest the crate's TTL type holds"
    );
    let outside = dn("zw-live-outside.example.net");
    // The kinds of a refusal before any request: a name outside the zone has a kind of its own.
    let refused = |e: &Error| {
        matches!(
            e.kind(),
            ErrorKind::InvalidInput | ErrorKind::NameOutsideZone
        )
    };
    let refused_txt = |bytes: Vec<u8>| Txt::new(bytes).unwrap();
    for (what, name, value) in [
        (
            "a TXT value at a name outside the zone",
            outside.clone(),
            txt("zw-live-plain"),
        ),
        (
            "a TXT value with a double quote inside",
            refused_name.clone(),
            txt("zw-live say \"hi\""),
        ),
        (
            "a TXT value wrapped in double quotes",
            refused_name.clone(),
            txt("\"zw-live in quotes\""),
        ),
        (
            "a TXT value with a backslash",
            refused_name.clone(),
            txt("zw-live back\\slash"),
        ),
        (
            "a TXT value with text outside ASCII",
            refused_name.clone(),
            txt("zw-live-caf\u{e9}"),
        ),
        (
            "a TXT value with a tab",
            refused_name.clone(),
            txt("zw-live\ttab"),
        ),
        (
            "a TXT value with a control octet",
            refused_name.clone(),
            refused_txt(b"zw-live\x01soh".to_vec()),
        ),
        ("the empty TXT value", refused_name.clone(), txt("")),
    ] {
        let set = RrSet::new(
            name.clone(),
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
        note(
            matches!(&outcome, Err(e) if refused(e)) && !requests.wrote(mark),
            format!("{what} was not refused by set_rrset before a write: {outcome:?}"),
        );
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client
            .add_txt_value(&zone, &name, &value, secs(LIVE_TTL))
            .await;
        eprintln!(
            "live: {TEST}: {what} through add_txt_value: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        note(
            matches!(&outcome, Err(e) if refused(e)) && !requests.wrote(mark),
            format!("{what} was not refused by add_txt_value before a write: {outcome:?}"),
        );
    }
    let a_set = |ttl: Option<RrsetTtl>| {
        RrSet::new(
            refused_name.clone(),
            RecordType::A,
            ttl,
            [rd(RecordType::A, "192.0.2.40")],
        )
        .unwrap()
    };
    let refusals = [
        (
            "an A set at a name outside the zone",
            live_set(&outside, RecordType::A, ttl, &["192.0.2.40".to_owned()]),
        ),
        ("an A set with TTL 0", a_set(secs(0))),
        (
            "an A set with the provider's default TTL",
            a_set(Some(RrsetTtl::ProviderDefault)),
        ),
        (
            "a null MX (the root as the exchange)",
            live_set(&refused_name, RecordType::MX, ttl, &["0 .".to_owned()]),
        ),
        (
            "an SRV set with the root as the target",
            live_set(&refused_name, RecordType::SRV, ttl, &["0 0 0 .".to_owned()]),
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
            "a CAA value with a double quote",
            live_set(
                &refused_name,
                RecordType::CAA,
                ttl,
                &["0 issue \"ca.example.net; account=\\\"zw\\\"\"".to_owned()],
            ),
        ),
        (
            "a CAA value with text outside ASCII",
            live_set(
                &refused_name,
                RecordType::CAA,
                ttl,
                &["0 issue \"caf\\195\\169.example\"".to_owned()],
            ),
        ),
        (
            "an SOA set (read only)",
            live_set(
                &refused_name,
                RecordType::SOA,
                ttl,
                &["ns.example.net. hostmaster.example.net. 1 3600 300 2419200 300".to_owned()],
            ),
        ),
        (
            "a TLSA set (not a type of the API version)",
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
            matches!(&outcome, Err(e) if matches!(
                e.kind(),
                ErrorKind::InvalidInput
                    | ErrorKind::UnsupportedRecordType
                    | ErrorKind::NameOutsideZone
            )) && !requests.wrote(mark),
            format!("{what} was not refused before a write: {outcome:?}"),
        );
    }

    // 8. TXT value operations. A value joins the set the record level wrote and leaves.
    let txt_now = written
        .iter()
        .find(|w| w.name() == &txt_name && w.rtype() == RecordType::TXT)
        .cloned();
    if let Some(txt_now) = txt_now {
        let joined = txt("zw-live joined; value");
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
        let mut with: Vec<RecordData> = txt_now.records().to_vec();
        with.push(joined.to_data().unwrap());
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: with the value {txt_name} TXT reads {read:?}");
        note(
            matches!(&read, Ok(Some(read)) if read.records().len() == with.len()
                        && with.iter().all(|r| read.contains(r))
                        && read.ttl() == txt_now.ttl()),
            "the TXT set does not hold its values and the added one".to_owned(),
        );
        if dns_failures >= DNS_FAILURES {
            not_asked(&txt_name, RecordType::TXT);
        } else if !served(dns, &zone, &txt_name, RecordType::TXT, with).await {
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
        note(
            matches!(removed, Ok(RemoveOutcome::Removed)),
            format!("the value removed from the TXT set: {removed:?}"),
        );
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        note(
            matches!(&read, Ok(Some(read)) if read == &txt_now),
            format!("after the removal the TXT set reads {read:?}"),
        );
        if dns_failures >= DNS_FAILURES {
            not_asked(&txt_name, RecordType::TXT);
        } else if !served(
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
    }
    // Every class of value the client writes, through the value operations, at a name of its
    // own: a space stands for itself, and a value over 255 octets is split into strings.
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
                || client.add_txt_value(&zone, &value_name, value, secs(LIVE_TTL)),
            )
            .await;
            eprintln!("live: {TEST}: add value {index} ({value:?}) at {value_name}: {added:?}");
            added_all &= note(
                matches!(&added, Ok(outcome) if *outcome == expected),
                format!("add value {index} at {value_name}: {added:?}"),
            );
        }
        let data: Vec<RecordData> = txt_values.iter().map(|v| v.to_data().unwrap()).collect();
        let read = client.get_rrset(&zone, &value_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: the values at {value_name} read {read:?}");
        note(
            matches!(&read, Ok(Some(read)) if read.records().len() == data.len()
                        && data.iter().all(|d| read.contains(d))
                        && read.records().iter().all(RecordData::is_canonical)),
            format!("the values at {value_name} do not read back as added"),
        );
        if !added_all {
            eprintln!(
                "live: {TEST}: NOT ASKED: {value_name} TXT at the name servers (an add failed)"
            );
        } else if dns_failures >= DNS_FAILURES {
            not_asked(&value_name, RecordType::TXT);
        } else if !served(dns, &zone, &value_name, RecordType::TXT, data).await {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve the values at {value_name}"),
            );
        }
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
            note(
                !added_all || matches!(&removed, Ok(outcome) if *outcome == expected),
                format!("remove value {index} at {value_name}: {removed:?}"),
            );
        }
        let read = client.get_rrset(&zone, &value_name, RecordType::TXT).await;
        let gone = note(
            matches!(read, Ok(None)),
            format!("after the removals {value_name} TXT reads {read:?}"),
        );
        if !gone {
            eprintln!(
                "live: {TEST}: NOT ASKED: the absence of {value_name} TXT (a removal failed)"
            );
        } else if dns_failures >= DNS_FAILURES {
            not_asked(&value_name, RecordType::TXT);
        } else if !served(dns, &zone, &value_name, RecordType::TXT, Vec::new()).await {
            dns_failures += 1;
            note(
                false,
                format!("the name servers still serve values at {value_name}"),
            );
        }
    }
    // Two clients of different contexts add one value at once: the slower one's condition
    // fails, it reads again and finds the value (`AlreadyPresent`), or meets a second failed
    // condition (`Conflict`).
    {
        let value = txt("zw-live raced value");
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
        eprintln!(
            "live: {TEST}: after the race {race_value_name} TXT reads {read:?} ({} copies of the \
             value)",
            read.as_ref().ok().and_then(Option::as_ref).map_or(0, |r| r
                .records()
                .iter()
                .filter(|d| **d == data)
                .count())
        );
        let once = note(
            matches!(&read, Ok(Some(read)) if read.records() == [data.clone()]),
            format!("after the race {race_value_name} does not hold the value once"),
        );
        if !once {
            eprintln!(
                "live: {TEST}: NOT ASKED: {race_value_name} TXT at the name servers (the race failed)"
            );
        } else if dns_failures >= DNS_FAILURES {
            not_asked(&race_value_name, RecordType::TXT);
        } else if !served(dns, &zone, &race_value_name, RecordType::TXT, vec![data]).await {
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
            eprintln!(
                "live: {TEST}: NOT ASKED: the absence of {race_value_name} TXT (its removal failed)"
            );
        } else if dns_failures >= DNS_FAILURES {
            not_asked(&race_value_name, RecordType::TXT);
        } else if !served(dns, &zone, &race_value_name, RecordType::TXT, Vec::new()).await {
            dns_failures += 1;
            note(
                false,
                format!("the name servers still serve the value at {race_value_name}"),
            );
        }
    }
    // Two clients of different contexts add three different values each at one name at once:
    // the etag conditions are all that orders them. Every add that succeeded is in the set; an
    // add that did not ended in `Conflict` (two failed conditions in a row), never in a lost
    // value.
    {
        let adds = |client: Arc<AnyProvider>, side: &'static str| {
            let (zone, name) = (zone.clone(), race_values_name.clone());
            async move {
                let mut out = Vec::new();
                for i in 0..3 {
                    let value = txt(&format!("zw-live-{side}{i}"));
                    let result = common::live::settle_value(
                        TEST,
                        "racing add",
                        &client,
                        &zone,
                        &name,
                        &value,
                        true,
                        AddOutcome::Created,
                        || client.add_txt_value(&zone, &name, &value, secs(LIVE_TTL)),
                    )
                    .await;
                    out.push((value, result));
                }
                out
            }
        };
        let mark = requests.mark();
        let (a, b) = tokio::join!(adds(client.clone(), "a"), adds(other.clone(), "b"));
        let statuses = requests.since(mark);
        eprintln!(
            "live: {TEST}: six adds of different values at {race_values_name} by two clients at \
             once gave {a:?} and {b:?}, sent {} ({} write attempts refused)",
            requests.sent(mark),
            statuses
                .iter()
                .filter(|(method, _, status)| method == "PUT" && !matches!(status, Some(200 | 201)))
                .count()
        );
        let read = client
            .get_rrset(&zone, &race_values_name, RecordType::TXT)
            .await;
        eprintln!("live: {TEST}: after the adds {race_values_name} TXT reads {read:?}");
        let held = |value: &Txt| matches!(&read, Ok(Some(read)) if read.contains(&value.to_data().unwrap()));
        for (value, result) in a.iter().chain(&b) {
            match result {
                Ok(_) => {
                    note(
                        held(value),
                        format!("{value:?} was added at {race_values_name} and is not there"),
                    );
                }
                Err(e) => {
                    note(
                        e.kind() == ErrorKind::Conflict,
                        format!("an add of {value:?} at {race_values_name} failed: {e:?}"),
                    );
                }
            }
        }
        if let Ok(Some(set)) = &read {
            if dns_failures >= DNS_FAILURES {
                not_asked(&race_values_name, RecordType::TXT);
            } else if !served(
                dns,
                &zone,
                &race_values_name,
                RecordType::TXT,
                set.records().to_vec(),
            )
            .await
            {
                dns_failures += 1;
                note(
                    false,
                    format!("the name servers do not serve the values at {race_values_name}"),
                );
            }
            written.push(set.clone());
        }
    }

    // 11, first part: the experiment's name is asked for before it exists, and its sets are
    // created; they are observed after the waits of item 9.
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

    // 9. Deletes, and a read at once after each.
    let mut deleted: Vec<&RrSet> = Vec::new();
    for set in &written {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        let done = if name == &txt_name {
            // Two clients that do not share a lock: both read the record set and delete it
            // under its etag; the slower one's `DELETE` is refused or answered `204`, and its
            // read finds no set.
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
            note(
                done(&a) && done(&b) && (a.is_ok() || b.is_ok()),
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
            deleted.push(set);
        } else {
            eprintln!("live: {TEST}: NOT ASKED: the absence of {name} {rtype} (its delete failed)");
        }
    }
    eprintln!("live: {TEST}: a read at once after each delete found nothing, unless noted above");
    for set in deleted {
        let (name, rtype) = (set.name(), set.rtype());
        if rtype == RecordType::NS {
            live_delegation_skipped(TEST, name);
            continue;
        }
        if dns_failures >= DNS_FAILURES {
            not_asked(name, rtype);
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

    // 10. The client's assumptions that no other item shows: a `404` to the read of a zone the
    // resource group does not hold is "not found".
    let missing = dn(&format!(
        "zw-live-{:016x}.invalid",
        common::live::random_u64()
    ));
    let mark = requests.mark();
    let report = client.check([&missing]).await;
    eprintln!(
        "live: {TEST}: check of a zone the resource group does not hold: {report:?}, sent {}",
        requests.sent(mark)
    );
    note(
        matches!(&report, Ok(report) if !report.zones[0].found),
        format!("a zone the resource group does not hold is not reported as not found: {report:?}"),
    );
    let mark = requests.mark();
    let read = client.get_rrset(&missing, &missing, RecordType::A).await;
    eprintln!(
        "live: {TEST}: a read in a zone the resource group does not hold: {read:?}, sent {}",
        requests.sent(mark)
    );
    note(
        matches!(&read, Err(e) if e.kind() == ErrorKind::ZoneNotFound),
        format!("a read in a zone the resource group does not hold is not ZoneNotFound: {read:?}"),
    );

    // 11, second part: the experiment observed, then deleted; the removal is not waited for.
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
        EXPERIMENT_WAIT,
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
        EXPERIMENT_WAIT,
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
    failed
}

/// Exercises everything the client assumes (TESTING_PROVIDERS.md, section 6) in the zone
/// `ZONEWRIGHT_LIVE_AZURE_DNS_ZONE` under one generated label
/// `<ZONEWRIGHT_LIVE_AZURE_DNS_PREFIX>-<16 hex digits>` (the experiment under a second one); it
/// writes nothing at the zone itself. Every item prints what it met (`live: assumptions: ...`);
/// an item that does not meet what the client assumes is printed as `FAILED` and the run goes
/// on, and the test fails at its end with the list. Its items are `assumptions_steps`, which
/// `azure_dns_assumptions_steps_hold_against_the_mock` runs against the mock in the default test
/// run; a write that ends in an error of unknown outcome is settled by a read
/// (`common::live::settle`). A second client on a context of its own (its own name locks) stands
/// for another writer: only the service's etag conditions order the two.
///
/// Every set that changes is written with TTL 1, the smallest the client accepts; one set is
/// written without a TTL and must read with the configured `ttl` (the settings' `ttl`, 60 unless
/// they say otherwise).
///
/// 1. The zone itself, read only: `check`; the SOA through `get_rrset` (one canonical record);
///    the NS rrset as the client reads it, and at the name servers as an observation (one round).
/// 2. One rrset or more of every type the capabilities call writable (A, AAAA, CAA, CNAME, MX,
///    NS, PTR, SRV, TXT), each created with `Expect::Absent` (`If-None-Match: *`), read back
///    equal and canonical with the TTL as written, and `Unchanged` without a write when set
///    again:
///    - names: the label itself (CAA), names below it, a wildcard below it (`*` sent as `%2A`),
///      `_svc._tcp` below it;
///    - two members in the sets of A, AAAA, CAA, MX, NS, PTR and SRV, and four in TXT;
///    - CNAME, MX, NS, PTR and SRV targets outside the zone, inside it (`host`, given an A set
///      first) and the zone itself; names in records are written without the trailing dot and
///      must read back as absolute;
///    - CAA with the tags `issue`, `issuewild` and `iodef`, the flags 0 and 128, a value with a
///      space and `;`;
///    - TXT values of every class the client writes: plain, spaces and `;` inside, exactly 255
///      octets, 300 octets (sent as two strings);
///    - two creates of one A set at once by the two clients: the slower one's `If-None-Match: *`
///      fails and its read finds the set, so each must give `Created`, `Replaced` or `Conflict`,
///      at least one must hold, and the set must be one of the two.
/// 3. `list_rrsets` holds every one of those sets under the same name and type with the same
///    records and TTL, and nothing else under the label; the listing requests and what it skipped
///    are printed.
/// 4. Every authoritative name server serves exactly each set (`common::live::dns`), the wildcard
///    asked by its own name.
/// 5. Replacements without a TTL, which keep the set's: an A set that keeps one member and loses
///    one, a CNAME target, an MX priority alone, an SRV port alone, a TXT set in which one value
///    changes. Each is read back, its TTL checked, and asked at the name servers.
/// 6. A change of the TTL alone, to 5, on a set of every writable type: read back with the records
///    as they were, and served as they were.
/// 7. What the client refuses before any write (`InvalidInput` or `UnsupportedRecordType`, for a
///    name outside the zone `NameOutsideZone`, and no write in the request log since the item
///    began; reads and the token exchange are allowed): a name outside the zone (through
///    `set_rrset` for TXT and A, and `add_txt_value`); TTL 0;
///    the provider's default TTL; TXT values with a double quote inside, wrapped in double quotes,
///    with a backslash, with text outside ASCII, with a tab, with a control octet, and the empty
///    value (each through `set_rrset` and `add_txt_value`); a null MX and an SRV target that is
///    the root; CAA values with a backslash, a double quote and text outside ASCII; an SOA set
///    (read only); a TLSA set (not a type of the API version). The apex NS set under
///    `Expect::Any` is refused before any request too, but a test never writes at the apex: the
///    mock test `azure_dns_protected_sets_send_nothing` covers it.
/// 8. TXT value operations: a value joins the TXT set the record level wrote and leaves it, the
///    other values staying (asked at the name servers each time); the values of every class the
///    client writes, plus two spaces in a row and spaces at both ends, added one by one at a name
///    of their own, read back, served, removed one by one, and no longer served; two clients
///    adding one value at once (`Created`, `AlreadyPresent` or `Conflict`), after which the name
///    holds the value once (the copies a read finds are printed); and two clients adding three
///    different values each at one name at once (the etag conflict path: the refused write
///    attempts are counted), where every add that succeeded is in the set and every other ended
///    in `Conflict`.
/// 9. Deletes: the TXT set by the two clients at once (one may be refused or answered `204`; its
///    read then finds no set, so both give `Deleted` or `NotPresent`), every other set by one
///    client with `Expect::Matches`; a read at once afterwards finds nothing, and then no name
///    server serves any set whose delete succeeded.
/// 10. The client's assumptions (comments saying "assumed", "not observed" and the like in
///     `src/providers/azure_dns/`): that `*` in a path is taken as `%2A` (item 2); that names in
///     records are taken without the trailing dot and returned as full names (items 2 and 3); that
///     a space in a TXT string stands for itself (items 2 and 8); that the root is never sent as a
///     target (item 7); that a `404` to the read of a zone the resource group does not hold means
///     "not found" (`check` of `zw-live-<random>.invalid` reports it as not found, and a read in
///     it is `ZoneNotFound`).
/// 11. An experiment that only prints and cannot fail the test (only the API's answers can), under
///     a second generated label: the name servers are asked for an A set at `asked-first` before
///     it exists; it and a wildcard next to it are created before the deletes of item 9 and
///     observed after its waits, for up to 120 s each, with the time every server took printed
///     (`live: observe: ...`); both are deleted and their removal is not waited for.
///
/// Not applicable: a set with the provider's default TTL and a TTL change from that default and
/// back (the client offers no provider default: `ProviderDefaultTtl::Absent`; the refusal is in
/// item 7); a TTL above the bound (the client's largest, 2147483647, is the largest the crate's
/// TTL type holds); the name servers for the NS sets below the zone (delegations, answered with a
/// referral; read through the API only); writes at the apex (a test never writes there).
///
/// Not covered, because an ordinary account cannot show it or the client never sends it: a token
/// answer without `expires_in`, assumed to live an hour (the answer is never printed); a
/// `nextLink` that needs more than its `$skipToken` (a listing of more than 100 record sets is
/// probe P5); a listed set of a type of the preview API version, skipped by the client (the
/// stable version the client uses cannot create one); a record set with a property the reference
/// does not document, which the client does not write (none is known); an alias record set
/// (`targetResource`), refused by the client (it needs another Azure resource; the mock test
/// `azure_dns_protected_sets_send_nothing` covers the refusal); the status and code of a failed
/// condition (the client reads again after any refusal; the client's own live test
/// `azure_dns_live_conditions_are_enforced` prints them); a rate-limit answer (probe P6).
///
/// About 300 requests and about 75 questions to the name servers, each usually answered within
/// seconds and waited for at most 120 s (the provider's propagation timeout); the experiment can
/// add up to 250 s. Expected duration (estimate, no run yet): 5 to 10 minutes. Everything it
/// created is deleted afterwards by name and type, also when an item failed; it touches nothing
/// else and leaves nothing behind.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_azure_dns_assumptions() {
    const TEST: &str = "assumptions";
    let (client, zone) = common::live::client(ID);
    // A second client with a context, and so with name locks, of its own.
    let (other, _) = common::live::client(ID);
    let plan = Plan::new(&zone, &live_prefix(), live_default_ttl());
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

    // Cleanup: every name and type the test may have written, all below its own labels.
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

/// The twin of `live_azure_dns_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2): the
/// same items against the mock, without the name servers, with two clients on contexts of their
/// own. Every item holds, and after the cleanup no record set is left under the labels.
#[tokio::test]
async fn azure_dns_assumptions_steps_hold_against_the_mock() {
    let mock = AzureDnsMock::start(Seed::standard()).await;
    let seed = Seed::standard();
    let build = || {
        let settings = json!({
            "tenant_id": seed.tenant_id, "client_id": seed.client_id,
            "subscription_id": seed.subscription_id, "resource_group": seed.resource_group,
            "management_url": mock.management_url(), "login_url": mock.login_url(),
        })
        .to_string();
        Arc::new(
            AnyProvider::from_json(
                ID,
                &settings,
                &SecretString::from(json!({ "client_secret": SECRET }).to_string()),
                // A context each: the clients share no name locks.
                &context(),
            )
            .unwrap(),
        )
    };
    let client = build();
    let zone = zone();
    let plan = Plan::new(&zone, "zwlive", DEFAULT_TTL);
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
            .delete_rrset(&zone, &name, rtype, Expect::Any)
            .await
            .unwrap();
    }
    let labels = plan.labels();
    let left: Vec<String> = mock
        .control()
        .rrsets()
        .into_iter()
        .map(|r| r.fqdn())
        .filter(|name| labels.iter().any(|label| dn(name).is_within(label)))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    assert_conditional(mock.log());
}

// ---- The SOA and the apex NS record set (design sections 3.6 and 3.7) --------------------------

const SOA_SET: &str =
    "/subscriptions/*/resourceGroups/*/providers/Microsoft.Network/dnsZones/*/SOA/*";
const NS_SET: &str =
    "/subscriptions/*/resourceGroups/*/providers/Microsoft.Network/dnsZones/*/NS/*";

fn secs(ttl: u32) -> RrsetTtl {
    RrsetTtl::from_secs(ttl).unwrap()
}

/// The `SOARecord` object and the `TTL` of the zone's SOA record set as the mock holds them.
fn stored_soa(mock: &AzureDnsMock) -> (Value, Value) {
    let set = mock.control().rrset("example.org", "SOA").unwrap();
    (
        set.properties["SOARecord"].clone(),
        set.properties["TTL"].clone(),
    )
}

/// The SOA the mock creates with a zone, read with one request (after the token).
#[tokio::test]
async fn azure_dns_get_soa() {
    let (mock, client) = setup().await;
    let fields = client.get_soa(&zone()).await.unwrap();
    assert_eq!(
        fields,
        SoaFields {
            mname: Some(TargetName::parse("ns1.dns-one.example.").unwrap()),
            rname: Some(TargetName::parse("hostmaster.dns-one.example.").unwrap()),
            serial: Some(1),
            refresh: Some(3600),
            retry: Some(300),
            expire: Some(2_419_200),
            minimum: Some(300),
            ttl: Some(secs(3600)),
        }
    );
    assert_eq!(mock.log().count(Some("GET"), SOA_SET), 1);
    assert_eq!(writes(&mock), 0);
    // A zone the resource group does not hold.
    let err = client.get_soa(&dn("example.net")).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ZoneNotFound, "{err:?}");
}

/// Every offered field in turn: one conditional `PUT` of the SOA record set with the field
/// changed and the rest as read (`host` unchanged), read back; a repeat is `Unchanged` with no
/// write; several fields travel in one `PUT`. The serial is never moved by the client.
#[tokio::test]
async fn azure_dns_update_soa_fields() {
    let (mock, client) = setup().await;
    let cases: Vec<(SoaField, SoaFields, &str, Value)> = vec![
        (
            SoaField::Rname,
            SoaFields {
                rname: Some(TargetName::parse("dns-admin.example.org.").unwrap()),
                ..SoaFields::default()
            },
            "email",
            json!("dns-admin.example.org"),
        ),
        (
            SoaField::Serial,
            SoaFields {
                serial: Some(2_026_120_901),
                ..SoaFields::default()
            },
            "serialNumber",
            json!(2_026_120_901),
        ),
        (
            SoaField::Refresh,
            SoaFields {
                refresh: Some(7200),
                ..SoaFields::default()
            },
            "refreshTime",
            json!(7200),
        ),
        (
            SoaField::Retry,
            SoaFields {
                retry: Some(900),
                ..SoaFields::default()
            },
            "retryTime",
            json!(900),
        ),
        (
            SoaField::Expire,
            SoaFields {
                expire: Some(1_209_600),
                ..SoaFields::default()
            },
            "expireTime",
            json!(1_209_600),
        ),
        (
            SoaField::Minimum,
            SoaFields {
                minimum: Some(60),
                ..SoaFields::default()
            },
            "minimumTTL",
            json!(60),
        ),
    ];
    for (field, update, key, value) in cases {
        let (before, ttl) = stored_soa(&mock);
        mock.log().clear();
        assert_eq!(
            client.update_soa(&zone(), &update).await.unwrap(),
            SetOutcome::Replaced,
            "{field}"
        );
        let (after, after_ttl) = stored_soa(&mock);
        let mut expected = before.clone();
        expected[key] = value;
        assert_eq!(after, expected, "{field}");
        assert_eq!(after_ttl, ttl, "{field}");
        assert_eq!(mock.log().count(Some("PUT"), SOA_SET), 1, "{field}");
        assert_conditional(mock.log());
        let put = mock.log().matching(Some("PUT"), SOA_SET).remove(0);
        assert!(put.header("if-match").is_some(), "{field}");
        mock.log().clear();
        assert_eq!(
            client.update_soa(&zone(), &update).await.unwrap(),
            SetOutcome::Unchanged,
            "{field}"
        );
        assert_eq!(writes(&mock), 0, "{field}");
    }
    // The TTL of the record set.
    let (record, _) = stored_soa(&mock);
    let ttl = SoaFields {
        ttl: Some(secs(7200)),
        ..SoaFields::default()
    };
    assert_eq!(
        client.update_soa(&zone(), &ttl).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored_soa(&mock), (record, json!(7200)));
    // Several fields, one `PUT`.
    mock.log().clear();
    let several = SoaFields {
        refresh: Some(3600),
        retry: Some(600),
        ttl: Some(secs(3600)),
        ..SoaFields::default()
    };
    assert_eq!(
        client.update_soa(&zone(), &several).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(writes(&mock), 1);
    let (record, ttl) = stored_soa(&mock);
    assert_eq!(
        (&record["refreshTime"], &record["retryTime"], &ttl),
        (&json!(3600), &json!(600), &json!(3600))
    );
    assert_eq!(record["host"], json!("ns1.dns-one.example"));
    assert_eq!(record["serialNumber"], json!(2_026_120_901));
}

/// Refused before any request: MNAME (`host`, which Azure DNS sets), an RNAME with a dot in the
/// mailbox's local part, an empty update, the provider's default and a TTL of 0 as the TTL.
/// After the read and before any write: a serial that does not follow the one read. A change of
/// the SOA by another writer between the read and the write fails the condition, and the update
/// runs again from the read.
#[tokio::test]
async fn azure_dns_update_soa_refusals() {
    let (mock, client) = setup().await;
    let mname = SoaFields {
        mname: Some(TargetName::parse("ns9.example.net.").unwrap()),
        ..SoaFields::default()
    };
    let err = client.update_soa(&zone(), &mname).await.unwrap_err();
    assert_eq!(
        err.unsupported_part(),
        Some(OperationPart::SoaField(SoaField::Mname)),
        "{err:?}"
    );
    for update in [
        SoaFields {
            rname: Some(TargetName::parse("first\\.last.example.org.").unwrap()),
            ..SoaFields::default()
        },
        SoaFields::default(),
        SoaFields {
            ttl: Some(RrsetTtl::ProviderDefault),
            ..SoaFields::default()
        },
        SoaFields {
            ttl: Some(secs(0)),
            ..SoaFields::default()
        },
    ] {
        let err = client.update_soa(&zone(), &update).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{update:?}: {err:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());

    let serial = SoaFields {
        serial: Some(10),
        ..SoaFields::default()
    };
    client.update_soa(&zone(), &serial).await.unwrap();
    mock.log().clear();
    let smaller = SoaFields {
        serial: Some(9),
        ..SoaFields::default()
    };
    let err = client.update_soa(&zone(), &smaller).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    assert_eq!(mock.log().count(Some("GET"), SOA_SET), 1);
    assert_eq!(writes(&mock), 0);

    // Another writer changes the SOA between the read and the write: `If-Match` fails, the
    // update runs once more from the read and keeps the other writer's change.
    let control = mock.control().clone();
    mock.faults()
        .push(Fault::on("PUT", SOA_SET).pass().run(move || {
            control.edit_rrset("example.org", "SOA", |set| {
                set.properties["SOARecord"]["serialNumber"] = json!(11);
            });
        }));
    let refresh = SoaFields {
        refresh: Some(1800),
        ..SoaFields::default()
    };
    assert_eq!(
        client.update_soa(&zone(), &refresh).await.unwrap(),
        SetOutcome::Replaced
    );
    let (record, _) = stored_soa(&mock);
    assert_eq!(
        (&record["serialNumber"], &record["refreshTime"]),
        (&json!(11), &json!(1800))
    );
}

/// The service answers the `PUT` with success and keeps the SOA as it was: the read after the
/// write finds the field without its value, `Error::Rejected` that may have been applied.
#[tokio::test]
async fn azure_dns_update_soa_read_back() {
    let (mock, client) = setup().await;
    mock.control().ignore_soa_writes(true);
    let update = SoaFields {
        expire: Some(1_000_000),
        ..SoaFields::default()
    };
    let err = client.update_soa(&zone(), &update).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Rejected, "{err:?}");
    assert!(err.maybe_applied());
    assert_eq!(mock.log().count(Some("PUT"), SOA_SET), 1);
    assert_eq!(stored_soa(&mock).0["expireTime"], json!(2_419_200));
}

/// The apex NS record set under `Expect::Matches`: a name server added and removed again, each
/// one conditional `PUT` after the read of the record set and of the zone's `nameServers`; a set
/// without one of the zone's name servers is refused after those reads, before any write; `Any`,
/// `Absent` and a delete before any request. A read of the set alone (`get_rrset`) sends one
/// request, the `GET` of the record set, as in 0.4: the zone is read by a write only.
#[tokio::test]
async fn azure_dns_apex_ns_replace() {
    let (mock, client) = setup().await;
    mock.log().clear();
    let read = client
        .get_rrset(&zone(), &zone(), RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records().len(), 4);
    assert_eq!(mock.log().count(Some("GET"), NS_SET), 1);
    assert_eq!(mock.log().count(Some("GET"), ZONE), 0);
    let mut wider: Vec<RecordData> = read.records().to_vec();
    wider.push(rd(RecordType::NS, "ns.other.example.net."));
    let wider = RrSet::new(zone(), RecordType::NS, read.ttl(), wider).unwrap();
    mock.log().clear();
    assert_eq!(
        client
            .set_rrset(&zone(), &wider, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(mock.log().count(Some("PUT"), NS_SET), 1);
    assert_eq!(mock.log().count(Some("GET"), ZONE), 1);
    assert_conditional(mock.log());
    let stored = mock.control().rrset("example.org", "NS").unwrap();
    assert_eq!(stored.records().len(), 5);
    assert_eq!(stored.properties["TTL"], json!(172_800));
    let now = client
        .get_rrset(&zone(), &zone(), RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    assert!(now.same_records(&wider));
    assert_eq!(
        client
            .set_rrset(&zone(), &read, Expect::Matches(&now))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        mock.control()
            .rrset("example.org", "NS")
            .unwrap()
            .records()
            .len(),
        4
    );

    // Without one of the zone's name servers: refused after the read.
    let narrower = RrSet::new(
        zone(),
        RecordType::NS,
        None,
        read.records().iter().skip(1).cloned(),
    )
    .unwrap();
    mock.log().clear();
    let err = client
        .set_rrset(&zone(), &narrower, Expect::Matches(&read))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    assert_eq!(writes(&mock), 0);
    assert_eq!(mock.log().count(Some("GET"), ZONE), 1);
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
    assert!(mock.log().is_empty());
}

/// The apex steps of `tests/common/apex.rs` hold against the mock, every offered step taken, and
/// the restore of the live test puts back what a body that stopped half-way changed
/// (`common::apex::twin`).
#[tokio::test]
async fn azure_dns_apex_steps_hold_against_the_mock() {
    let (mock, client) = setup().await;
    let log = mock.log().clone();
    common::apex::twin(&client, &zone(), move || log.len()).await;
}
