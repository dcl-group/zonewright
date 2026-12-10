//! The test cases the Gcore and EdgeCenter clients share: both serve the DNS API v2 (EdgeCenter's
//! a fork of Gcore's), run on one shared implementation, and are tested against one mock core.
//!
//! Each case is generic over a [`Family`], which says what differs: the provider, its mock and
//! client types, its default endpoint and the members its answers spell differently. The
//! provider test files (`tests/gcore.rs`, `tests/edgecenter.rs`) define the `#[tokio::test]`
//! functions, with the names `tests/conformance.rs` requires, each calling one case here, and
//! keep the cases of their own.
// Test code: a failed assumption is a failed test. The live cases print what they observed: their
// output is the record of a run.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr
)]

use std::future::Future;
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;
use serde_json::{Value, json};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome,
    SkipReason, SoaField, SoaFields, TargetName, Txt,
};
use zonewright_mock::axum;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::changes::ChangeSource;
use zonewright_mock::echo::{EchoServer, Echoed, Render};
use zonewright_mock::gcore::{Control, Paging, Record, Seed};
use zonewright_mock::{Fault, MockServer};

use super::echo::{CANARY_KEY, CANARY_TOKEN, LogCapture, REDACTED, assert_clean, dialects};
use super::live::{self, Dns};
use super::{context, dn};

/// What differs between the providers of the API, for the shared cases.
pub trait Family: 'static {
    /// The provider's mock.
    type Mock: Deref<Target = MockServer> + ChangeSource + Send + Sync;
    /// The provider's client.
    type Client: Provider + std::fmt::Debug + Send + Sync;
    /// The provider.
    const ID: ProviderId;
    /// The prefix of the live tests' environment variables (`ZONEWRIGHT_LIVE_GCORE`).
    const LIVE: &'static str;
    /// The default endpoint of the settings.
    const DEFAULT_URL: &'static str;
    /// The member of an rrset that selects answers per query (`pickers`, `filters`).
    const SELECTION: &'static str;
    /// The zone's answer is wrapped in `{"zone": …}`.
    const ZONE_WRAPPED: bool;
    /// The answers observed at Gcore on 2026-12-07 hold: PTR, HTTPS, SVCB and DS are written, and
    /// a `PUT` of a missing rrset creates it.
    const GCORE_OBSERVED: bool;
    /// The client writes TXT strings with backslash escapes (Gcore, observed on 2026-12-07)
    /// rather than plain strings only (EdgeCenter).
    const TXT_ESCAPED: bool;
    /// Starts the mock.
    fn start(seed: Seed) -> impl Future<Output = Self::Mock> + Send;
    /// The mock's control.
    fn control(mock: &Self::Mock) -> &Control;
    /// The mock's API endpoint.
    fn base_url(mock: &Self::Mock) -> String;
    /// A client at `base_url` with `token`, without request spacing.
    fn client(base_url: String, token: &str, ctx: &Context) -> Self::Client;
}

// ---- Fixtures ----------------------------------------------------------------------------------

/// The token of the standard seed.
const TOKEN: &str = "test-only-token";

/// The owner name most tests write to.
const NAME: &str = "_acme-challenge.example.org";

/// The owner name the record-level tests write to.
const REC: &str = "rec.example.org";

/// Fault patterns of the mock's paths.
const ZONES: &str = "/dns/v2/zones";
const ZONE: &str = "/dns/v2/zones/*";
const RRSETS: &str = "/dns/v2/zones/*/rrsets";
const TXT_RRSET: &str = "/dns/v2/zones/*/*/TXT";
const ANY_RRSET: &str = "/dns/v2/zones/*/*/*";

fn zone() -> DomainName {
    dn("example.org")
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// The `content` of one TXT record holding `value`.
fn txt_content(value: &str) -> Value {
    json!([value])
}

/// A client of `F` at `mock` with `token`.
fn client_with<F: Family>(mock: &F::Mock, token: &str, ctx: &Context) -> F::Client {
    F::client(F::base_url(mock), token, ctx)
}

async fn setup<F: Family>() -> (F::Mock, F::Client) {
    let mock = F::start(Seed::standard()).await;
    let client = client_with::<F>(&mock, TOKEN, &context());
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

/// Number of write requests the mock received: creates, replacements and deletes.
fn writes<F: Family>(mock: &F::Mock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), ANY_RRSET)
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

/// The `content` arrays the mock holds for `name` and `rtype`, enabled or not.
fn stored<F: Family>(mock: &F::Mock, name: &str, rtype: &str) -> Vec<Value> {
    F::control(mock)
        .contents(name, rtype)
        .into_iter()
        .map(|(content, _)| content)
        .collect()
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
    /// The zone listing (the probe): the zone read is the echo.
    Probe,
    /// The zone listing, the zone and the rrset reads: the request of the operation is the echo.
    Reads,
}

/// A renderer that answers like the API what `answered` says, in `F`'s spelling, and every other
/// request with `errors`.
fn answering<F: Family>(errors: Render, existing: Existing, answered: Answered) -> Render {
    Arc::new(move |e: &Echoed| {
        if answered == Answered::Nothing || e.method != Method::GET {
            return errors(e);
        }
        let segments: Vec<&str> = e.path.trim_start_matches('/').split('/').collect();
        if answered == Answered::Probe && segments.len() != 3 {
            return errors(e);
        }
        let zone = json!({"name": "example.org", "enabled": true});
        match segments.as_slice() {
            ["dns", "v2", "zones"] => ok(json!({
                "zones": [zone],
                "total_amount": 1
            })),
            ["dns", "v2", "zones", _] if F::ZONE_WRAPPED => ok(json!({ "zone": zone })),
            ["dns", "v2", "zones", _] => ok(zone),
            ["dns", "v2", "zones", _, _, rtype] => {
                let value = match existing {
                    Existing::Nothing => {
                        return (
                            StatusCode::NOT_FOUND,
                            axum::Json(json!({"error": "not found"})),
                        )
                            .into_response();
                    }
                    Existing::Foreign => "foreign",
                    Existing::Ours => "v1",
                };
                let mut rrset = json!({
                    "name": NAME, "type": rtype, "ttl": 300, "meta": {},
                    "resource_records": [{"id": 1, "content": [value], "enabled": true}]
                });
                rrset[F::SELECTION] = json!([]);
                ok(rrset)
            }
            _ => errors(e),
        }
    })
}

fn echo_client<F: Family>(echo: &EchoServer, ctx: &Context) -> F::Client {
    F::client(echo.url("/dns"), CANARY_TOKEN, ctx)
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

impl Op {
    /// The method and path pattern of the request that is the echo.
    fn request(self) -> (&'static str, &'static str) {
        match self {
            Op::Add | Op::Set => ("POST", ANY_RRSET),
            Op::Remove | Op::Delete => ("DELETE", ANY_RRSET),
            Op::List => ("GET", RRSETS),
        }
    }
}

/// `check` and the operation against an echo that quotes every request back: no canary in any
/// error, `ZoneCheck::detail` or `Debug`, and the operation's error shows the redaction.
async fn echo_round(label: &str, client: &(impl Provider + std::fmt::Debug), op: Op) {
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

/// `check` and every kind of request against an echo, for every dialect: the probe, the zone
/// read, the rrset read, the listing, the create (and the read that follows a refused create),
/// the replacement and the delete. Reads are not given a 5xx: the transport repeats them, which
/// would add seconds per dialect without coverage.
pub async fn secret_echo<F: Family>() {
    // One server and one context for every case: each case reconfigures the server, and every
    // client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    for dialect in dialects() {
        // The probe, and every request after it, is the echo.
        for status in [400, 401, 403] {
            let label = format!("{} {:?} {status} probe", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status).render_under(
                "/dns",
                answering::<F>(dialect.render.clone(), Existing::Nothing, Answered::Nothing),
            ));
            let client = echo_client::<F>(&echo, &ctx);
            echo_round(&label, &client, Op::Add).await;
            assert!(
                echo.log().count(Some("GET"), ZONES) > 0,
                "{label}: the probe did not reach the echo"
            );
        }
        // The probe is answered; the zone read is the echo.
        for status in [400, 401, 403, 422] {
            let label = format!("{} {:?} {status} zone", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status).render_under(
                "/dns",
                answering::<F>(dialect.render.clone(), Existing::Nothing, Answered::Probe),
            ));
            let client = echo_client::<F>(&echo, &ctx);
            let e = client.check(&[zone()]).await.unwrap_err();
            let text = format!("{e} | {e:?} | {client:?}");
            assert!(text.contains(REDACTED), "{label}: {text}");
            assert_clean(&label, &text, &[CANARY_TOKEN]);
            assert_eq!(echo.log().count(Some("GET"), ZONE), 1, "{label}");
        }
        // The reads are answered; the request of the operation is the echo.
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
                    "/dns",
                    answering::<F>(dialect.render.clone(), existing, Answered::Reads),
                ));
                let client = echo_client::<F>(&echo, &ctx);
                echo_round(&label, &client, op).await;
                let (method, path) = match (op, existing) {
                    (Op::Add | Op::Set, Existing::Foreign) => ("PUT", ANY_RRSET),
                    _ => op.request(),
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
pub async fn no_secret_in_logs<F: Family>() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.tokens = vec![CANARY_TOKEN.into()];
    let mock = F::start(seed).await;
    let client = client_with::<F>(&mock, CANARY_TOKEN, &context());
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

    mock.faults().push(Fault::on("PUT", TXT_RRSET).status(500));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    let wrong = client_with::<F>(&mock, CANARY_KEY, &context());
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
            &format!("{} logs and errors", F::ID),
            text,
            &[CANARY_TOKEN, CANARY_KEY],
        );
    }
}

/// The token travels in `Authorization: APIKey <token>`, and only there: never in a path or a
/// query.
pub async fn token_is_sent_as_apikey<F: Family>() {
    let (mock, client) = setup::<F>().await;
    client.check(&[zone()]).await.unwrap();
    add(&client, "v1").await.unwrap();
    let entries = mock.log().entries();
    assert!(!entries.is_empty());
    for entry in entries {
        assert_eq!(
            entry.header("authorization"),
            Some("APIKey test-only-token"),
            "{entry:?}"
        );
        assert!(!entry.path.contains(TOKEN));
        assert!(!entry.query.as_deref().unwrap_or("").contains(TOKEN));
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request, by every mutating operation: another
/// zone, a name that merely ends with the zone's text, the zone's text inside another name, and
/// a sibling zone.
pub async fn name_outside_zone_sends_nothing<F: Family>() {
    let (mock, client) = setup::<F>().await;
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

/// A value the client does not write and a TTL outside the range are refused before any
/// request. At EdgeCenter that is any value that is not plain; at Gcore an empty value, one with
/// a NUL octet and one that is not UTF-8.
pub async fn invalid_input_sends_nothing<F: Family>() {
    let (mock, client) = setup::<F>().await;
    let refused: Vec<Txt> = if F::TXT_ESCAPED {
        // Not UTF-8, and more than 4000 characters (observed on 2026-12-07: the API refuses it).
        vec![
            Txt::new(vec![b'x', 0xff]).unwrap(),
            Txt::new("z".repeat(4001)).unwrap(),
        ]
    } else {
        ["two words", "quo\"te", "back\\slash", "caf\u{e9}"]
            .into_iter()
            .map(txt)
            .collect()
    };
    for value in &refused {
        let e = client
            .add_txt_value(&zone(), &name(), value, None)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value:?}: {e:?}");
        let e = client
            .remove_txt_value(&zone(), &name(), value)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value:?}: {e:?}");
    }
    for ttl in [Some(RrsetTtl::ProviderDefault), RrsetTtl::from_secs(0).ok()] {
        let e = client
            .add_txt_value(&zone(), &name(), &txt("v1"), ttl)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{ttl:?}: {e:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

/// `Created`, `Appended` for a second value (the apex and the wildcard of one certificate share
/// a name), then `AlreadyPresent` without a write.
pub async fn add_is_idempotent<F: Family>() {
    let (mock, client) = setup::<F>().await;
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    let before = writes::<F>(&mock);
    assert_eq!(
        add(&client, "BBB").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(writes::<F>(&mock), before);
    assert_eq!(F::control(&mock).txt_values(NAME), ["AAA", "BBB"]);
}

/// Removing an absent value next to foreign ones writes nothing; adding and removing our value
/// leaves the foreign records (a disabled one, one with metadata, one in a form the client
/// does not read) and the TTL as they were. A single foreign value is never a reason to delete
/// the rrset.
pub async fn never_removes_foreign_value<F: Family>() {
    let (mock, client) = setup::<F>().await;
    let control = F::control(&mock);
    control.insert_rrset(
        "example.org",
        NAME,
        "TXT",
        600,
        &[
            txt_content("foreign"),
            txt_content("foreign-disabled"),
            json!(["two", "strings"]),
        ],
    );
    control.set_enabled(NAME, "TXT", &txt_content("foreign-disabled"), false);
    control.edit_rrset(NAME, "TXT", |rrset| {
        rrset.records[0].meta = Some(serde_json::Map::from_iter([(
            "notes".to_owned(),
            json!("set by hand"),
        )]));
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
    assert_eq!(writes::<F>(&mock), 0);
    assert_eq!(
        client
            .add_txt_value(&zone(), &name(), &ours, None)
            .await
            .unwrap(),
        AddOutcome::Appended
    );
    let during = control.rrset(NAME, "TXT").unwrap();
    assert_eq!(during.ttl, 600);
    assert_eq!(
        control.txt_values(NAME),
        [
            "foreign",
            "foreign-disabled",
            "[\"two\",\"strings\"]",
            "ours"
        ]
    );
    let put = mock.log().matching(Some("PUT"), TXT_RRSET).pop().unwrap();
    let body = put.body_json().unwrap();
    assert_eq!(body["ttl"], 600);
    assert_eq!(body["resource_records"][0]["meta"]["notes"], "set by hand");
    assert_eq!(body["resource_records"][1]["enabled"], false);
    assert_eq!(
        client
            .remove_txt_value(&zone(), &name(), &ours)
            .await
            .unwrap(),
        RemoveOutcome::Removed
    );
    let after = control.rrset(NAME, "TXT").unwrap();
    let strip = |records: &[Record]| -> Vec<String> {
        records
            .iter()
            .map(|r| {
                // The mock answers a record without metadata with `{}`, which travels back.
                let meta = r.meta.clone().filter(|m| !m.is_empty());
                format!("{:?} {} {meta:?}", r.content, r.enabled)
            })
            .collect()
    };
    assert_eq!(strip(&after.records), strip(&original.records));
    assert_eq!(after.ttl, original.ttl);

    // A single foreign value: nothing is deleted.
    let other = "_acme-challenge.www.example.org";
    control.insert_rrset("example.org", other, "TXT", 60, &[txt_content("foreign")]);
    let before = writes::<F>(&mock);
    assert_eq!(
        client
            .remove_txt_value(&zone(), &dn(other), &ours)
            .await
            .unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes::<F>(&mock), before);
    assert_eq!(control.txt_values(other), ["foreign"]);
}

pub async fn remove_last_value_deletes_rrset<F: Family>() {
    let (mock, client) = setup::<F>().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(F::control(&mock).rrsets().is_empty());
    assert_eq!(mock.log().count(Some("DELETE"), TXT_RRSET), 1);
    assert_eq!(mock.log().count(Some("PUT"), TXT_RRSET), 0);
}

pub async fn remove_is_idempotent<F: Family>() {
    let (mock, client) = setup::<F>().await;
    // No rrset at all.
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
    let before = writes::<F>(&mock);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes::<F>(&mock), before);
    assert_eq!(
        remove(&client, "BBB").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(
        remove(&client, "BBB").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert!(F::control(&mock).rrsets().is_empty());
}

/// Two clients sharing a `Context` add to one name at once, the first create delayed: both
/// values end up in the rrset. Without the name lock both would read "no rrset" and the second
/// create would be refused.
pub async fn concurrent_adds_are_serialized<F: Family>() {
    let mock = F::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with::<F>(&mock, TOKEN, &ctx);
    let b = client_with::<F>(&mock, TOKEN, &ctx);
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
    let mut values = F::control(&mock).txt_values(NAME);
    values.sort();
    assert_eq!(values, ["AAA", "BBB"]);
}

/// Every write is sent once: a 502, a 429 and a 401 on the create, the replacement and the
/// delete are the operation's error, with exactly one such request each; the repeat starts with
/// a read and converges. A repeated delete could remove a value another writer added after the
/// read.
pub async fn writes_are_sent_once<F: Family>() {
    let (mock, client) = setup::<F>().await;
    for (method, op) in [("POST", "add"), ("PUT", "add"), ("DELETE", "remove")] {
        if method == "PUT" {
            add(&client, "AAA").await.unwrap();
        }
        let mut sent = mock.log().count(Some(method), TXT_RRSET);
        for (fault, kind) in [
            (
                Fault::on(method, TXT_RRSET).status(502),
                ErrorKind::Transient,
            ),
            (
                Fault::on(method, TXT_RRSET).rate_limited("1"),
                ErrorKind::RateLimited,
            ),
            (Fault::on(method, TXT_RRSET).status(401), ErrorKind::Auth),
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
            assert_eq!(mock.log().count(Some(method), TXT_RRSET), sent, "{method}");
        }
    }
    assert_eq!(F::control(&mock).txt_values(NAME), ["AAA"]);

    // The delete is answered 502 and not applied; meanwhile another writer adds a value. The
    // repeat reads the new state and removes only our value.
    let hook = F::control(&mock).clone();
    mock.faults().push(
        Fault::on("DELETE", TXT_RRSET)
            .run(move || {
                hook.edit_rrset(NAME, "TXT", |rrset| {
                    let mut extra = rrset.records[0].clone();
                    extra.content = vec![json!("foreign")];
                    rrset.records.push(extra);
                });
            })
            .status(502),
    );
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(F::control(&mock).txt_values(NAME), ["AAA", "foreign"]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(F::control(&mock).txt_values(NAME), ["foreign"]);

    // The record level: a create, a replacement and a delete are each sent once for a 502, a
    // 429 and a 401, and each failed write leaves the rrset as it was.
    let set = |texts: &[&str]| rrset(REC, RecordType::A, None, texts);
    let a_rrset = "/dns/v2/zones/*/*/A";
    for status in [502, 429, 401] {
        let control = F::control(&mock);
        control.delete_rrset(REC, "A");
        let expected = match status {
            429 => ErrorKind::RateLimited,
            401 => ErrorKind::Auth,
            _ => ErrorKind::Transient,
        };
        let inject = |method: &str| {
            if status == 429 {
                mock.faults()
                    .push(Fault::on(method, a_rrset).rate_limited("1"));
            } else {
                mock.faults()
                    .push(Fault::on(method, a_rrset).status(status));
            }
        };
        let posts = mock.log().count(Some("POST"), a_rrset);
        inject("POST");
        let e = client
            .set_rrset(&zone(), &set(&["192.0.2.1"]), Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), expected, "{status}: {e:?}");
        assert_eq!(mock.log().count(Some("POST"), a_rrset), posts + 1);
        assert!(control.rrset(REC, "A").is_none());
        client
            .set_rrset(&zone(), &set(&["192.0.2.1"]), Expect::Absent)
            .await
            .unwrap();

        let puts = mock.log().count(Some("PUT"), a_rrset);
        inject("PUT");
        let e = client
            .set_rrset(&zone(), &set(&["192.0.2.2"]), Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), expected, "{status}: {e:?}");
        assert_eq!(mock.log().count(Some("PUT"), a_rrset), puts + 1);
        assert_eq!(stored::<F>(&mock, REC, "A"), [json!(["192.0.2.1"])]);

        let deletes = mock.log().count(Some("DELETE"), a_rrset);
        inject("DELETE");
        let e = client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), expected, "{status}: {e:?}");
        assert_eq!(mock.log().count(Some("DELETE"), a_rrset), deletes + 1);
        assert_eq!(stored::<F>(&mock, REC, "A"), [json!(["192.0.2.1"])]);
    }
}

/// A delete answered 404 is a success only when a new read finds no rrset: removed meanwhile by
/// someone else, the rrset is gone; created again meanwhile, its value is still published, and
/// the answer is a retryable `Conflict`.
pub async fn delete_not_found_reads_again<F: Family>() {
    let (mock, client) = setup::<F>().await;
    let control = F::control(&mock);
    add(&client, "AAA").await.unwrap();
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("DELETE", TXT_RRSET).run(move || hook.delete_rrset(NAME, "TXT")));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.rrsets().is_empty());

    add(&client, "AAA").await.unwrap();
    let hook = control.clone();
    mock.faults().push(
        Fault::on("DELETE", TXT_RRSET)
            .run(move || {
                hook.delete_rrset(NAME, "TXT");
                hook.insert_rrset("example.org", NAME, "TXT", 300, &[json!(["AAA"])]);
            })
            .respond(404, r#"{"error":"rrset not found"}"#),
    );
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(control.txt_values(NAME), ["AAA"]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.rrsets().is_empty());
}

/// `Expect::Absent` on an existing set and `Expect::Matches` on a changed one are
/// `PreconditionFailed` and write nothing; `Expect::Absent` on a delete is `InvalidInput`.
pub async fn failed_expectation_is_precondition_failed<F: Family>() {
    let (mock, client) = setup::<F>().await;
    let control = F::control(&mock);
    control.insert_rrset("example.org", REC, "A", 600, &[json!(["192.0.2.1"])]);
    let current = rrset(REC, RecordType::A, Some(600), &["192.0.2.1"]);
    let stale = rrset(REC, RecordType::A, Some(600), &["192.0.2.9"]);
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
    // A TTL in the expectation is compared too.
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
    // An expectation of a set that is not there.
    control.delete_rrset(REC, "A");
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Matches(&current))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    control.insert_rrset("example.org", REC, "A", 600, &[json!(["192.0.2.1"])]);
    assert_eq!(writes::<F>(&mock), 0);
    assert_eq!(stored::<F>(&mock, REC, "A"), [json!(["192.0.2.1"])]);
    // The expectation that holds goes through.
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&current))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
}

/// The listing holds every rrset of the zone, the provider's SOA and apex NS included, values
/// canonical where the content has the documented form; what the model cannot hold is skipped:
/// a dynamic rrset (pickers, metadata), an unknown type, a name the crate cannot hold, two
/// records of a singleton type. Disabled records are left out. One `WARN` event names the
/// number of skipped sets.
pub async fn listing_reports_skipped_sets<F: Family>() {
    let (capture, _guard) = LogCapture::install();
    let (mock, client) = setup::<F>().await;
    let control = F::control(&mock);
    control.insert_rrset(
        "example.org",
        "example.org",
        "SOA",
        3600,
        &[json!([
            "ns1.example.net",
            "hostmaster.example.org",
            1,
            7200,
            3600,
            1_209_600,
            300
        ])],
    );
    control.insert_rrset(
        "example.org",
        "example.org",
        "NS",
        3600,
        &[json!(["ns1.example.net"]), json!(["ns2.example.net"])],
    );
    control.insert_rrset(
        "example.org",
        REC,
        "A",
        300,
        &[
            json!(["192.0.2.1"]),
            json!(["192.0.2.2"]),
            json!(["192.0.2.3"]),
        ],
    );
    control.set_enabled(REC, "A", &json!(["192.0.2.3"]), false);
    control.insert_rrset("example.org", REC, "TXT", 600, &[json!(["v=spf1 -all"])]);
    control.insert_rrset(
        "example.org",
        "example.org",
        "MX",
        600,
        &[json!([10, "mail.example.org"])],
    );
    control.insert_rrset(
        "example.org",
        "odd.example.org",
        "A",
        600,
        &[json!(["not-an-address"])],
    );
    control.insert_rrset(
        "example.org",
        "w.example.org",
        "WIZARD",
        600,
        &[json!(["magic"])],
    );
    let long_label = format!("{}.example.org", "x".repeat(64));
    control.insert_rrset(
        "example.org",
        &long_label,
        "A",
        600,
        &[json!(["192.0.2.1"])],
    );
    control.insert_rrset(
        "example.org",
        "c.example.org",
        "CNAME",
        600,
        &[json!(["a.example.net"]), json!(["b.example.net"])],
    );
    control.insert_rrset(
        "example.org",
        "geo.example.org",
        "A",
        600,
        &[json!(["192.0.2.5"]), json!(["192.0.2.6"])],
    );
    control.edit_rrset("geo.example.org", "A", |rrset| {
        rrset.selection = vec![json!({"type": "geodns", "strict": true})];
    });
    control.insert_rrset(
        "example.org",
        "cdn.example.org",
        "CNAME",
        600,
        &[json!(["x.example.net"])],
    );
    control.edit_rrset("cdn.example.org", "CNAME", |rrset| {
        rrset.meta.insert("geodns_link".to_owned(), json!("link-1"));
    });
    control.insert_rrset(
        "example.org",
        "fs.example.org",
        "A",
        600,
        &[json!(["192.0.2.8"])],
    );
    control.edit_rrset("fs.example.org", "A", |rrset| rrset.filter_set_id = Some(3));
    // A type outside the record-level types is listed all the same (design section 3.4).
    control.insert_rrset(
        "example.org",
        "d.example.org",
        "DNAME",
        600,
        &[json!(["other.example.net"])],
    );
    // Another zone's rrset is not part of the listing.
    control.insert_zone("example.com");
    control.insert_rrset(
        "example.com",
        "other.example.com",
        "A",
        600,
        &[json!(["192.0.2.7"])],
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
            ("d.example.org.".to_owned(), RecordType::DNAME),
            ("example.org.".to_owned(), RecordType::NS),
            ("example.org.".to_owned(), RecordType::SOA),
            ("example.org.".to_owned(), RecordType::MX),
            ("odd.example.org.".to_owned(), RecordType::A),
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
        &rrset(REC, RecordType::A, Some(300), &["192.0.2.1", "192.0.2.2"])
    );
    assert_eq!(
        find(REC, RecordType::TXT),
        &rrset(REC, RecordType::TXT, Some(600), &["\"v=spf1 -all\""])
    );
    assert_eq!(
        find("example.org", RecordType::NS),
        &rrset(
            "example.org",
            RecordType::NS,
            Some(3600),
            &["ns1.example.net.", "ns2.example.net."]
        )
    );
    assert_eq!(
        find("example.org", RecordType::MX),
        &rrset(
            "example.org",
            RecordType::MX,
            Some(600),
            &["10 mail.example.org."]
        )
    );
    let odd = find("odd.example.org", RecordType::A);
    assert!(!odd.records()[0].is_canonical());
    assert_eq!(odd.records()[0].as_str(), "[\"not-an-address\"]");
    // One element per field, as the specs' rule says: read like any other type.
    assert_eq!(
        find("example.org", RecordType::SOA).records()[0],
        rd(
            RecordType::SOA,
            "ns1.example.net. hostmaster.example.org. 1 7200 3600 1209600 300"
        )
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
                "cdn.example.org.".to_owned(),
                "CNAME".to_owned(),
                SkipReason::NotPlainRecords
            ),
            (
                "example.org.".to_owned(),
                "A".to_owned(),
                SkipReason::UnsupportedName
            ),
            (
                "fs.example.org.".to_owned(),
                "A".to_owned(),
                SkipReason::NotPlainRecords
            ),
            (
                "geo.example.org.".to_owned(),
                "A".to_owned(),
                SkipReason::NotPlainRecords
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
    assert_eq!(warnings[0].field("skipped"), Some("6"));
    assert_eq!(warnings[0].field("provider"), Some(F::ID.as_str()));
    assert_eq!(
        find("d.example.org", RecordType::DNAME),
        &rrset(
            "d.example.org",
            RecordType::DNAME,
            Some(600),
            &["other.example.net."]
        )
    );
    // One page, then the empty page that ends the listing.
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 2);
}

// ---- TXT values --------------------------------------------------------------------------------

/// The first value creates the rrset with `POST`: the full name without the trailing dot in the
/// path, the configured TTL, the value as the one string of `content`, the record enabled.
/// Later values replace the rrset with `PUT`, carrying every record and the TTL as read.
pub async fn request_shapes<F: Family>() {
    let (mock, client) = setup::<F>().await;
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    let create = mock.log().matching(Some("POST"), TXT_RRSET).pop().unwrap();
    assert_eq!(
        create.path,
        "/dns/v2/zones/example.org/_acme-challenge.example.org/TXT"
    );
    assert_eq!(
        create.body_json().unwrap(),
        json!({"ttl": 300, "resource_records": [{"content": ["AAA"], "enabled": true}]})
    );
    F::control(&mock).edit_rrset(NAME, "TXT", |rrset| rrset.ttl = 120);
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    let put = mock.log().matching(Some("PUT"), TXT_RRSET).pop().unwrap();
    assert_eq!(
        put.body_json().unwrap(),
        json!({"ttl": 120, "resource_records": [
            {"content": ["AAA"], "enabled": true, "meta": {}},
            {"content": ["BBB"], "enabled": true}
        ]})
    );
    // The TTL of a new rrset: the caller's, else the setting.
    client
        .add_txt_value(
            &zone(),
            &dn("_acme-challenge.www.example.org"),
            &txt("CCC"),
            Some(RrsetTtl::from_secs(60).unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(
        F::control(&mock)
            .rrset("_acme-challenge.www.example.org", "TXT")
            .unwrap()
            .ttl,
        60
    );
    // A wildcard and an internationalized name travel as A-labels, `*` percent-encoded.
    let idn = dn("_acme-challenge.пример.example.org");
    client
        .add_txt_value(&zone(), &idn, &txt("DDD"), None)
        .await
        .unwrap();
    let last = mock.log().matching(Some("POST"), TXT_RRSET).pop().unwrap();
    assert_eq!(
        last.path,
        "/dns/v2/zones/example.org/_acme-challenge.xn--e1afmkfd.example.org/TXT"
    );
    let wildcard = rrset("*.example.org", RecordType::A, None, &["192.0.2.1"]);
    client
        .set_rrset(&zone(), &wildcard, Expect::Any)
        .await
        .unwrap();
    let last = mock
        .log()
        .matching(Some("POST"), "/dns/v2/zones/*/*/A")
        .pop()
        .unwrap();
    assert_eq!(last.path, "/dns/v2/zones/example.org/%2A.example.org/A");
    assert_eq!(
        F::control(&mock).rrset("*.example.org", "A").unwrap().name,
        "*.example.org"
    );
}

/// A value being added that a disabled record holds is enabled instead of duplicated; a removal
/// leaves a disabled record with the value in place.
pub async fn add_enables_disabled_same_value<F: Family>() {
    let (mock, client) = setup::<F>().await;
    let control = F::control(&mock);
    control.insert_rrset(
        "example.org",
        NAME,
        "TXT",
        300,
        &[txt_content("AAA"), txt_content("other")],
    );
    control.set_enabled(NAME, "TXT", &txt_content("AAA"), false);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);
    assert_eq!(
        control.contents(NAME, "TXT"),
        [(txt_content("AAA"), true), (txt_content("other"), true)]
    );
    control.set_enabled(NAME, "TXT", &txt_content("AAA"), false);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(
        control.contents(NAME, "TXT"),
        [(txt_content("AAA"), false), (txt_content("other"), true)]
    );
}

/// A dynamic rrset (pickers or filters, rrset metadata, or a non-zero `filter_set_id`, the last
/// an assumption of the client) is never read or written as an rrset: the TXT value operations
/// and the record level fail with `Rejected` after the read and write nothing. A zero
/// `filter_set_id` is a plain rrset.
pub async fn dynamic_rrsets_are_not_written<F: Family>() {
    let (mock, client) = setup::<F>().await;
    let control = F::control(&mock);
    control.insert_rrset("example.org", NAME, "TXT", 300, &[txt_content("foreign")]);
    control.edit_rrset(NAME, "TXT", |rrset| {
        rrset.selection = vec![json!({"type": "weighted_shuffle"})];
    });
    for e in [
        add(&client, "AAA").await.unwrap_err(),
        remove(&client, "foreign").await.unwrap_err(),
        client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap_err(),
        client
            .set_rrset(
                &zone(),
                &rrset(NAME, RecordType::TXT, None, &["\"x\""]),
                Expect::Any,
            )
            .await
            .unwrap_err(),
        client
            .delete_rrset(&zone(), &name(), RecordType::TXT, Expect::Any)
            .await
            .unwrap_err(),
    ] {
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    }
    control.edit_rrset(NAME, "TXT", |rrset| {
        rrset.selection.clear();
        rrset
            .meta
            .insert("failover".to_owned(), json!({"protocol": "ICMP"}));
    });
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    control.edit_rrset(NAME, "TXT", |rrset| {
        rrset.meta.clear();
        rrset.filter_set_id = Some(7);
    });
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    let e = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(writes::<F>(&mock), 0);
    control.edit_rrset(NAME, "TXT", |rrset| rrset.filter_set_id = Some(0));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);
}

/// TXT content in another form than one string is never a value of ours.
pub async fn txt_dialect<F: Family>() {
    let (mock, client) = setup::<F>().await;
    let control = F::control(&mock);
    control.insert_rrset(
        "example.org",
        NAME,
        "TXT",
        300,
        &[json!(["AAA", "BBB"]), json!([42])],
    );
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(add(&client, "AAABBB").await.unwrap(), AddOutcome::Appended);
    assert_eq!(
        stored::<F>(&mock, NAME, "TXT"),
        [json!(["AAA", "BBB"]), json!([42]), json!(["AAABBB"])]
    );
    // The record level reads the same records: the foreign forms are non-canonical data.
    let set = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    let canonical: Vec<bool> = set.records().iter().map(RecordData::is_canonical).collect();
    assert_eq!(canonical.iter().filter(|c| **c).count(), 1);
    assert!(set.records().contains(&txt("AAABBB").to_data().unwrap()));
}

/// A create that meets an rrset another writer created after the read is a retryable
/// `Conflict`: neither provider documents what such a create is answered with (the mock answers
/// `409` for both: observed at Gcore on 2026-12-06, listed by EdgeCenter's spec without a
/// meaning), so after any refused create the client reads again, and
/// only an rrset found there makes the refusal a `Conflict`. A refusal with nothing there
/// afterwards, `409` included, is the provider's refusal with its message.
pub async fn create_race_is_conflict<F: Family>() {
    let (mock, client) = setup::<F>().await;
    let hook = F::control(&mock).clone();
    mock.faults()
        .push(Fault::on("POST", TXT_RRSET).pass().run(move || {
            hook.insert_rrset("example.org", NAME, "TXT", 300, &[json!(["foreign"])]);
        }));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    let refused: Vec<Option<u16>> = mock
        .log()
        .entries()
        .iter()
        .filter(|entry| entry.method == Method::POST)
        .map(|entry| entry.status)
        .collect();
    assert_eq!(refused, [Some(409)]);
    assert_eq!(F::control(&mock).txt_values(NAME), ["foreign"]);
    // The read of the operation, and the read after the refused create.
    assert_eq!(mock.log().count(Some("GET"), TXT_RRSET), 2);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);
    assert_eq!(F::control(&mock).txt_values(NAME), ["foreign", "AAA"]);

    let a_rrset = "/dns/v2/zones/*/*/A";
    for status in [400, 409] {
        mock.log().clear();
        mock.faults().push(
            Fault::on("POST", a_rrset).respond(status, r#"{"error":"the request is not valid"}"#),
        );
        let e = client
            .set_rrset(
                &zone(),
                &rrset(REC, RecordType::A, None, &["192.0.2.1"]),
                Expect::Any,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(e, Error::Rejected { status: Some(s), .. } if s == status),
            "{e:?}"
        );
        assert!(e.to_string().contains("the request is not valid"), "{e}");
        assert_eq!(mock.log().count(Some("GET"), a_rrset), 2, "{status}");
        assert!(F::control(&mock).rrset(REC, "A").is_none());
    }
}

/// A value operation whose write ends in an error with `maybe_applied` (a `500`) is settled by a
/// new read: an add is done when the value is there, a removal when the value is gone, and
/// otherwise the error stands. Observed against the live API of Gcore on 2026-12-07
/// (`live_gcore_assumptions`): one of two simultaneous creates of one TXT rrset was answered
/// `500`, and the rrset held the value. The mock answers `500` here, after applying the write in
/// the first case of each pair (the hook) and without applying it in the second.
pub async fn unknown_write_outcome_is_settled_by_a_read<F: Family>() {
    let (mock, client) = setup::<F>().await;
    let control = F::control(&mock).clone();
    // A create answered 500 that was applied, then one that was not.
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("POST", TXT_RRSET).status(500).run(move || {
            hook.insert_rrset("example.org", NAME, "TXT", 300, &[txt_content("AAA")]);
        }));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    control.delete_rrset(NAME, "TXT");
    mock.faults().push(Fault::on("POST", TXT_RRSET).status(500));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert!(control.rrset(NAME, "TXT").is_none());

    // A replacement that adds a value, answered 500, applied and not.
    control.insert_rrset("example.org", NAME, "TXT", 300, &[txt_content("AAA")]);
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("PUT", TXT_RRSET).status(500).run(move || {
            hook.edit_rrset(NAME, "TXT", |rrset| {
                rrset.records.push(Record {
                    id: 999,
                    content: vec![json!("BBB")],
                    enabled: true,
                    meta: None,
                });
            });
        }));
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    mock.faults().push(Fault::on("PUT", TXT_RRSET).status(500));
    let e = add(&client, "CCC").await.unwrap_err();
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(control.txt_values(NAME), ["AAA", "BBB"]);

    // A removal by replacement, answered 500, applied and not.
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("PUT", TXT_RRSET).status(500).run(move || {
            hook.edit_rrset(NAME, "TXT", |rrset| {
                rrset.records.retain(|r| r.content != [json!("AAA")]);
            });
        }));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.txt_values(NAME), ["BBB"]);
    control.delete_rrset(NAME, "TXT");
    control.insert_rrset(
        "example.org",
        NAME,
        "TXT",
        300,
        &[txt_content("AAA"), txt_content("BBB")],
    );
    mock.faults().push(Fault::on("PUT", TXT_RRSET).status(500));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert!(e.maybe_applied(), "{e:?}");

    // The removal of the last value deletes the rrset: answered 500, applied and not.
    control.delete_rrset(NAME, "TXT");
    control.insert_rrset("example.org", NAME, "TXT", 300, &[txt_content("BBB")]);
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("DELETE", TXT_RRSET).status(500).run(move || {
            hook.delete_rrset(NAME, "TXT");
        }));
    assert_eq!(
        remove(&client, "BBB").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    control.insert_rrset("example.org", NAME, "TXT", 300, &[txt_content("BBB")]);
    mock.faults()
        .push(Fault::on("DELETE", TXT_RRSET).status(500));
    let e = remove(&client, "BBB").await.unwrap_err();
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(control.txt_values(NAME), ["BBB"]);
}

/// A replacement answered 404 means the rrset went away after the read: `Conflict`, nothing
/// written, and the repeat creates it.
///
/// At Gcore a `PUT` of a missing rrset creates it (observed on 2026-12-07, the probe `invented`):
/// the replacement then writes the set as read with the value added, and the value operation is
/// done; the other writer's delete is the change a `ReadThenWrite` client can lose.
pub async fn replacement_of_a_vanished_rrset_is_conflict<F: Family>() {
    let (mock, client) = setup::<F>().await;
    add(&client, "AAA").await.unwrap();
    let hook = F::control(&mock).clone();
    mock.faults()
        .push(Fault::on("PUT", TXT_RRSET).run(move || hook.delete_rrset(NAME, "TXT")));
    if F::GCORE_OBSERVED {
        assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
        assert_eq!(F::control(&mock).txt_values(NAME), ["AAA", "BBB"]);
        return;
    }
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(F::control(&mock).rrsets().is_empty());
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Created);
}

// ---- Zones -------------------------------------------------------------------------------------

/// `check` verifies the token with one page of the zone listing and looks every zone up: found,
/// missing, or disabled (found, with a remark).
pub async fn check_reports_zones<F: Family>() {
    let (mock, client) = setup::<F>().await;
    F::control(&mock).insert_zone("off.example.net");
    F::control(&mock).set_zone_enabled("off.example.net", false);
    let report = client
        .check(&[zone(), dn("missing.example.net"), dn("off.example.net")])
        .await
        .unwrap();
    assert!(report.credentials_verified);
    let found: Vec<bool> = report.zones.iter().map(|z| z.found).collect();
    assert_eq!(found, [true, false, true]);
    assert!(report.zones[0].detail.is_none());
    assert!(
        report.zones[2]
            .detail
            .as_ref()
            .unwrap()
            .as_str()
            .contains("disabled")
    );
    let probe = mock.log().matching(Some("GET"), ZONES);
    assert_eq!(probe.len(), 1);
    assert_eq!(probe[0].query.as_deref(), Some("limit=1"));
    assert_eq!(mock.log().count(Some("GET"), ZONE), 3);

    // No zone at all: the token is still verified.
    let report = client.check(&[]).await.unwrap();
    assert!(report.credentials_verified);

    let wrong = client_with::<F>(&mock, "wrong-token", &context());
    let e = wrong.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
}

/// Every zone, all pages, by offset; a listing that ends before its total is `Protocol`.
pub async fn list_zones_reads_every_page<F: Family>() {
    let (mock, client) = setup::<F>().await;
    for i in 0..4 {
        F::control(&mock).insert_zone(&format!("z{i}.example.net"));
    }
    F::control(&mock).set_page_size(2);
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
    let offsets: Vec<String> = mock
        .log()
        .matching(Some("GET"), ZONES)
        .iter()
        .map(|r| r.query.clone().unwrap_or_default())
        .collect();
    assert_eq!(offsets, ["offset=0", "offset=2", "offset=4"]);

    mock.faults().push(
        Fault::on("GET", ZONES)
            .skip(1)
            .respond(200, r#"{"zones":[],"total_amount":5}"#),
    );
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

/// The rrset listing reads every page; a listing that ends before its total is `Protocol`.
pub async fn listing_reads_every_page<F: Family>() {
    let (mock, client) = setup::<F>().await;
    for i in 0..5 {
        F::control(&mock).insert_rrset(
            "example.org",
            &format!("h{i}.example.org"),
            "A",
            300,
            &[json!(["192.0.2.1"])],
        );
    }
    F::control(&mock).set_page_size(2);
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets.len(), 5);
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 3);
    mock.faults().push(
        Fault::on("GET", RRSETS)
            .skip(1)
            .respond(200, r#"{"rrsets":null,"total_amount":5}"#),
    );
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

/// The listing ends correctly under every reading of the paging members the documentation
/// allows: a `total_amount` that counts the page only (the Gcore spec does not describe it) still
/// gives the whole listing, read until an empty page; a server that ignores `offset` and answers
/// the same page again is `Protocol`, not an endless loop; a listing that fits one page costs one
/// more request, for the empty page.
pub async fn listing_ends_under_every_paging_reading<F: Family>() {
    let (mock, client) = setup::<F>().await;
    let control = F::control(&mock);
    for i in 0..5 {
        control.insert_rrset(
            "example.org",
            &format!("h{i}.example.org"),
            "A",
            300,
            &[json!(["192.0.2.1"])],
        );
        control.insert_zone(&format!("z{i}.example.net"));
    }
    control.set_page_size(2);
    control.set_paging(Paging::PageCount);
    assert_eq!(client.list_rrsets(&zone()).await.unwrap().rrsets.len(), 5);
    assert_eq!(client.list_zones().await.unwrap().len(), 6);
    let offsets: Vec<String> = mock
        .log()
        .matching(Some("GET"), RRSETS)
        .iter()
        .map(|r| r.query.clone().unwrap_or_default())
        .collect();
    assert_eq!(offsets, ["offset=0", "offset=2", "offset=4", "offset=5"]);

    control.set_paging(Paging::IgnoreOffset);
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
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 2);
}

/// The answer to a read of one rrset may leave out `name` and `type`, which the path states
/// (the EdgeCenter spec marks no member of `OutputRRSet` required); a name or a type other than
/// the one asked for is `Protocol`. In a listing, where they are the only identification, an item
/// without them is `Protocol`.
pub async fn single_rrset_answer_may_omit_name_and_type<F: Family>() {
    let (mock, client) = setup::<F>().await;
    mock.faults().push(Fault::on("GET", TXT_RRSET).respond(
        200,
        r#"{"ttl":300,"resource_records":[{"content":["v1"]}]}"#,
    ));
    assert_eq!(
        add(&client, "v1").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    mock.faults().push(Fault::on("GET", TXT_RRSET).respond(
        200,
        r#"{"name":"_acme-challenge.example.org","ttl":300,"resource_records":[{"content":["v1"]}]}"#,
    ));
    assert_eq!(
        add(&client, "v1").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    for body in [
        r#"{"name":"other.example.org","ttl":300,"resource_records":[]}"#,
        r#"{"type":"A","ttl":300,"resource_records":[]}"#,
    ] {
        mock.faults()
            .push(Fault::on("GET", TXT_RRSET).respond(200, body));
        let e = add(&client, "v1").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
    }
    for body in [
        r#"{"rrsets":[{"type":"A","ttl":300,"resource_records":[]}],"total_amount":1}"#,
        r#"{"rrsets":[{"name":"a.example.org","ttl":300,"resource_records":[]}],"total_amount":1}"#,
    ] {
        mock.faults()
            .push(Fault::on("GET", RRSETS).respond(200, body));
        let e = client.list_rrsets(&zone()).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
    }
    assert_eq!(writes::<F>(&mock), 0);
}

/// A zone the API does not know is `ZoneNotFound` for reads and writes, after the rrset read
/// answered 404 and the zone read confirmed it; nothing is written.
pub async fn zone_not_found<F: Family>() {
    let (mock, client) = setup::<F>().await;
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
    assert_eq!(writes::<F>(&mock), 0);
}

// ---- Transport ---------------------------------------------------------------------------------

/// A throttled read is retried and succeeds. (A throttled write is reported, not repeated:
/// `writes_are_sent_once`.)
pub async fn rate_limit<F: Family>() {
    let (mock, client) = setup::<F>().await;
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).rate_limited("0"));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.log().count(Some("GET"), TXT_RRSET), 2);
}

/// A 5xx on a read is retried, then `Transient`.
pub async fn server_errors_are_retried_then_transient<F: Family>() {
    let (mock, client) = setup::<F>().await;
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).times(3).status(503));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), TXT_RRSET), 3);
    assert_eq!(writes::<F>(&mock), 0);
}

/// Refusals: a 400 with the error body is `Rejected` with its message, a 403 is `Forbidden`, an
/// answer of an rrset other than the one asked for is `Protocol`.
pub async fn refusals_are_classified<F: Family>() {
    let (mock, client) = setup::<F>().await;
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).respond(400, r#"{"error":"rrset name is not valid"}"#));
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
    assert!(e.to_string().contains("rrset name is not valid"), "{e}");
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).respond(403, r#"{"error":"no access"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    mock.faults().push(Fault::on("GET", TXT_RRSET).respond(
        200,
        r#"{"name":"other.example.org","type":"TXT","ttl":300,"resource_records":[]}"#,
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults()
        .push(Fault::on("GET", TXT_RRSET).respond(200, r#"{"name":"x","type":"TXT"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes::<F>(&mock), 0);
}

// ---- Configuration -----------------------------------------------------------------------------

pub async fn from_json_builds_the_client<F: Family>() {
    let (mock, _) = setup::<F>().await;
    let settings = json!({ "base_url": F::base_url(&mock) }).to_string();
    let client = AnyProvider::from_json(
        F::ID,
        &settings,
        &SecretString::from(format!(r#"{{"api_token":"{TOKEN}"}}"#)),
        &context(),
    )
    .unwrap();
    assert_eq!(client.id(), F::ID);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    // A minimal configuration: the credentials alone.
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = AnyProvider::from_json(
        F::ID,
        "{}",
        &SecretString::from(format!(r#"{{"api_token":"{TOKEN}"}}"#)),
        &ctx,
    )
    .unwrap();
    assert!(format!("{client:?}").contains(F::DEFAULT_URL));
}

/// Configuration errors name the key and never the value.
pub fn config_errors_name_no_value<F: Family>() {
    // Without `loopback_only`, so that the default endpoint is accepted.
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let canary = "canary-Value-9d1e";
    for (settings, credentials, key) in [
        (json!({"ttl": 0}), json!({"api_token": canary}), "ttl"),
        (
            json!({"ttl": "provider_default"}),
            json!({"api_token": canary}),
            "ttl",
        ),
        (
            json!({"base_url": format!("https://user:{canary}@example.net/dns")}),
            json!({"api_token": canary}),
            "base_url",
        ),
        (json!({}), json!({"api_token": "  "}), "api_token"),
        (json!({}), json!({"token": canary}), "api_token"),
        (json!({"zz": canary}), json!({"api_token": canary}), "line"),
    ] {
        let e = AnyProvider::from_json(
            F::ID,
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
    // A token with a character a header cannot carry is refused, without the token.
    let e = AnyProvider::from_json(
        F::ID,
        "{}",
        &SecretString::from(json!({ "api_token": format!("{canary}\nx") }).to_string()),
        &ctx,
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config);
    assert!(!format!("{e} | {e:?}").contains(canary));
}

// ---- Record level ------------------------------------------------------------------------------

/// Every record type of the capabilities is written in the documented content form, read back
/// canonical, and an identical repeat is `Unchanged` without a write; the TTL is the rrset's.
pub async fn record_round_trips<F: Family>() {
    let (mock, client) = setup::<F>().await;
    for (owner, rtype, texts, wire) in [
        (
            "a.example.org",
            RecordType::A,
            vec!["192.0.2.1", "192.0.2.2"],
            json!([["192.0.2.1"], ["192.0.2.2"]]),
        ),
        (
            "a.example.org",
            RecordType::AAAA,
            vec!["2001:db8::1"],
            json!([["2001:db8::1"]]),
        ),
        (
            "www.example.org",
            RecordType::CNAME,
            vec!["target.example.net."],
            json!([["target.example.net"]]),
        ),
        (
            "sub.example.org",
            RecordType::NS,
            vec!["ns1.example.net.", "ns2.example.net."],
            json!([["ns1.example.net"], ["ns2.example.net"]]),
        ),
        (
            "example.org",
            RecordType::MX,
            vec!["10 mx1.example.org.", "20 mx2.example.org."],
            json!([[10, "mx1.example.org"], [20, "mx2.example.org"]]),
        ),
        (
            "_sip._tcp.example.org",
            RecordType::SRV,
            vec!["10 20 5060 sip.example.org."],
            json!([[10, 20, 5060, "sip.example.org"]]),
        ),
        (
            "example.org",
            RecordType::CAA,
            vec![
                "0 issue \"letsencrypt.org\"",
                "128 iodef \"mailto:sec@example.org\"",
            ],
            json!([
                [0, "issue", "letsencrypt.org"],
                [128, "iodef", "mailto:sec@example.org"]
            ]),
        ),
        (
            "t.example.org",
            RecordType::TXT,
            vec!["\"v=spf1 include:example.net -all\""],
            json!([["v=spf1 include:example.net -all"]]),
        ),
    ] {
        let set = rrset(owner, rtype, Some(600), &texts);
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{owner} {rtype}"
        );
        let Value::Array(expected) = wire else {
            panic!("not an array")
        };
        assert_eq!(
            stored::<F>(&mock, owner, &rtype.to_string()),
            expected,
            "{owner} {rtype}"
        );
        let read = client
            .get_rrset(&zone(), &dn(owner), rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, set, "{owner} {rtype}");
        let before = writes::<F>(&mock);
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Matches(&read))
                .await
                .unwrap(),
            SetOutcome::Unchanged
        );
        assert_eq!(writes::<F>(&mock), before);
        // A new TTL alone is a replacement with every record kept.
        let longer = set
            .clone()
            .with_ttl(Some(RrsetTtl::from_secs(1200).unwrap()));
        assert_eq!(
            client
                .set_rrset(&zone(), &longer, Expect::Any)
                .await
                .unwrap(),
            SetOutcome::Replaced
        );
        assert_eq!(
            F::control(&mock)
                .rrset(owner, &rtype.to_string())
                .unwrap()
                .ttl,
            1200
        );
        // Without a TTL the existing one is kept.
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
            F::control(&mock)
                .rrset(owner, &rtype.to_string())
                .unwrap()
                .ttl,
            1200
        );
        assert_eq!(
            client
                .delete_rrset(&zone(), &dn(owner), rtype, Expect::Any)
                .await
                .unwrap(),
            DeleteOutcome::Deleted
        );
        assert!(F::control(&mock).rrset(owner, &rtype.to_string()).is_none());
        assert_eq!(
            client
                .delete_rrset(&zone(), &dn(owner), rtype, Expect::Any)
                .await
                .unwrap(),
            DeleteOutcome::NotPresent
        );
    }
}

/// Spellings another writer may store: names with a trailing dot, numbers as strings. Both read
/// as the same canonical value, and a set equal to them is `Unchanged`.
pub async fn reads_provider_spellings<F: Family>() {
    let (mock, client) = setup::<F>().await;
    F::control(&mock).insert_rrset(
        "example.org",
        "example.org",
        "MX",
        300,
        &[
            json!(["10", "mx1.example.org."]),
            json!([20, "mx2.example.org"]),
        ],
    );
    let wanted = rrset(
        "example.org",
        RecordType::MX,
        Some(300),
        &["10 mx1.example.org.", "20 mx2.example.org."],
    );
    let read = client
        .get_rrset(&zone(), &zone(), RecordType::MX)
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
    assert_eq!(writes::<F>(&mock), 0);
}

/// Values whose encoding no source establishes are not sent (`InvalidInput` after the read,
/// nothing written), unless the rrset holds them already, in which case they are written back as
/// read; non-canonical members are replaced, never matched.
pub async fn escapes_and_non_canonical_data<F: Family>() {
    let (mock, client) = setup::<F>().await;
    let txt_refused: &[&str] = if F::TXT_ESCAPED {
        &["\"\\255\""]
    } else {
        &["\"quo\\\"te\"", "\" padded\""]
    };
    let refused = txt_refused
        .iter()
        .map(|text| (RecordType::TXT, *text))
        .chain([
            (RecordType::CAA, "0 issue \"a\\\\b\""),
            (RecordType::MX, "0 ."),
        ]);
    for (rtype, text) in refused {
        let set = rrset(REC, rtype, None, &[text]);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{rtype} {text}: {e:?}");
    }
    assert_eq!(writes::<F>(&mock), 0);

    // A foreign record whose content the client cannot read is kept when a value is added.
    F::control(&mock).insert_rrset(
        "example.org",
        REC,
        "A",
        300,
        &[json!(["192.0.2.1"]), json!(["192.0.2.x"])],
    );
    let read = client
        .get_rrset(&zone(), &dn(REC), RecordType::A)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        read.records().iter().filter(|r| r.is_canonical()).count(),
        1
    );
    let wanted = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored::<F>(&mock, REC, "A"), [json!(["192.0.2.1"])]);
}

/// The provider's own rrsets: SOA is not writable and the apex NS set is refused, before any
/// request (at Gcore, which writes it, only under another expectation than `Matches`); types
/// outside the capabilities are `UnsupportedRecordType`, and nothing is sent.
pub async fn protected_sets_send_nothing<F: Family>() {
    let (mock, client) = setup::<F>().await;
    let soa = rrset(
        "example.org",
        RecordType::SOA,
        None,
        &["ns1.example.net. hostmaster.example.org. 1 7200 3600 1209600 300"],
    );
    let e = client
        .set_rrset(&zone(), &soa, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{e:?}");
    let apex_ns = rrset("example.org", RecordType::NS, None, &["ns1.example.net."]);
    let e = client
        .set_rrset(&zone(), &apex_ns, Expect::Any)
        .await
        .unwrap_err();
    if F::ID.meta().capabilities.apex_ns.is_writable() {
        // Gcore: written, under `Expect::Matches` only (design section 3.4).
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    } else {
        // Unsupported since 0.5 (design section 3.4), `InvalidInput` before.
        assert_eq!(
            e.unsupported_part(),
            Some(zonewright::OperationPart::ApexNs),
            "{e:?}"
        );
    }
    let e = client
        .delete_rrset(&zone(), &zone(), RecordType::NS, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    let unsupported: &[(RecordType, &str)] = if F::GCORE_OBSERVED {
        &[
            (RecordType::TLSA, "3 1 1 0a1b"),
            (RecordType::DNAME, "target.example.net."),
        ]
    } else {
        &[
            (RecordType::PTR, "host.example.net."),
            (RecordType::TLSA, "3 1 1 0a1b"),
            (RecordType::HTTPS, "1 . alpn=h2"),
            (RecordType::DNAME, "target.example.net."),
        ]
    };
    for &(rtype, text) in unsupported {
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

/// A TTL the account's plan refuses is the provider's refusal (`Rejected`), after the read and
/// with one write; the client's own range is refused before any request.
pub async fn record_ttl_bounds<F: Family>() {
    let (mock, client) = setup::<F>().await;
    F::control(&mock).set_min_ttl(60);
    let set = rrset(REC, RecordType::A, Some(30), &["192.0.2.1"]);
    let e = client
        .set_rrset(&zone(), &set, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(writes::<F>(&mock), 1);
    let zero = RrSet::new(
        dn(REC),
        RecordType::A,
        Some(RrsetTtl::from_secs(0).unwrap()),
        [rd(RecordType::A, "192.0.2.1")],
    )
    .unwrap();
    let e = client
        .set_rrset(&zone(), &zero, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes::<F>(&mock), 1);
}

/// Two `set_rrset` calls on one name from two clients sharing a `Context` do not interleave:
/// the second reads what the first wrote.
pub async fn concurrent_sets_are_serialized<F: Family>() {
    let mock = F::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with::<F>(&mock, TOKEN, &ctx);
    let b = client_with::<F>(&mock, TOKEN, &ctx);
    mock.faults()
        .push(Fault::on("POST", "/dns/v2/zones/*/*/A").delay(Duration::from_millis(300)));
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
    assert_eq!(stored::<F>(&mock, REC, "A"), [json!(["192.0.2.2"])]);
}

// ---- Gcore's TXT strings -----------------------------------------------------------------------

/// The values of the probes of 2026-12-07, with the string Gcore's client writes for each.
const GCORE_TXT_FORMS: &[(&str, &str)] = &[
    ("two words", "two words"),
    ("semi;colon k=v", "semi;colon k=v"),
    ("two  spaces", "two  spaces"),
    (" lead and trail ", " lead and trail "),
    ("a\"b", "a\\\"b"),
    ("back\\slash", "back\\\\slash"),
    ("caf\u{e9}", "caf\u{e9}"),
    ("tab\tend", "tab\\009end"),
    ("\"quoted words\"", "\\\"quoted words\\\""),
    (
        "\"part one\" \"part two\"",
        "\\\"part one\\\" \\\"part two\\\"",
    ),
    ("\"", "\\\""),
];

/// Gcore (`TxtForm::Escaped`): each observed form is written by the value operations and by
/// `set_rrset` as the escaped string, stored by the mock as Gcore stores it, read back as the
/// value, and removed again; a value of 300 octets is written as one string.
pub async fn gcore_txt_forms<F: Family>() {
    assert!(F::TXT_ESCAPED);
    let (mock, client) = setup::<F>().await;
    let long = "x".repeat(300);
    let forms: Vec<(&str, &str)> = GCORE_TXT_FORMS
        .iter()
        .copied()
        .chain([(long.as_str(), long.as_str())])
        .collect();
    for (value, string) in &forms {
        assert_eq!(add(&client, value).await.unwrap(), AddOutcome::Created);
        assert_eq!(
            stored::<F>(&mock, NAME, "TXT"),
            [json!([string])],
            "{value:?}"
        );
        assert_eq!(
            add(&client, value).await.unwrap(),
            AddOutcome::AlreadyPresent
        );
        let read = client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.records(), [txt(value).to_data().unwrap()], "{value:?}");
        assert_eq!(
            remove(&client, value).await.unwrap(),
            RemoveOutcome::RrsetDeleted,
            "{value:?}"
        );
    }
    // All of them in one rrset at the record level, and the same set again is `Unchanged`.
    let data: Vec<RecordData> = forms
        .iter()
        .map(|(value, _)| txt(value).to_data().unwrap())
        .collect();
    let set = RrSet::new(
        dn(REC),
        RecordType::TXT,
        Some(RrsetTtl::from_secs(300).unwrap()),
        data,
    )
    .unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let mut strings: Vec<Value> = stored::<F>(&mock, REC, "TXT");
    let mut wanted: Vec<Value> = forms.iter().map(|(_, string)| json!([string])).collect();
    strings.sort_by_key(Value::to_string);
    wanted.sort_by_key(Value::to_string);
    assert_eq!(strings, wanted);
    let read = client
        .get_rrset(&zone(), &dn(REC), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, set);
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
}

/// Gcore: strings another writer stored read as what Gcore's name servers serve for them
/// (observed on 2026-12-07); strings the observations do not settle are non-canonical data that
/// a value operation keeps and never matches.
pub async fn gcore_listed_strings_read_as_served<F: Family>() {
    assert!(F::TXT_ESCAPED);
    let (mock, client) = setup::<F>().await;
    let read_as = [
        ("a\\b", "ab"),
        ("\\065BC", "ABC"),
        ("caf\\195\\169", "caf\u{e9}"),
        ("x\\;y", "x;y"),
        ("a\"b", "a\"b"),
        // Observed on 2026-12-07 (the probe `txt2`).
        ("trail\\", "trail"),
        ("\\12", "12"),
        ("a\\1234", "a{4"),
        ("\"abc", "\"abc"),
        ("abc\"", "abc\""),
        ("tab\there", "tab\there"),
        ("a\\\u{e9}", "a\u{e9}"),
    ];
    let unsettled = ["\"still wrapped\"", "\\256", "raw\u{1}control"];
    let contents: Vec<Value> = read_as
        .iter()
        .map(|(listed, _)| json!([listed]))
        .chain(unsettled.iter().map(|listed| json!([listed])))
        .collect();
    F::control(&mock).insert_rrset("example.org", NAME, "TXT", 300, &contents);
    let read = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    for (_, value) in &read_as {
        assert!(
            read.records().contains(&txt(value).to_data().unwrap()),
            "{value:?}: {read:?}"
        );
    }
    assert_eq!(
        read.records().iter().filter(|r| !r.is_canonical()).count(),
        unsettled.len()
    );
    // The value served is the value: an add finds it, nothing is written.
    assert_eq!(
        add(&client, "ABC").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(writes::<F>(&mock), 0);
    // A remove takes exactly the record that serves it and keeps the unsettled ones.
    assert_eq!(remove(&client, "ab").await.unwrap(), RemoveOutcome::Removed);
    let left = stored::<F>(&mock, NAME, "TXT");
    assert_eq!(left.len(), contents.len() - 1);
    assert!(!left.contains(&json!(["a\\b"])));
    for listed in unsettled {
        assert!(left.contains(&json!([listed])), "{listed:?}");
        assert_eq!(
            remove(&client, listed).await.unwrap(),
            RemoveOutcome::NotPresent
        );
    }
}

// ---- SOA as the zone's settings (design section 3.10) -------------------------------------------

/// The fault pattern of the zone's own path (`GET` and `PUT /v2/zones/{name}`).
const ZONE_PATH: &str = "/dns/v2/zones/example.org";

/// Requests of the zone's settings the mock received: (reads, writes).
fn zone_requests<F: Family>(mock: &F::Mock) -> (usize, usize) {
    let log = mock.log();
    (
        log.count(Some("GET"), ZONE_PATH),
        log.count(Some("PUT"), ZONE_PATH),
    )
}

/// Sets the SOA of the standard seed's zone to known values: MNAME `ns1.example.net.`, serial 7,
/// refresh 5400, retry 3600, expire 1209600, minimum 600.
fn seed_soa<F: Family>(mock: &F::Mock) {
    F::control(mock).edit_soa("example.org", |soa| {
        soa.mname = "ns1.example.net.".into();
        soa.rname = "hostmaster.example.org.".into();
        soa.serial = 7;
        soa.refresh = 5400;
        soa.retry = 3600;
        soa.expire = 1_209_600;
        soa.minimum = 600;
    });
}

/// The fields `get_soa` reports for [`seed_soa`]: no RNAME and no TTL (the shared `soa.rs`).
fn seeded_fields() -> SoaFields {
    SoaFields {
        mname: Some(TargetName::parse("ns1.example.net.").unwrap()),
        rname: None,
        serial: Some(7),
        refresh: Some(5400),
        retry: Some(3600),
        expire: Some(1_209_600),
        minimum: Some(600),
        ttl: None,
    }
}

/// An update naming `field` alone, with a value other than the one read in `read`.
fn other_value(field: SoaField, read: &SoaFields, zone: &DomainName, tag: u64) -> SoaFields {
    let mut update = SoaFields::default();
    let plus = |n: Option<u32>| Some(n.unwrap_or(3600).wrapping_add(1));
    match field {
        SoaField::Mname => {
            update.mname = Some(zone.prepend(&format!("ns-zw-{tag:016x}")).unwrap().into());
        }
        SoaField::Serial => update.serial = plus(read.serial),
        SoaField::Refresh => update.refresh = plus(read.refresh),
        SoaField::Retry => update.retry = plus(read.retry),
        SoaField::Expire => update.expire = plus(read.expire),
        SoaField::Minimum => update.minimum = plus(read.minimum),
        SoaField::Rname | SoaField::Ttl => panic!("{field} is not offered"),
    }
    update
}

/// Whether every field `update` names has its value in `read`.
fn holds(read: &SoaFields, update: &SoaFields) -> bool {
    update.named().all(|field| match field {
        SoaField::Mname => read.mname == update.mname,
        SoaField::Rname => read.rname == update.rname,
        SoaField::Serial => read.serial == update.serial,
        SoaField::Refresh => read.refresh == update.refresh,
        SoaField::Retry => read.retry == update.retry,
        SoaField::Expire => read.expire == update.expire,
        SoaField::Minimum => read.minimum == update.minimum,
        SoaField::Ttl => read.ttl == update.ttl,
    })
}

/// `get_soa` reads the zone's settings once: MNAME, the serial and the timers, no RNAME and no
/// TTL. A missing zone is `ZoneNotFound`; a zone object without any SOA member is `Protocol`.
pub async fn get_soa<F: Family>() {
    let (mock, client) = setup::<F>().await;
    seed_soa::<F>(&mock);
    assert_eq!(client.get_soa(&zone()).await.unwrap(), seeded_fields());
    assert_eq!(zone_requests::<F>(&mock), (1, 0));
    assert_eq!(mock.log().len(), 1);

    let e = client.get_soa(&dn("missing.example")).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");

    let bare = json!({"name": "example.org", "enabled": true});
    let bare = if F::ZONE_WRAPPED {
        json!({ "zone": bare })
    } else {
        bare
    };
    mock.faults()
        .push(Fault::on("GET", ZONE_PATH).respond(200, bare.to_string()));
    let e = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

/// Each offered field is changed alone and read back; the `PUT` carries the zone's input
/// members as read (a disabled zone stays disabled) with the field changed, and the serial only
/// where the update names it; a repeat is `Unchanged` with one read and no write; several fields
/// change in one request.
pub async fn update_soa_fields<F: Family>() {
    let (mock, client) = setup::<F>().await;
    seed_soa::<F>(&mock);
    F::control(&mock).set_zone_enabled("example.org", false);
    let caps = F::ID.meta().capabilities;
    for &field in caps.soa_fields {
        let read = client.get_soa(&zone()).await.unwrap();
        let update = other_value(field, &read, &zone(), 0x5eed);
        mock.log().clear();
        assert_eq!(
            client.update_soa(&zone(), &update).await.unwrap(),
            SetOutcome::Replaced,
            "{field}"
        );
        // A read, the write, the read after it.
        assert_eq!(zone_requests::<F>(&mock), (2, 1), "{field}");
        let put = mock.log().matching(Some("PUT"), ZONE_PATH).remove(0);
        let body = put.body_json().unwrap();
        assert_eq!(body["name"], json!("example.org"), "{field}");
        assert_eq!(body["enabled"], json!(false), "{field}");
        assert_eq!(body["meta"], json!({}), "{field}");
        assert_eq!(
            body.get("idn_name").is_some(),
            F::ID == ProviderId::EdgeCenter,
            "{field}: {body}"
        );
        assert_eq!(
            body.get("serial").is_some(),
            field == SoaField::Serial,
            "{field}: {body}"
        );
        assert_eq!(body["contact"], json!("hostmaster.example.org."), "{field}");
        // Only the named field changed.
        let mut expected = read.clone();
        match field {
            SoaField::Mname => expected.mname = update.mname.clone(),
            SoaField::Serial => expected.serial = update.serial,
            SoaField::Refresh => expected.refresh = update.refresh,
            SoaField::Retry => expected.retry = update.retry,
            SoaField::Expire => expected.expire = update.expire,
            SoaField::Minimum => expected.minimum = update.minimum,
            SoaField::Rname | SoaField::Ttl => panic!("{field} is not offered"),
        }
        // Every SOA member goes out, the named one changed and the others exactly as read, so
        // that the body does not lean on the mock keeping a member the request leaves out (the
        // mock's rule, not a documented one); the body holds no other member.
        let mname = expected.mname.as_ref().unwrap().as_str();
        assert_eq!(body["primary_server"], json!(mname), "{field}: {body}");
        assert_eq!(body["refresh"], json!(expected.refresh), "{field}: {body}");
        assert_eq!(body["retry"], json!(expected.retry), "{field}: {body}");
        assert_eq!(body["expiry"], json!(expected.expire), "{field}: {body}");
        assert_eq!(body["nx_ttl"], json!(expected.minimum), "{field}: {body}");
        if field == SoaField::Serial {
            assert_eq!(body["serial"], json!(expected.serial), "{field}: {body}");
        }
        let mut members: Vec<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        members.sort_unstable();
        let mut wanted = vec![
            "contact",
            "enabled",
            "expiry",
            "meta",
            "name",
            "nx_ttl",
            "primary_server",
            "refresh",
            "retry",
        ];
        if F::ID == ProviderId::EdgeCenter {
            wanted.push("idn_name");
        }
        if field == SoaField::Serial {
            wanted.push("serial");
        }
        wanted.sort_unstable();
        assert_eq!(members, wanted, "{field}: {body}");
        let after = client.get_soa(&zone()).await.unwrap();
        assert!(holds(&after, &update), "{field}: {after:?}");
        assert_eq!(after, expected, "{field}");
        mock.log().clear();
        assert_eq!(
            client.update_soa(&zone(), &update).await.unwrap(),
            SetOutcome::Unchanged,
            "{field}"
        );
        assert_eq!(zone_requests::<F>(&mock), (1, 0), "{field}");
    }
    // Three fields at once: one write.
    let update = SoaFields {
        refresh: Some(7200),
        retry: Some(1800),
        minimum: Some(300),
        ..SoaFields::default()
    };
    mock.log().clear();
    assert_eq!(
        client.update_soa(&zone(), &update).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(zone_requests::<F>(&mock), (2, 1));
    let soa = F::control(&mock).soa("example.org").unwrap();
    assert_eq!((soa.refresh, soa.retry, soa.minimum), (7200, 1800, 300));
    // The zone was resent as it was read: still disabled.
    assert!(!F::control(&mock).zones()[0].enabled);
}

/// Refused before any request: RNAME and the TTL (not offered), an empty update, the root or a
/// name with an escaped octet as MNAME. After the read and before any write: a serial that does
/// not follow the one read. A refusal of the write is `Rejected` with the provider's message, a
/// `404` is `ZoneNotFound`, and a failed write is sent once.
pub async fn update_soa_refusals<F: Family>() {
    let (mock, client) = setup::<F>().await;
    seed_soa::<F>(&mock);
    let not_offered = [
        SoaFields {
            rname: Some(TargetName::parse("admin.example.org.").unwrap()),
            ..SoaFields::default()
        },
        SoaFields {
            ttl: Some(RrsetTtl::from_secs(3600).unwrap()),
            ..SoaFields::default()
        },
    ];
    for (update, field) in not_offered.iter().zip([SoaField::Rname, SoaField::Ttl]) {
        let e = client.update_soa(&zone(), update).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
        assert_eq!(
            e.unsupported_part(),
            Some(zonewright::OperationPart::SoaField(field))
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

    // A serial below the one read (7), and one 2^31 away: read, nothing written.
    for serial in [6, 7 + (1 << 31)] {
        mock.log().clear();
        let update = SoaFields {
            serial: Some(serial),
            ..SoaFields::default()
        };
        let e = client.update_soa(&zone(), &update).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{serial}: {e:?}");
        assert_eq!(zone_requests::<F>(&mock), (1, 0));
    }
    // The serial read is no change.
    let update = SoaFields {
        serial: Some(7),
        ..SoaFields::default()
    };
    assert_eq!(
        client.update_soa(&zone(), &update).await.unwrap(),
        SetOutcome::Unchanged
    );

    let update = SoaFields {
        refresh: Some(7200),
        ..SoaFields::default()
    };
    mock.faults()
        .push(Fault::on("PUT", ZONE_PATH).respond(400, r#"{"error":"refresh is out of range"}"#));
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.to_string().contains("refresh is out of range"), "{e}");
    mock.faults()
        .push(Fault::on("PUT", ZONE_PATH).respond(404, r#"{"error":"zone not found"}"#));
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");
    mock.log().clear();
    mock.faults()
        .push(Fault::on("PUT", ZONE_PATH).respond(500, r#"{"error":"internal"}"#));
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(zone_requests::<F>(&mock).1, 1, "a write is sent once");
    assert_eq!(F::control(&mock).soa("example.org").unwrap().refresh, 5400);
    let e = client
        .update_soa(&dn("missing.example"), &update)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");
}

/// A provider that answers the write with success and keeps another value (a plan that does not
/// let the primary name server be edited, in the mock's reading) is found by the read after the
/// write: `Rejected`, `maybe_applied`.
pub async fn update_soa_read_back<F: Family>() {
    let (mock, client) = setup::<F>().await;
    seed_soa::<F>(&mock);
    F::control(&mock).set_can_edit_primary_ns(false);
    let update = SoaFields {
        mname: Some(TargetName::parse("ns2.example.net.").unwrap()),
        ..SoaFields::default()
    };
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(zone_requests::<F>(&mock), (2, 1));
    assert_eq!(
        F::control(&mock).soa("example.org").unwrap().mname,
        "ns1.example.net."
    );
    // A read after the write that fails: the write may have been applied.
    F::control(&mock).set_can_edit_primary_ns(true);
    mock.faults().push(
        Fault::on("GET", ZONE_PATH)
            .skip(1)
            .respond(400, r#"{"error":"try later"}"#),
    );
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert!(e.maybe_applied(), "{e:?}");
}

/// The NS rrset a new Gcore zone holds at its apex, as observed against the live API of Gcore on
/// 2026-12-09 (TTL 3600, the two default name servers of "Gcore automatically adds the default NS
/// records", <https://docs.gcore.com/dns/manage-a-dns-zone>); the mock holds it only where a test
/// inserts it.
pub fn insert_gcore_apex_ns<F: Family>(mock: &F::Mock) {
    F::control(mock).insert_rrset(
        "example.org",
        "example.org",
        "NS",
        3600,
        &[json!(["ns1.gcorelabs.net"]), json!(["ns2.gcdn.services"])],
    );
}

/// The apex steps against the mock (`common::apex::twin`), and the restore of the live test
/// after a body that stopped half-way. At Gcore with the apex NS rrset of a new zone.
pub async fn apex_steps_hold_against_the_mock<F: Family>() {
    let (mock, client) = setup::<F>().await;
    seed_soa::<F>(&mock);
    if F::ID == ProviderId::Gcore {
        insert_gcore_apex_ns::<F>(&mock);
    }
    let log = mock.log().clone();
    super::apex::twin(&client, &zone(), move || log.len()).await;
}

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------

/// The client of a live test and the zone it may write to. Starts the record of the run first
/// (`live::log`), so that every request of the test is in its output.
fn live_client<F: Family>() -> (Arc<AnyProvider>, DomainName) {
    live::log();
    let settings = live::env(&format!("{}_SETTINGS", F::LIVE));
    let credentials = live::env(&format!("{}_CREDENTIALS", F::LIVE));
    let zone = dn(&live::env(&format!("{}_ZONE", F::LIVE)));
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client =
        AnyProvider::from_json(F::ID, &settings, &SecretString::from(credentials), &ctx).unwrap();
    (Arc::new(client), zone)
}

/// Adds and removes two values under a generated label in the zone the maintainer names, and
/// removes exactly the values it added afterwards, also when the body failed.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
pub async fn live_add_and_remove<F: Family>() {
    let (client, zone) = live_client::<F>();
    live_add_and_remove_at(F::ID, client, zone).await;
}

/// Runs the live TXT steps with an already constructed client.
pub async fn live_add_and_remove_at(id: ProviderId, client: Arc<AnyProvider>, zone: DomainName) {
    const TEST: &str = "add_and_remove";
    let tag = live::random_u64();
    let name = zone.prepend(&format!("_zw-live-{tag:016x}")).unwrap();
    let values = [
        txt(&format!("zw-live-{tag:016x}-a")),
        txt(&format!("zw-live-{tag:016x}-b")),
    ];
    live::announce(TEST, &[&name]);
    let body = {
        let (client, zone, name, values) =
            (client.clone(), zone.clone(), name.clone(), values.clone());
        tokio::spawn(async move {
            live::stop_if_rate_refused(TEST);
            let report = client.check([&zone]).await.unwrap();
            assert!(report.credentials_verified);
            assert!(report.zones[0].found, "{report:?}");
            let [a, b] = &values;
            live::stop_if_rate_refused(TEST);
            assert_eq!(
                client.add_txt_value(&zone, &name, a, None).await.unwrap(),
                AddOutcome::Created
            );
            live::stop_if_rate_refused(TEST);
            assert_eq!(
                client.add_txt_value(&zone, &name, b, None).await.unwrap(),
                AddOutcome::Appended
            );
            live::stop_if_rate_refused(TEST);
            assert_eq!(
                client.add_txt_value(&zone, &name, b, None).await.unwrap(),
                AddOutcome::AlreadyPresent
            );
            // What the API accepted is what the name servers serve.
            let served = vec![a.to_data().unwrap(), b.to_data().unwrap()];
            live::stop_if_rate_refused(TEST);
            live::dns(id, &zone, &name, RecordType::TXT, Dns::Exact(served)).await;
            live::stop_if_rate_refused(TEST);
            assert_eq!(
                client.remove_txt_value(&zone, &name, a).await.unwrap(),
                RemoveOutcome::Removed
            );
            live::stop_if_rate_refused(TEST);
            assert_eq!(
                client.remove_txt_value(&zone, &name, a).await.unwrap(),
                RemoveOutcome::NotPresent
            );
            live::stop_if_rate_refused(TEST);
            assert_eq!(
                client.remove_txt_value(&zone, &name, b).await.unwrap(),
                RemoveOutcome::RrsetDeleted
            );
            live::stop_if_rate_refused(TEST);
            live::dns(id, &zone, &name, RecordType::TXT, Dns::Exact(vec![])).await;
        })
    };
    let outcome = live::body_ended(TEST, &[&name], body.await);
    // Cleanup: exactly the values this test added, with the value operations.
    let mut cleanup = Vec::new();
    for value in &values {
        if !live::cleanup_may_send(&mut cleanup, &format!("{name} TXT")) {
            continue;
        }
        if let Err(e) = client.remove_txt_value(&zone, &name, value).await {
            live::note(&e);
            cleanup.push(format!("{name} TXT: {e}"));
        }
    }
    live::report_cleanup(TEST, &cleanup);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}

/// A record-level round trip on an A rrset under a generated label (documentation addresses of
/// RFC 5737): create, read, replace with new records and a new TTL, unchanged repeat, list,
/// delete. The cleanup deletes that rrset, the only one the test wrote, also when the body
/// failed.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
pub async fn live_record_round_trip<F: Family>() {
    const TEST: &str = "record_round_trip";
    let (client, zone) = live_client::<F>();
    let tag = live::random_u64();
    let rec_name = zone.prepend(&format!("zw-live-{tag:016x}")).unwrap();
    live::announce(TEST, &[&rec_name]);
    let records = {
        let (client, zone, rec_name) = (client.clone(), zone.clone(), rec_name.clone());
        tokio::spawn(async move {
            let first = RrSet::new(
                rec_name.clone(),
                RecordType::A,
                Some(RrsetTtl::from_secs(300).unwrap()),
                [rd(RecordType::A, "192.0.2.10")],
            )
            .unwrap();
            live::stop_if_rate_refused(TEST);
            assert_eq!(
                client
                    .set_rrset(&zone, &first, Expect::Absent)
                    .await
                    .unwrap(),
                SetOutcome::Created
            );
            live::stop_if_rate_refused(TEST);
            let read = client
                .get_rrset(&zone, &rec_name, RecordType::A)
                .await
                .unwrap();
            assert_eq!(read.as_ref(), Some(&first));
            let second = RrSet::new(
                rec_name.clone(),
                RecordType::A,
                Some(RrsetTtl::from_secs(600).unwrap()),
                [
                    rd(RecordType::A, "192.0.2.10"),
                    rd(RecordType::A, "192.0.2.11"),
                ],
            )
            .unwrap();
            live::stop_if_rate_refused(TEST);
            assert_eq!(
                client
                    .set_rrset(&zone, &second, Expect::Matches(&first))
                    .await
                    .unwrap(),
                SetOutcome::Replaced
            );
            live::stop_if_rate_refused(TEST);
            assert_eq!(
                client
                    .set_rrset(&zone, &second, Expect::Matches(&second))
                    .await
                    .unwrap(),
                SetOutcome::Unchanged
            );
            live::stop_if_rate_refused(TEST);
            let listing = client.list_rrsets(&zone).await.unwrap();
            assert!(listing.rrsets.contains(&second), "{listing:?}");
            let served = second.records().to_vec();
            live::stop_if_rate_refused(TEST);
            live::dns(F::ID, &zone, &rec_name, RecordType::A, Dns::Exact(served)).await;
            live::stop_if_rate_refused(TEST);
            assert_eq!(
                client
                    .delete_rrset(&zone, &rec_name, RecordType::A, Expect::Matches(&second))
                    .await
                    .unwrap(),
                DeleteOutcome::Deleted
            );
            live::stop_if_rate_refused(TEST);
            live::dns(F::ID, &zone, &rec_name, RecordType::A, Dns::Exact(vec![])).await;
        })
        .await
    };
    let records = live::body_ended(TEST, &[&rec_name], records);
    // Cleanup: the A rrset under the generated label, the only one the test wrote.
    let mut left = Vec::new();
    if live::cleanup_may_send(&mut left, &format!("{rec_name} A"))
        && let Err(e) = client
            .delete_rrset(&zone, &rec_name, RecordType::A, Expect::Any)
            .await
    {
        live::note(&e);
        left.push(format!("{rec_name} A: {e}"));
    }
    live::report_cleanup(TEST, &left);
    if let Err(e) = records {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// The live check of what the client assumes and no source settles. In the zone of
/// `<LIVE>_ZONE`, under owner names that start with the label prefix of `<LIVE>_PREFIX` followed
/// by a random tag, it creates, reads back and deletes:
///
/// - MX, SRV and CAA sets: their `content` forms (`[10, "host"]`, `[prio, weight, port,
///   "target"]`, `[0, "issue", "value"]`), each read back equal to what was sent and repeated as
///   `Unchanged`, which also shows that names in `content` come back without a trailing dot or
///   with one, both read as absolute;
/// - a CNAME and a TXT value with a space inside (one string, the value itself);
/// - an A set at a wildcard owner (`*` in the path as `%2A`);
/// - a set created by one client while another, on a separate `Context`, creates the same name
///   and type: the second create meets an existing rrset, and the client's handling (a new read,
///   `Conflict` when it finds the set) must give `Created`, `Replaced` or `Conflict`, never
///   `Rejected`. The raw status of that refused create is not visible through the public API: it
///   is in the transport's `DEBUG` event (`status`), to be read with a `tracing` subscriber;
/// - `check` of the zone: the zone answer, flat or wrapped, is read;
/// - every set it created is found by `list_rrsets`; with more sets in the zone than one page of
///   the server holds, this pages, and a listing that ends early or repeats a page fails;
/// - reading the sets at all shows that a plain rrset carries no non-zero `filter_set_id` and no
///   rrset metadata (either would make the client refuse it).
///
/// Everything it created is deleted afterwards by name and type, also when a step failed; it
/// touches nothing else.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
pub async fn live_assumptions<F: Family>() {
    const TEST: &str = "assumptions";
    let (client, zone) = live_client::<F>();
    let prefix = live::env(&format!("{}_PREFIX", F::LIVE));
    let tag = format!("{prefix}-{:016x}", live::random_u64());
    let base = zone.prepend(&tag).unwrap();
    // Parsed, not prepended: `_sip._tcp` is two labels.
    let owner = |labels: &str| dn(&format!("{labels}.{base}"));
    let wildcard = base.prepend("*").unwrap();
    let raced = owner("race");
    let sets: Vec<RrSet> = vec![
        RrSet::new(
            base.clone(),
            RecordType::MX,
            None,
            [rd(RecordType::MX, &format!("10 mx.{base}"))],
        )
        .unwrap(),
        RrSet::new(
            owner("_sip._tcp"),
            RecordType::SRV,
            None,
            [rd(RecordType::SRV, &format!("10 20 5060 sip.{base}"))],
        )
        .unwrap(),
        RrSet::new(
            base.clone(),
            RecordType::CAA,
            None,
            [rd(RecordType::CAA, "0 issue \"letsencrypt.org\"")],
        )
        .unwrap(),
        RrSet::new(
            owner("alias"),
            RecordType::CNAME,
            None,
            [rd(RecordType::CNAME, &format!("target.{base}"))],
        )
        .unwrap(),
        RrSet::new(
            owner("txt"),
            RecordType::TXT,
            None,
            [rd(RecordType::TXT, "\"two words\"")],
        )
        .unwrap(),
        RrSet::new(
            wildcard.clone(),
            RecordType::A,
            None,
            [rd(RecordType::A, "192.0.2.20")],
        )
        .unwrap(),
    ];
    let mut created: Vec<(DomainName, RecordType)> =
        sets.iter().map(|s| (s.name().clone(), s.rtype())).collect();
    created.push((raced.clone(), RecordType::A));
    live::announce(
        "assumptions",
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
    );
    let body = {
        let (client, zone, sets, raced) =
            (client.clone(), zone.clone(), sets.clone(), raced.clone());
        tokio::spawn(async move {
            live::stop_if_rate_refused(TEST);
            let report = client.check([&zone]).await.unwrap();
            assert!(report.zones[0].found, "{report:?}");
            for set in &sets {
                live::stop_if_rate_refused(TEST);
                assert_eq!(
                    client.set_rrset(&zone, set, Expect::Absent).await.unwrap(),
                    SetOutcome::Created,
                    "{} {}",
                    set.name(),
                    set.rtype()
                );
                live::stop_if_rate_refused(TEST);
                let read = client
                    .get_rrset(&zone, set.name(), set.rtype())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    read.records(),
                    set.records(),
                    "{} {}",
                    set.name(),
                    set.rtype()
                );
                live::stop_if_rate_refused(TEST);
                assert_eq!(
                    client
                        .set_rrset(&zone, set, Expect::Matches(&read))
                        .await
                        .unwrap(),
                    SetOutcome::Unchanged,
                    "{} {}",
                    set.name(),
                    set.rtype()
                );
            }
            // Two creates of one name and type from clients that do not share a lock.
            let (settings, credentials) = (
                live::env(&format!("{}_SETTINGS", F::LIVE)),
                live::env(&format!("{}_CREDENTIALS", F::LIVE)),
            );
            let other_ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
            let other = AnyProvider::from_json(
                F::ID,
                &settings,
                &SecretString::from(credentials),
                &other_ctx,
            )
            .unwrap();
            let first = RrSet::new(
                raced.clone(),
                RecordType::A,
                None,
                [rd(RecordType::A, "192.0.2.21")],
            )
            .unwrap();
            let second = RrSet::new(
                raced.clone(),
                RecordType::A,
                None,
                [rd(RecordType::A, "192.0.2.22")],
            )
            .unwrap();
            let mark = live::log().mark();
            live::stop_if_rate_refused(TEST);
            let (a, b) = tokio::join!(
                client.set_rrset(&zone, &first, Expect::Any),
                other.set_rrset(&zone, &second, Expect::Any),
            );
            // The record of the run: what each create answered, the refused one included.
            eprintln!("live: assumptions: two creates of {raced} A gave {a:?} and {b:?}");
            for sent in live::log().since(mark) {
                eprintln!("live: assumptions: race sent {sent:?}");
            }
            for outcome in [a, b] {
                match outcome {
                    Ok(SetOutcome::Created | SetOutcome::Replaced) => {}
                    Err(e) => assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}"),
                    Ok(other) => panic!("unexpected outcome {other:?}"),
                }
            }
            live::stop_if_rate_refused(TEST);
            let listing = client.list_rrsets(&zone).await.unwrap();
            for set in &sets {
                assert!(
                    listing
                        .rrsets
                        .iter()
                        .any(|l| l.name() == set.name() && l.rtype() == set.rtype()),
                    "{} {} is missing from the listing",
                    set.name(),
                    set.rtype()
                );
            }
        })
        .await
    };
    let body = live::body_ended(
        "assumptions",
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
        body,
    );
    // Cleanup: exactly the sets this test created, by name and type.
    let mut cleanup = Vec::new();
    for (name, rtype) in &created {
        if !live::cleanup_may_send(&mut cleanup, &format!("{name} {rtype}")) {
            continue;
        }
        if let Err(e) = client.delete_rrset(&zone, name, *rtype, Expect::Any).await {
            live::note(&e);
            cleanup.push(format!("{name} {rtype}: {e}"));
        }
    }
    live::report_cleanup("assumptions", &cleanup);
    if let Err(e) = body {
        std::panic::resume_unwind(e);
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}

/// The first step of a live run, which writes nothing: the connection check with the zone, the
/// zone listing and the record listing of the zone. It prints the counts and what the record
/// listing skipped, and fails when the credentials are not accepted, when the zone is not found
/// or when the zone listing does not hold it.
pub async fn live_read_only<F: Family>() {
    const TEST: &str = "read_only";
    let (client, zone) = live_client::<F>();
    live::stop_if_rate_refused(TEST);
    let report = client.check([&zone]).await.unwrap();
    assert!(report.credentials_verified, "{report:?}");
    assert!(report.zones[0].found, "{report:?}");
    live::stop_if_rate_refused(TEST);
    let zones = client.list_zones().await.unwrap();
    eprintln!(
        "live: read_only: the zone listing holds {} zones",
        zones.len()
    );
    assert!(
        zones.iter().any(|z| z.name == zone),
        "the zone listing does not hold the zone of the test"
    );
    live::stop_if_rate_refused(TEST);
    let listing = client.list_rrsets(&zone).await.unwrap();
    live::stop_if_rate_refused(TEST);
    eprintln!(
        "live: read_only: the record listing holds {} rrsets, {} skipped",
        listing.rrsets.len(),
        listing.skipped.len()
    );
    let mut types = std::collections::BTreeMap::new();
    for set in &listing.rrsets {
        *types.entry(set.rtype().to_string()).or_insert(0_usize) += 1;
    }
    eprintln!("live: read_only: rrsets by type: {types:?}");
    for skipped in &listing.skipped {
        eprintln!(
            "live: read_only: skipped a {} rrset: {:?}",
            skipped.type_name, skipped.reason
        );
    }
}

/// Probes of what design section 13.4 leaves open for this API and the assumptions test does
/// not ask (items 31 and 32). Under `<prefix>-<random>` in the zone it:
///
/// - asks for a zone the account does not hold (a generated name under `invalid`): `check` must
///   report it as not found, and the statuses of the requests are printed;
/// - creates and reads back an AAAA and an NS set, the two record types of `PROVIDERS.md` that
///   no other live test writes;
/// - writes an A set with the smallest and with the largest TTL the client accepts (1 and
///   2147483647 seconds) and prints what the API did with each: the plan of an account may set
///   a higher minimum, so a refusal is an observation here and not a failure, as long as it is
///   reported as invalid input or as the provider's refusal.
///
/// Everything it created is deleted afterwards by name and type, also when a step failed.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
pub async fn live_probes<F: Family>() {
    const TEST: &str = "probes";
    let (client, zone) = live_client::<F>();
    let prefix = live::env(&format!("{}_PREFIX", F::LIVE));
    let tag = format!("{prefix}-{:016x}", live::random_u64());
    let base = zone.prepend(&tag).unwrap();
    let owner = |label: &str| base.prepend(label).unwrap();
    let typed: Vec<RrSet> = vec![
        RrSet::new(
            owner("v6"),
            RecordType::AAAA,
            None,
            [rd(RecordType::AAAA, "2001:db8::10")],
        )
        .unwrap(),
        RrSet::new(
            owner("sub"),
            RecordType::NS,
            None,
            [rd(RecordType::NS, &format!("ns.{base}"))],
        )
        .unwrap(),
    ];
    let ttls = [(owner("ttl-min"), 1_u32), (owner("ttl-max"), 2_147_483_647)];
    let mut created: Vec<(DomainName, RecordType)> = typed
        .iter()
        .map(|s| (s.name().clone(), s.rtype()))
        .collect();
    created.extend(ttls.iter().map(|(name, _)| (name.clone(), RecordType::A)));
    live::announce(
        "probes",
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
    );
    let body = {
        let (client, zone, typed, ttls) =
            (client.clone(), zone.clone(), typed.clone(), ttls.clone());
        tokio::spawn(async move {
            let log = live::log();
            // A zone the account does not hold.
            let missing = dn(&format!("zw-live-{:016x}.invalid", live::random_u64()));
            let mark = log.mark();
            live::stop_if_rate_refused(TEST);
            let report = client.check([&missing]).await.unwrap();
            eprintln!(
                "live: probes: check of a zone the account does not hold: found={} detail={:?}",
                report.zones[0].found, report.zones[0].detail
            );
            for sent in log.since(mark) {
                eprintln!("live: probes: missing zone sent {sent:?}");
            }
            assert!(!report.zones[0].found, "{report:?}");
            let mark = log.mark();
            live::stop_if_rate_refused(TEST);
            let read = client.get_rrset(&missing, &missing, RecordType::A).await;
            eprintln!("live: probes: read in a zone the account does not hold: {read:?}");
            for sent in log.since(mark) {
                eprintln!("live: probes: missing zone read sent {sent:?}");
            }
            // The record types no other live test writes.
            for set in &typed {
                live::stop_if_rate_refused(TEST);
                assert_eq!(
                    client.set_rrset(&zone, set, Expect::Absent).await.unwrap(),
                    SetOutcome::Created,
                    "{} {}",
                    set.name(),
                    set.rtype()
                );
                live::stop_if_rate_refused(TEST);
                let read = client
                    .get_rrset(&zone, set.name(), set.rtype())
                    .await
                    .unwrap()
                    .unwrap();
                eprintln!("live: probes: {} reads back as {read:?}", set.rtype());
                assert_eq!(
                    read.records(),
                    set.records(),
                    "{} {}",
                    set.name(),
                    set.rtype()
                );
            }
            // The bounds of the TTL.
            for (name, secs) in &ttls {
                let set = RrSet::new(
                    name.clone(),
                    RecordType::A,
                    Some(RrsetTtl::from_secs(*secs).unwrap()),
                    [rd(RecordType::A, "192.0.2.30")],
                )
                .unwrap();
                let mark = log.mark();
                live::stop_if_rate_refused(TEST);
                let outcome = client.set_rrset(&zone, &set, Expect::Absent).await;
                eprintln!("live: probes: a create with TTL {secs} gave {outcome:?}");
                for sent in log.since(mark) {
                    eprintln!("live: probes: TTL {secs} sent {sent:?}");
                }
                match outcome {
                    Ok(SetOutcome::Created) => {
                        live::stop_if_rate_refused(TEST);
                        let read = client.get_rrset(&zone, name, RecordType::A).await.unwrap();
                        eprintln!(
                            "live: probes: written with TTL {secs}, read back with TTL {:?}",
                            read.map(|r| r.ttl())
                        );
                    }
                    Ok(other) => panic!("unexpected outcome {other:?}"),
                    Err(e) => assert!(
                        matches!(e.kind(), ErrorKind::InvalidInput | ErrorKind::Rejected),
                        "{e:?}"
                    ),
                }
            }
        })
        .await
    };
    let body = live::body_ended(
        "probes",
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
        body,
    );
    let mut cleanup = Vec::new();
    for (name, rtype) in &created {
        if !live::cleanup_may_send(&mut cleanup, &format!("{name} {rtype}")) {
            continue;
        }
        if let Err(e) = client.delete_rrset(&zone, name, *rtype, Expect::Any).await {
            live::note(&e);
            cleanup.push(format!("{name} {rtype}: {e}"));
        }
    }
    live::report_cleanup("probes", &cleanup);
    if let Err(e) = body {
        std::panic::resume_unwind(e);
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}

/// The number of rrsets the paging test creates unless `ZONEWRIGHT_LIVE_PAGING_SETS` says
/// otherwise.
const PAGING_SETS: usize = 120;

/// Paging of the record listing (design section 13.4, item 31): the client sends no page size
/// and follows the server's, which no source states. The test creates [`PAGING_SETS`] A sets
/// (`ZONEWRIGHT_LIVE_PAGING_SETS` overrides the number) at `p<i>.<prefix>-<random>`, lists the
/// zone, and asserts that every set it created is in the listing exactly once. It prints the
/// number of listing requests: more than two means the listing was paged; two (the page and the
/// empty one that ends it) means the server's page held everything, and the run says nothing
/// about paging. A create the provider refuses (a plan's limit on records) ends the
/// creating early with the refusal printed, and the listing is checked for what was created.
///
/// Everything it created is deleted afterwards by name and type, also when a step failed.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
pub async fn live_paging<F: Family>() {
    const TEST: &str = "paging";
    let (client, zone) = live_client::<F>();
    let prefix = live::env(&format!("{}_PREFIX", F::LIVE));
    let count = std::env::var("ZONEWRIGHT_LIVE_PAGING_SETS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(PAGING_SETS);
    let base = zone
        .prepend(&format!("{prefix}-{:016x}", live::random_u64()))
        .unwrap();
    let names: Vec<DomainName> = (0..count)
        .map(|i| base.prepend(&format!("p{i}")).unwrap())
        .collect();
    eprintln!(
        "live: paging: writes {count} A sets at p0 to p{} below {base}",
        count.saturating_sub(1)
    );
    let body = {
        let (client, zone, names) = (client.clone(), zone.clone(), names.clone());
        tokio::spawn(async move {
            let log = live::log();
            let mut created = Vec::new();
            for name in &names {
                let set = RrSet::new(
                    name.clone(),
                    RecordType::A,
                    Some(RrsetTtl::from_secs(300).unwrap()),
                    [rd(RecordType::A, "192.0.2.40")],
                )
                .unwrap();
                live::stop_if_rate_refused(TEST);
                match client.set_rrset(&zone, &set, Expect::Absent).await {
                    Ok(SetOutcome::Created) => created.push(name.clone()),
                    Ok(other) => panic!("unexpected outcome {other:?} for {name}"),
                    Err(e) => {
                        eprintln!(
                            "live: paging: the create of set {} was refused: {e:?}",
                            created.len() + 1
                        );
                        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
                        break;
                    }
                }
            }
            eprintln!("live: paging: created {} sets", created.len());
            let mark = log.mark();
            live::stop_if_rate_refused(TEST);
            let listing = client.list_rrsets(&zone).await.unwrap();
            let requests = log.since(mark);
            eprintln!(
                "live: paging: the listing holds {} rrsets, {} skipped, read with {} requests",
                listing.rrsets.len(),
                listing.skipped.len(),
                requests.len()
            );
            for sent in &requests {
                eprintln!("live: paging: listing sent {sent:?}");
            }
            let mut missing = 0;
            for name in &created {
                let found = listing
                    .rrsets
                    .iter()
                    .filter(|set| set.name() == name && set.rtype() == RecordType::A)
                    .count();
                if found != 1 {
                    eprintln!("live: paging: {name} is in the listing {found} times");
                    missing += 1;
                }
            }
            assert_eq!(
                missing, 0,
                "sets missing from the listing or repeated in it"
            );
            // A listing that fits in one page takes two requests: the page and the empty one
            // that ends it. A paged one ends on the empty page or, after more than one page, on
            // the stated total; which of the two is not visible here.
            if requests.len() > 2 {
                eprintln!(
                    "live: paging: PAGED: {} rrsets came in {} requests",
                    listing.rrsets.len() + listing.skipped.len(),
                    requests.len()
                );
            } else {
                eprintln!(
                    "live: paging: NOT PAGED: the server's page held all {} rrsets; a larger \
                     ZONEWRIGHT_LIVE_PAGING_SETS is needed to see paging",
                    listing.rrsets.len() + listing.skipped.len()
                );
            }
        })
        .await
    };
    let body = live::body_ended("paging", &[&base], body);
    // Every name is tried: the body may have stopped anywhere.
    let mut cleanup = Vec::new();
    for name in &names {
        if !live::cleanup_may_send(&mut cleanup, &format!("{name} A")) {
            continue;
        }
        if let Err(e) = client
            .delete_rrset(&zone, name, RecordType::A, Expect::Any)
            .await
        {
            live::note(&e);
            cleanup.push(format!("{name} A: {e}"));
        }
    }
    live::report_cleanup("paging", &cleanup);
    if let Err(e) = body {
        std::panic::resume_unwind(e);
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}

/// The number of reads the rate probe sends at most.
const RATE_PROBE_READS: usize = 100;

/// The question of 2026-11-24 for Gcore (design section 13.4, item 31): does the API limit the
/// rate of requests, and with which answer? It sends at most [`RATE_PROBE_READS`] reads of one
/// name that does not exist, one after another without a pause, and stops at the first attempt
/// answered `429` and at the first read that fails. It writes nothing. It prints the number of
/// reads, the time they took and the statuses met; whether a limit was met is for the reader of
/// that output, since the answer "none within this many reads in a row" is a result too.
pub async fn live_rate_probe<F: Family>() {
    let (client, zone) = live_client::<F>();
    let name = zone
        .prepend(&format!("zw-live-{:016x}-absent", live::random_u64()))
        .unwrap();
    let log = live::log();
    let mark = log.mark();
    let started = std::time::Instant::now();
    let mut reads = 0;
    let mut stopped = None;
    while reads < RATE_PROBE_READS {
        let before = log.mark();
        let read = client.get_rrset(&zone, &name, RecordType::TXT).await;
        reads += 1;
        if log.since(before).iter().any(|s| s.status == Some(429)) {
            stopped = Some(format!("read {reads} met a 429; the read gave {read:?}"));
            break;
        }
        if let Err(e) = read {
            stopped = Some(format!("read {reads} failed: {e:?}"));
            break;
        }
    }
    let elapsed = started.elapsed();
    eprintln!(
        "live: rate_probe: {reads} reads in {elapsed:?} ({:.1} a second), statuses {:?}",
        reads as f64 / elapsed.as_secs_f64(),
        log.statuses_since(mark)
    );
    match stopped {
        Some(why) => eprintln!("live: rate_probe: STOPPED: {why}"),
        None => eprintln!("live: rate_probe: no refusal within {reads} reads in a row"),
    }
}

// ---- Link to the DNS mock ----------------------------------------------------------------------

#[cfg(feature = "inspector")]
pub mod dns_link {
    use zonewright::{Expect, Provider, RecordType};
    use zonewright_mock::changes::ChangeSource;
    use zonewright_mock::dns::{DnsMock, Role};
    use zonewright_mock::link::{LinkOptions, link};

    use super::{Family, NAME, add, rrset, setup};
    use crate::common::link::{ask, is_absent, rd, txt, txt_round_trip, values};

    /// A value written through the client is served over DNS, and gone when removed.
    pub async fn txt_value_is_served_over_dns<F: Family>() {
        let (mock, client) = setup::<F>().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        txt_round_trip(&mock, &client, &dns).await;
    }

    /// Names inside values are published fully qualified, also where the API holds them without
    /// the trailing dot.
    pub async fn names_in_values_are_served_fully_qualified<F: Family>() {
        let (mock, client) = setup::<F>().await;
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

    /// Gcore: the values of the observed forms, written escaped, are served over DNS as the values
    /// themselves, a value of 300 octets as two strings that join to it.
    pub async fn gcore_escaped_values_are_served_as_values<F: Family>() {
        assert!(F::TXT_ESCAPED);
        let (mock, client) = setup::<F>().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        let long = "x".repeat(300);
        let mut wanted = Vec::new();
        for value in super::GCORE_TXT_FORMS
            .iter()
            .map(|(value, _)| *value)
            .chain([long.as_str()])
        {
            add(&client, value).await.unwrap();
            wanted.push(super::txt(value).to_data().unwrap());
        }
        link.settled().await;
        assert_eq!(link.skipped(), 0);
        let mut served = values(ask(dns.addr(), NAME, RecordType::TXT).await);
        served.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        wanted.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        assert_eq!(served, wanted);
    }

    /// `reset` returns the mock to its seed: the record is gone from the mock and from DNS, the
    /// request log is empty, and the client works again.
    pub async fn reset_returns_the_mock_to_its_seed<F: Family>() {
        let (mock, client) = setup::<F>().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        add(&client, "before-reset").await.unwrap();
        link.settled().await;
        assert_eq!(
            values(ask(dns.addr(), NAME, RecordType::TXT).await),
            [txt("before-reset")]
        );
        F::control(&mock).reset();
        link.settled().await;
        assert!(F::control(&mock).rrsets().is_empty());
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
