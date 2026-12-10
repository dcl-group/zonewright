//! Tests of the nic.ru client (`nicru`) against its mock.
#![cfg(feature = "nicru")]
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use secrecy::SecretString;
use zonewright::providers::nicru::{Nicru, NicruConfig, NicruCredentials};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderId, RecordData, RecordType, Rejection, RemoveOutcome, Resolution, RrSet,
    RrsetTtl, SetOutcome, Settled, SkipReason, StagedChange, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::{IntoResponse as _, Response};
use zonewright_mock::echo::{self as echo_mock, DEFAULT_ISSUED_TOKEN, EchoServer, Echoed, Render};
use zonewright_mock::nicru::{NicruMock, Seed};

use common::echo::{
    CANARY_KEY, CANARY_PASSWORD, CANARY_TOKEN, CANARY_USER, Dialect, LogCapture, REDACTED,
    assert_clean, dialects,
};
use common::live::Dns;
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The owner name most tests write to, and its name relative to the zone.
const NAME: &str = "_acme-challenge.example.org";
const REL: &str = "_acme-challenge";

/// Fault patterns of the mock's paths.
const TOKEN: &str = "/oauth/token";
const ZONES: &str = "/dns-master/zones";
const RECORDS: &str = "/dns-master/services/*/zones/*/records";
const RECORD: &str = "/dns-master/services/*/zones/*/records/*";
const COMMIT: &str = "/dns-master/services/*/zones/*/commit";
const ROLLBACK: &str = "/dns-master/services/*/zones/*/rollback";

fn zone() -> DomainName {
    dn("example.org")
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// Settings for `seed`, pointed at `mock`, without request spacing.
fn settings(mock: &NicruMock, seed: &Seed) -> NicruConfig {
    let mut config = NicruConfig::new(seed.username.clone());
    config.base_url = mock.base_url();
    config.token_url = mock.token_url();
    config.min_request_interval_ms = 0;
    config
}

fn credentials(password: &str, client_id: &str, client_secret: &str) -> NicruCredentials {
    NicruCredentials::new(
        SecretString::from(password.to_owned()),
        SecretString::from(client_id.to_owned()),
        SecretString::from(client_secret.to_owned()),
    )
}

fn client_for(mock: &NicruMock, seed: &Seed, password: &str, ctx: &Context) -> Nicru {
    Nicru::new(
        settings(mock, seed),
        credentials(password, &seed.client_id, &seed.client_secret),
        ctx,
    )
    .unwrap()
}

fn client_with(mock: &NicruMock, ctx: &Context) -> Nicru {
    let seed = Seed::standard();
    client_for(mock, &seed, &seed.password, ctx)
}

async fn setup() -> (NicruMock, Nicru) {
    let mock = NicruMock::start(Seed::standard()).await;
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

fn puts(mock: &NicruMock) -> usize {
    mock.log().count(Some("PUT"), RECORDS)
}

fn deletes(mock: &NicruMock) -> usize {
    mock.log().count(Some("DELETE"), RECORD)
}

fn commits(mock: &NicruMock) -> usize {
    mock.log().count(Some("POST"), COMMIT)
}

/// Number of write requests the mock received: edits and commits.
fn writes(mock: &NicruMock) -> usize {
    puts(mock) + deletes(mock) + commits(mock)
}

/// A `fail` answer of the API with one error.
fn fail_body(code: &str, text: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<response><status>fail</status><errors>\
         <error code=\"{code}\">{text}</error></errors></response>"
    )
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

assert_not_impl!(Nicru: std::fmt::Display, serde::Serialize);
assert_not_impl!(NicruCredentials: std::fmt::Display, serde::Serialize);

/// Every secret of an echo round: the four canaries of the configuration (the user name first)
/// and the token the echo issues.
const ECHO_SECRETS: [&str; 5] = [
    CANARY_USER,
    CANARY_PASSWORD,
    CANARY_KEY,
    CANARY_TOKEN,
    DEFAULT_ISSUED_TOKEN,
];

/// An XML answer with status 200.
fn xml_ok(body: String) -> Response {
    (StatusCode::OK, [("content-type", "text/xml")], body).into_response()
}

/// What the shared echo of one dialect does in the current round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Every request is echoed, the token request included when the client's token URL is one
    /// the echo does not serve as its token endpoint.
    All,
    /// The listings are answered; the edits are echoed.
    Edits,
    /// The listings and the edits are answered; the commit is echoed.
    Commit,
    /// The listings and the staging of a record are answered; the staging of a deletion and the
    /// rollback are echoed.
    Rollback,
}

/// The state of the shared echo of one dialect: the status of the echoed answers, the stage,
/// whether the listings hold our values, and whether an edit was answered (the zone then lists
/// staged changes).
#[derive(Clone, Copy, Debug)]
struct Scenario {
    status: StatusCode,
    stage: Stage,
    ours: bool,
    staged: bool,
}

type SharedScenario = Arc<Mutex<Scenario>>;

/// The renderer of the shared echo: the zone and record listings as the API answers them (the
/// zone `example.org`, a foreign TXT value and, with `ours`, the TXT value `v1` and the A record
/// `192.0.2.1` at `www`), edits, commit and rollback as the stage says, and everything else
/// echoed by `errors` with the scenario's status.
fn scenario_render(errors: Render, scenario: SharedScenario) -> Render {
    Arc::new(move |e: &Echoed| {
        let mut sc = scenario.lock().unwrap();
        let mut echoed = e.clone();
        echoed.status = sc.status;
        if !e.path.starts_with("/dns-master") || sc.stage == Stage::All {
            return errors(&echoed);
        }
        let zone = format!(
            "<zone admin=\"x\" enable=\"true\" has-changes=\"{}\" has-primary=\"true\" id=\"1\" \
             idn-name=\"example.org\" name=\"example.org\" service=\"zwservice\"",
            sc.staged
        );
        if e.method == Method::GET && e.path.ends_with("/zones") {
            return xml_ok(format!(
                "<response><status>success</status><data>{zone}/></data></response>"
            ));
        }
        if e.method == Method::GET {
            let mut rrs = String::from(
                "<rr id=\"1001\"><name>_acme-challenge</name><ttl>300</ttl><type>TXT</type>\
                 <txt><string>foreign</string></txt></rr>",
            );
            if sc.ours {
                rrs.push_str(
                    "<rr id=\"1002\"><name>_acme-challenge</name><ttl>300</ttl><type>TXT</type>\
                     <txt><string>v1</string></txt></rr>\
                     <rr id=\"1003\"><name>www</name><ttl>300</ttl><type>A</type>\
                     <a>192.0.2.1</a></rr>",
                );
            }
            return xml_ok(format!(
                "<response><status>success</status><data>{zone}>{rrs}</zone></data></response>"
            ));
        }
        let answered = match sc.stage {
            Stage::All | Stage::Edits => false,
            Stage::Commit => e.method == Method::PUT || e.method == Method::DELETE,
            Stage::Rollback => e.method == Method::PUT,
        };
        if answered {
            sc.staged = true;
            return xml_ok("<response><status>success</status></response>".to_owned());
        }
        errors(&echoed)
    })
}

/// The API's own failure envelope, with the echoed request as the error text and status 200,
/// as the documentation shows it for the DNS API; the token endpoint gets the status asked for.
fn nicru_envelope() -> Render {
    Arc::new(|e: &Echoed| {
        let body = fail_body("4001", &echo_mock::xml_escape(&e.text));
        let status = if e.path.starts_with("/dns-master") {
            StatusCode::OK
        } else {
            e.status
        };
        (status, [("content-type", "text/xml")], body).into_response()
    })
}

fn echo_client(echo: &EchoServer, token_url: &str, ctx: &Context) -> Nicru {
    let mut config = NicruConfig::new(CANARY_USER.to_owned());
    config.base_url = echo.url("/dns-master");
    config.token_url = token_url.to_owned();
    config.min_request_interval_ms = 0;
    Nicru::new(
        config,
        credentials(CANARY_PASSWORD, CANARY_KEY, CANARY_TOKEN),
        ctx,
    )
    .unwrap()
}

/// What an echo round does for its write.
#[derive(Clone, Copy, Debug)]
enum Write {
    Add,
    Remove,
    /// `set_rrset` of the A rrset at `www` to `192.0.2.2`.
    Set,
    /// `delete_rrset` of the A rrset at `www`.
    Delete,
}

async fn echo_round(label: &str, client: &Nicru, write: Write) {
    // The user name is a setting, not a secret, and `Debug` shows the settings; it is still
    // kept out of every error.
    assert_clean(label, &format!("{client:?}"), &ECHO_SECRETS[1..]);
    let mut texts = Vec::new();
    match client.check(&[zone()]).await {
        Ok(report) => texts.extend(
            report
                .zones
                .iter()
                .filter_map(|z| z.detail.as_ref().map(|d| d.as_str().to_owned())),
        ),
        Err(e) => texts.push(format!("{e} | {e:?}")),
    }
    let www = dn("www.example.org");
    let result = match write {
        Write::Add => add(client, "v1").await.map(|o| format!("{o:?}")),
        Write::Remove => remove(client, "v1").await.map(|o| format!("{o:?}")),
        Write::Set => client
            .set_rrset(
                &zone(),
                &rr("www.example.org", RecordType::A, None, &["192.0.2.2"]),
                Expect::Any,
            )
            .await
            .map(|o| format!("{o:?}")),
        Write::Delete => client
            .delete_rrset(&zone(), &www, RecordType::A, Expect::Any)
            .await
            .map(|o| format!("{o:?}")),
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
        assert_clean(label, text, &ECHO_SECRETS);
    }
}

/// All rounds of one dialect against one echo server, whose scenario each round sets, with
/// clients on one `Context`, so that they share its pooled connection (`tests/common/echo.rs`).
/// Every round starts with a zone the listings show without staged changes, so a mark a
/// failed round leaves in the context is cleared by the next round's read.
async fn echo_dialect(dialect: Dialect) {
    let ctx = context();
    let scenario = Arc::new(Mutex::new(Scenario {
        status: StatusCode::BAD_REQUEST,
        stage: Stage::All,
        ours: false,
        staged: false,
    }));
    let echo = dialect
        .echo(400)
        .render(scenario_render(dialect.render.clone(), scenario.clone()))
        .start()
        .await;
    let set = |status: u16, stage: Stage, ours: bool| {
        *scenario.lock().unwrap() = Scenario {
            status: StatusCode::from_u16(status).unwrap(),
            stage,
            ours,
            staged: false,
        };
    };
    let tag = |what: &str, status: u16| {
        format!("{} {:?} {status} {what}", dialect.name, dialect.spelling)
    };
    let count = |method: &str, path: &str| echo.log().count(Some(method), path);

    // The token request is echoed: the token path is one the echo does not serve.
    for status in [400, 401] {
        let label = tag("token", status);
        set(status, Stage::All, false);
        let before = count("POST", TOKEN);
        echo_round(
            &label,
            &echo_client(&echo, &echo.url(TOKEN), &ctx),
            Write::Add,
        )
        .await;
        assert!(
            count("POST", TOKEN) > before,
            "{label}: the token request did not reach the echo"
        );
    }

    // The listings are echoed.
    for status in [400, 401, 403] {
        let label = tag("read", status);
        set(status, Stage::All, false);
        let (tokens, zones) = (echo.token_requests(), count("GET", ZONES));
        echo_round(
            &label,
            &echo_client(&echo, &echo.token_url(), &ctx),
            Write::Add,
        )
        .await;
        assert!(
            echo.token_requests() > tokens,
            "{label}: no token was requested"
        );
        assert!(
            count("GET", ZONES) > zones,
            "{label}: the API was not reached"
        );
    }

    // The edits are echoed: the staging of a TXT record and of its deletion, and of a record
    // and a deletion at record level.
    for status in [400, 403, 422, 500] {
        for write in [Write::Add, Write::Remove, Write::Set, Write::Delete] {
            let label = tag(&format!("edit {write:?}"), status);
            let ours = matches!(write, Write::Remove | Write::Delete);
            set(status, Stage::Edits, ours);
            let (method, path) = match write {
                Write::Add | Write::Set => ("PUT", RECORDS),
                Write::Remove | Write::Delete => ("DELETE", RECORD),
            };
            let before = count(method, path);
            echo_round(&label, &echo_client(&echo, &echo.token_url(), &ctx), write).await;
            assert!(
                count(method, path) > before,
                "{label}: the edit did not reach the echo"
            );
        }
    }

    // The commit and the rollback carry no credential but the token, whose spellings the rounds
    // above cover: once per renderer.
    if dialect.spelling != echo_mock::Spelling::Verbatim {
        return;
    }
    for write in [Write::Add, Write::Set] {
        let label = tag(&format!("commit {write:?}"), 400);
        set(400, Stage::Commit, false);
        let before = count("POST", COMMIT);
        echo_round(&label, &echo_client(&echo, &echo.token_url(), &ctx), write).await;
        assert_eq!(
            count("POST", COMMIT),
            before + 3,
            "{label}: the commit did not reach the echo three times"
        );
    }
    let label = tag("rollback Set", 400);
    set(400, Stage::Rollback, true);
    let before = count("POST", ROLLBACK);
    echo_round(
        &label,
        &echo_client(&echo, &echo.token_url(), &ctx),
        Write::Set,
    )
    .await;
    assert_eq!(
        count("POST", ROLLBACK),
        before + 3,
        "{label}: the rollback did not reach the echo three times"
    );
}

/// `check` and a write against an echo that quotes every request back, for every dialect and
/// the API's own failure envelope: no canary and no issued token in any error,
/// `ZoneCheck::detail` or `Debug`, and the write's error shows the redaction. Every request
/// kind reaches the echo: the token request (its form body carries all four credentials), the
/// listings, the staging of a record and of a deletion (TXT value operations and record level),
/// the commit and the rollback. One echo server per dialect; the dialects run in parallel, since
/// the redaction checks dominate the time.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn nicru_secret_echo() {
    let mut all = dialects();
    all.push(Dialect {
        name: "nicru_envelope",
        spelling: echo_mock::Spelling::Verbatim,
        render: nicru_envelope(),
    });
    let tasks: Vec<_> = all
        .into_iter()
        .map(|dialect| tokio::spawn(echo_dialect(dialect)))
        .collect();
    for task in tasks {
        if let Err(e) = task.await {
            std::panic::resume_unwind(e.into_panic());
        }
    }
}

/// A `TRACE` capture over a success, repeated 401s, a 500, an expired token and a wrong
/// password: the transport's events are there, and no canary and no issued token is.
#[tokio::test(flavor = "current_thread")]
async fn nicru_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.username = CANARY_USER.into();
    seed.password = CANARY_PASSWORD.into();
    seed.client_id = CANARY_KEY.into();
    seed.client_secret = CANARY_TOKEN.into();
    let mock = NicruMock::start(seed.clone()).await;
    let client = client_for(&mock, &seed, CANARY_PASSWORD, &context());
    let mut texts = Vec::new();

    add(&client, "v1").await.unwrap();

    mock.faults()
        .push(Fault::on("GET", ZONES).always().status(401));
    let e = add(&client, "v2").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?}"));
    mock.faults().clear();

    mock.faults().push(Fault::on("PUT", RECORDS).status(500));
    let e = add(&client, "v2").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    mock.control().expire_tokens();
    add(&client, "v2").await.unwrap();

    let wrong = client_for(&mock, &seed, "not-the-password", &context());
    let e = wrong.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?}"));
    // The user name is a setting, not a secret, and `Debug` shows the settings.
    assert_clean(
        "nicru Debug",
        &format!("{wrong:?} | {client:?}"),
        &[CANARY_PASSWORD, CANARY_KEY, CANARY_TOKEN],
    );

    let entries = capture.entries();
    assert!(
        entries.iter().any(|e| e.target == "zonewright::http"),
        "the capture holds no transport event"
    );
    texts.push(capture.text());
    for text in &texts {
        assert_clean(
            "nicru logs and errors",
            text,
            &[CANARY_USER, CANARY_PASSWORD, CANARY_KEY, CANARY_TOKEN],
        );
        assert!(
            !text.contains("nic-test-token"),
            "an issued token leaks: {text}"
        );
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request, token requests included: another
/// zone, a name that merely ends with the zone's text, the zone's text inside another name, and
/// a sibling zone.
#[tokio::test]
async fn nicru_name_outside_zone_sends_nothing() {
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
        assert_eq!(e.kind(), ErrorKind::NameOutsideZone, "{e:?}");
        let e = client
            .remove_txt_value(&zone, &name, &value)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NameOutsideZone, "{e:?}");
        let set = RrSet::new(
            name.clone(),
            RecordType::TXT,
            None,
            [value.to_data().unwrap()],
        )
        .unwrap();
        let e = client
            .set_rrset(&zone, &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NameOutsideZone, "{e:?}");
        let e = client
            .delete_rrset(&zone, &name, RecordType::TXT, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NameOutsideZone, "{e:?}");
        let e = client
            .get_rrset(&zone, &name, RecordType::TXT)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NameOutsideZone, "{e:?}");
    }
    assert!(mock.log().is_empty());
}

/// `Created`, `Appended` for a second value, then `AlreadyPresent` without a write. Each
/// change is published by a commit.
#[tokio::test]
async fn nicru_add_is_idempotent() {
    let (mock, client) = setup().await;
    assert_eq!(add(&client, "v1").await.unwrap(), AddOutcome::Created);
    assert_eq!(add(&client, "v2").await.unwrap(), AddOutcome::Appended);
    let before = writes(&mock);
    assert_eq!(
        add(&client, "v2").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(writes(&mock), before);
    assert_eq!(commits(&mock), 2);
    assert_eq!(mock.control().published_txt(REL), ["v1", "v2"]);
    assert!(!mock.control().has_changes("example.org"));
}

/// Removing an absent value next to a foreign one writes nothing; adding and removing our value
/// leaves the foreign record, its TTL, another type at the name and our value at another name
/// as they were. A single foreign value is never a reason to delete anything.
#[tokio::test]
async fn nicru_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let foreign = control.insert_record("example.org", REL, "TXT", "foreign", Some("300"));
    control.insert_record("example.org", REL, "A", "192.0.2.1", Some("600"));
    control.insert_record("example.org", "other", "TXT", "v1", None);

    assert_eq!(
        remove(&client, "v1").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 0);

    assert_eq!(add(&client, "v1").await.unwrap(), AddOutcome::Appended);
    assert_eq!(remove(&client, "v1").await.unwrap(), RemoveOutcome::Removed);

    let left = control.published(REL, "TXT");
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, foreign);
    assert_eq!(left[0].value(), "foreign");
    assert_eq!(left[0].ttl.as_deref(), Some("300"));
    assert_eq!(control.published(REL, "A").len(), 1);
    assert_eq!(control.published_txt("other"), ["v1"]);
    assert_eq!(
        remove(&client, "v1").await.unwrap(),
        RemoveOutcome::NotPresent
    );
}

/// Removing the last value deletes its record, by identifier, and reports the rrset gone.
#[tokio::test]
async fn nicru_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    add(&client, "v1").await.unwrap();
    assert_eq!(
        remove(&client, "v1").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(deletes(&mock), 1);
    let path = &mock.log().matching(Some("DELETE"), RECORD)[0].path;
    assert!(
        path.starts_with("/dns-master/services/zwservice/zones/example.org/records/"),
        "{path}"
    );
    assert!(mock.control().published_txt(REL).is_empty());
    assert!(!mock.control().has_changes("example.org"));
}

#[tokio::test]
async fn nicru_remove_is_idempotent() {
    let (mock, client) = setup().await;
    add(&client, "v1").await.unwrap();
    assert_eq!(
        remove(&client, "v1").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    let before = writes(&mock);
    assert_eq!(
        remove(&client, "v1").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), before);
}

/// If the zone holds several records with our value, removal removes all of them.
#[tokio::test]
async fn nicru_remove_deletes_every_record_with_the_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", REL, "TXT", "v1", Some("30"));
    control.insert_record("example.org", REL, "TXT", "v1", Some("30"));
    control.insert_record("example.org", REL, "TXT", "foreign", Some("30"));
    assert_eq!(remove(&client, "v1").await.unwrap(), RemoveOutcome::Removed);
    assert_eq!(deletes(&mock), 2);
    assert_eq!(control.published_txt(REL), ["foreign"]);
}

/// Two clients sharing a `Context` add to one name at once, the first edit delayed: both values
/// end up published, one created and one appended.
#[tokio::test]
async fn nicru_concurrent_adds_are_serialized() {
    let mock = Arc::new(NicruMock::start(Seed::standard()).await);
    let ctx = context();
    let first = Arc::new(client_with(&mock, &ctx));
    let second = client_with(&mock, &ctx);
    mock.faults()
        .push(Fault::on("PUT", RECORDS).delay(Duration::from_millis(300)));
    let task = {
        let first = first.clone();
        tokio::spawn(async move { add(&*first, "v1").await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    let b = add(&second, "v2").await.unwrap();
    let a = task.await.unwrap().unwrap();
    let mut outcomes = [a, b];
    outcomes.sort_by_key(|o| format!("{o:?}"));
    assert_eq!(outcomes, [AddOutcome::Appended, AddOutcome::Created]);
    let mut values = mock.control().published_txt(REL);
    values.sort();
    assert_eq!(values, ["v1", "v2"]);
}

/// Two operations on different names of one zone, from two clients sharing a `Context`: the
/// second waits for the first one's commit instead of taking its staged edit for a foreign one
/// (the zone lock), and both values are published.
#[tokio::test]
async fn nicru_parallel_operations_in_one_zone_both_succeed() {
    let mock = Arc::new(NicruMock::start(Seed::standard()).await);
    let ctx = context();
    let first = Arc::new(client_with(&mock, &ctx));
    let second = client_with(&mock, &ctx);
    mock.faults()
        .push(Fault::on("POST", COMMIT).delay(Duration::from_millis(300)));
    let task = {
        let first = first.clone();
        tokio::spawn(async move {
            first
                .add_txt_value(&zone(), &dn("a.example.org"), &txt("AAA"), None)
                .await
        })
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !mock.control().has_changes("example.org") {
        assert!(Instant::now() < deadline, "the first edit was not staged");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let b = second
        .add_txt_value(&zone(), &dn("b.example.org"), &txt("BBB"), None)
        .await
        .unwrap();
    assert_eq!(b, AddOutcome::Created);
    assert_eq!(task.await.unwrap().unwrap(), AddOutcome::Created);
    assert_eq!(mock.control().published_txt("a"), ["AAA"]);
    assert_eq!(mock.control().published_txt("b"), ["BBB"]);
    assert!(!mock.control().has_changes("example.org"));
    // One commit per operation: the second did not commit the first one's edit while the
    // first was still inside its read, edit and commit.
    assert_eq!(commits(&mock), 2);
    let log = mock.log().entries();
    let first_commit = log
        .iter()
        .position(|r| r.method == Method::POST && r.path.ends_with("/commit"))
        .unwrap();
    let staged_b = log
        .iter()
        .position(|r| r.method == Method::PUT && r.body_str().contains("<name>b</name>"))
        .unwrap();
    assert!(first_commit < staged_b, "b was staged before a's commit");
}

/// The client does not cache zones: it looks the zone up on every operation. A zone moved to
/// another service (new service, new zone identifier) between two operations is found there,
/// and a removal never reports `NotPresent` for a value that is there.
#[tokio::test]
async fn nicru_stale_zone_id() {
    let (mock, client) = setup().await;
    add(&client, "v1").await.unwrap();
    mock.control().move_zone("example.org", "newservice");
    assert_eq!(
        remove(&client, "v1").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    let path = &mock.log().matching(Some("DELETE"), RECORD)[0].path;
    assert!(path.contains("/services/newservice/"), "{path}");
    assert!(mock.control().published_txt(REL).is_empty());
}

/// Every operation is offered; what the client cannot do is refused before any request, token
/// requests included: a type outside `record_types` (`UnsupportedRecordType`, for reads and
/// writes), SOA and other read-only writes, the apex NS set, an
/// expectation about another rrset and `Expect::Absent` for a delete (`InvalidInput`).
#[tokio::test]
async fn nicru_unsupported_operations_send_nothing() {
    let (mock, client) = setup().await;
    let hinfo: RecordType = "HINFO".parse().unwrap();
    for rtype in [hinfo, RecordType::TLSA, RecordType::SSHFP] {
        let e = client.get_rrset(&zone(), &name(), rtype).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{rtype}: {e:?}");
        let e = client
            .delete_rrset(&zone(), &name(), rtype, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{rtype}: {e:?}");
    }
    let tlsa_set = RrSet::new(
        name(),
        RecordType::TLSA,
        None,
        [RecordData::parse(RecordType::TLSA, "3 1 1 0a1b").unwrap()],
    )
    .unwrap();
    let soa = rr(
        "example.org",
        RecordType::SOA,
        None,
        &["ns1.example.net. admin.example.org. 1 7200 3600 1209600 300"],
    );
    for set in [&tlsa_set, &soa] {
        let e = client
            .set_rrset(&zone(), set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{e:?}");
    }
    let e = client
        .delete_rrset(&zone(), &zone(), RecordType::SOA, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{e:?}");

    let apex_ns = rr("example.org", RecordType::NS, None, &["ns1.example.net."]);
    let www = rr("www.example.org", RecordType::A, None, &["192.0.2.1"]);
    let other = rr("other.example.org", RecordType::A, None, &["192.0.2.1"]);
    // No TTL the record model holds is outside the range: 0 to 2147483647 (observed).
    // An apex NS write is `Unsupported` since 0.5 (design section 3.4), `InvalidInput` before.
    let e = client
        .set_rrset(&zone(), &apex_ns, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(
        e.unsupported_part(),
        Some(zonewright::OperationPart::ApexNs),
        "{e:?}"
    );
    let e = client
        .set_rrset(&zone(), &www, Expect::Matches(&other))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    for (name, rtype, expect) in [
        (zone(), RecordType::NS, Expect::Any),
        (dn("www.example.org"), RecordType::A, Expect::Absent),
        (
            dn("www.example.org"),
            RecordType::A,
            Expect::Matches(&other),
        ),
    ] {
        let e = client
            .delete_rrset(&zone(), &name, rtype, expect)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{name} {rtype}: {e:?}");
    }
    assert!(mock.log().is_empty());
}

/// Retry behavior. Staging a record is sent once whatever happens: a 502, a 429, a 401 and error
/// 4097 are the operation's error, and the repeat starts with a read. Staging a deletion is sent once
/// too: the API documents no answer for a record already deleted (design section 5.3). Each commit request is sent once; the commit
/// is tried three times in all (design section 11.3).
#[tokio::test]
async fn nicru_writes_are_sent_once() {
    let (mock, client) = setup().await;
    for (i, (fault, kind)) in [
        (Fault::on("PUT", RECORDS).status(502), ErrorKind::Transient),
        (
            Fault::on("PUT", RECORDS).rate_limited("1"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("PUT", RECORDS).status(401), ErrorKind::Transient),
        (
            Fault::on("PUT", RECORDS)
                .respond(200, fail_body("4097", "Access token expired or not found")),
            ErrorKind::Transient,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        mock.faults().push(fault);
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(puts(&mock), i + 1, "{e:?}");
        assert_eq!(commits(&mock), 0, "{e:?}");
        assert!(mock.control().staged_txt(REL).is_empty());
    }
    // A staging that was not applied is applied by the operation's repeat.
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(puts(&mock), 5);

    // Staging a deletion is sent once too: the API documents no answer for a record that is
    // already deleted, so a repeat could not be read.
    for (i, (fault, kind)) in [
        (
            Fault::on("DELETE", RECORD).status(502),
            ErrorKind::Transient,
        ),
        (
            Fault::on("DELETE", RECORD).rate_limited("1"),
            ErrorKind::RateLimited,
        ),
        (
            Fault::on("DELETE", RECORD).status(401),
            ErrorKind::Transient,
        ),
        (
            Fault::on("DELETE", RECORD)
                .respond(200, fail_body("4097", "Access token expired or not found")),
            ErrorKind::Transient,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        mock.faults().push(fault);
        let e = remove(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(deletes(&mock), i + 1, "{e:?}");
        assert_eq!(mock.control().published_txt(REL), ["AAA"]);
    }
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(deletes(&mock), 5);
    add(&client, "AAA").await.unwrap();

    // A commit that keeps failing is sent three times, once per attempt, and the operation is
    // `Transient`; the staged change waits for the next operation.
    for status in [502, 429, 401] {
        let before = commits(&mock);
        let fault = if status == 429 {
            Fault::on("POST", COMMIT).always().rate_limited("1")
        } else {
            Fault::on("POST", COMMIT).always().status(status)
        };
        mock.faults().push(fault);
        let e = add(&client, "BBB").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient, "{status}: {e:?}");
        assert_eq!(commits(&mock), before + 3, "{status}");
        mock.faults().clear();
        assert_eq!(
            add(&client, "BBB").await.unwrap(),
            AddOutcome::AlreadyPresent,
            "{status}"
        );
        assert_eq!(commits(&mock), before + 4, "{status}");
        assert_eq!(mock.control().published_txt(REL), ["AAA", "BBB"]);
        remove(&client, "BBB").await.unwrap();
    }
}

/// A listing is complete or the operation fails, and nothing is written after it: a zone
/// listing without its data element, a record listing without its zone element, and a record
/// without an identifier are `Protocol` errors.
#[tokio::test]
async fn nicru_truncated_listing_fails() {
    let (mock, client) = setup().await;
    let empty = "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<response><status>success</status></response>";
    let no_zone = "<response><status>success</status><data></data></response>";
    let no_id = "<response><status>success</status><data><zone name=\"example.org\" \
                 service=\"zwservice\"><rr><name>_acme-challenge</name><type>TXT</type><txt>\
                 <string>v1</string></txt></rr></zone></data></response>";
    for fault in [
        Fault::on("GET", ZONES).respond(200, empty),
        Fault::on("GET", RECORDS).respond(200, empty),
        Fault::on("GET", RECORDS).respond(200, no_zone),
        Fault::on("GET", RECORDS).respond(200, no_id),
        Fault::on("GET", RECORDS).respond(200, "not xml"),
    ] {
        mock.faults().push(fault);
        let e = remove(&client, "v1").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
        mock.faults()
            .push(Fault::on("GET", RECORDS).respond(200, no_id));
        let e = add(&client, "v1").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
        mock.faults().clear();
    }
    assert_eq!(writes(&mock), 0);
}

/// `check` exchanges the credentials for a new token on every call, even with a valid token
/// cached, so a changed password is reported at once.
#[tokio::test]
async fn nicru_check_exercises_the_credentials() {
    let (mock, client) = setup().await;
    let report = client.check(&[zone(), dn("example.net")]).await.unwrap();
    assert!(report.credentials_verified);
    assert!(report.zones[0].found);
    assert!(report.zones[0].detail.is_none());
    assert!(!report.zones[1].found);
    assert_eq!(mock.control().tokens_issued(), 1);
    client.check(&[]).await.unwrap();
    assert_eq!(mock.control().tokens_issued(), 2);
    mock.control().set_password("changed");
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
}

// ---- Staged changes (design section 11.3) ------------------------------------------------------

/// Values are published by a commit; foreign values stay, and only our records are removed.
#[tokio::test]
async fn nicru_multi_value_commit_and_remove_only_own() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", REL, "TXT", "foreign", Some("300"));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    assert_eq!(
        add(&client, "BBB").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(control.published_txt(REL), ["foreign", "AAA", "BBB"]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(
        remove(&client, "BBB").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.published_txt(REL), ["foreign"]);
    assert_eq!(
        remove(&client, "BBB").await.unwrap(),
        RemoveOutcome::NotPresent
    );
}

/// A zone with staged changes this process did not make is refused for an add and a removal,
/// before the record listing, and nothing is staged or committed. `check` reports the zone
/// found, with a detail.
#[tokio::test]
async fn nicru_refuses_foreign_uncommitted_changes() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.stage_record("example.org", "foreign-edit", "TXT", "pending", None);
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(!e.is_retryable());
    // Before the listing: with staged changes it may not show what is published, and "not
    // there" could be a false `NotPresent`.
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 0);
    assert_eq!(writes(&mock), 0);
    assert!(control.published_txt("foreign-edit").is_empty());
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found);
    let detail = report.zones[0].detail.as_ref().unwrap();
    assert!(detail.as_str().contains("did not make"), "{detail}");
}

/// A foreign edit staged between the zone lookup and the record listing of a TXT value
/// operation, on a zone that was clean when it was looked up, is seen in the listing's
/// `has-changes`: the add and the removal are `Rejected`, nothing is staged, committed or rolled
/// back, and the foreign edit stays staged.
#[tokio::test]
async fn nicru_txt_refuses_changes_staged_after_the_zone_lookup() {
    for adding in [true, false] {
        let (mock, client) = setup().await;
        let control = mock.control();
        control.insert_record("example.org", REL, "TXT", "AAA", None);
        let hook = control.clone();
        // A hook runs before the request reaches the mock, so the zone lookup answered clean
        // and only the record listing sees the staged edit.
        mock.faults().push(
            Fault::on("GET", RECORDS)
                .run(move || {
                    hook.stage_record("example.org", "late", "TXT", "pending", None);
                })
                .pass(),
        );
        let e = if adding {
            add(&client, "BBB").await.map(drop).unwrap_err()
        } else {
            remove(&client, "AAA").await.map(drop).unwrap_err()
        };
        assert_eq!(e.kind(), ErrorKind::Rejected, "{adding}: {e:?}");
        assert!(e.to_string().contains("did not make"), "{adding}: {e}");
        assert_eq!(mock.log().count(Some("GET"), RECORDS), 1, "{adding}");
        assert_eq!(writes(&mock) + rollbacks(&mock), 0, "{adding}");
        assert_eq!(control.staged_txt(REL), ["AAA"], "{adding}");
        assert_eq!(control.published_txt(REL), ["AAA"], "{adding}");
        assert_eq!(control.staged_txt("late"), ["pending"], "{adding}");
        assert!(control.published_txt("late").is_empty(), "{adding}");
        assert!(control.has_changes("example.org"), "{adding}");
    }
}

/// A commit of our own edit that fails is tried again at once; one that fails three times
/// leaves the edit staged and the zone marked as ours, and the operation is retryable. The next
/// operation commits the edit instead of refusing the zone as one with foreign changes.
#[tokio::test]
async fn nicru_own_uncommitted_change_is_committed_not_refused() {
    let (mock, client) = setup().await;
    let control = mock.control();
    mock.faults().push(Fault::on("POST", COMMIT).status(503));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(control.published_txt(REL), ["AAA"]);
    assert_eq!(commits(&mock), 2);

    mock.faults()
        .push(Fault::on("POST", COMMIT).times(3).status(503));
    let e = add(&client, "BBB").await.unwrap_err();
    assert!(e.is_retryable(), "{e:?}");
    assert!(control.has_changes("example.org"));
    assert_eq!(control.published_txt(REL), ["AAA"]);
    let report = client.check(&[zone()]).await.unwrap();
    let detail = report.zones[0].detail.as_ref().unwrap();
    assert!(detail.as_str().contains("of this process"), "{detail}");
    // The commit ended without a known outcome, so the mark is unsure: the warning promises no
    // rollback.
    assert!(
        detail.as_str().contains("nothing is rolled back"),
        "{detail}"
    );
    assert_eq!(
        add(&client, "BBB").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(control.published_txt(REL), ["AAA", "BBB"]);
    assert!(!control.has_changes("example.org"));

    // The same for a removal.
    mock.faults()
        .push(Fault::on("POST", COMMIT).times(3).status(503));
    assert!(remove(&client, "AAA").await.unwrap_err().is_retryable());
    assert_eq!(control.published_txt(REL), ["AAA", "BBB"]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(control.published_txt(REL), ["BBB"]);
}

/// An operation dropped while its commit is in flight leaves the zone with an unconfirmed mark:
/// whether the commit was applied is unknown, so the staged changes cannot be shown to be this
/// process's. Every later operation refuses the zone, in this `Context` as in another one (as
/// after a restart), and nothing is committed; once the staged changes are committed by hand,
/// the next operation clears the mark and goes on, and a foreign edit staged after that is
/// refused, not taken for ours.
#[tokio::test]
async fn nicru_dropped_operation_leaves_the_zone_refused() {
    let (mock, client) = setup().await;
    let control = mock.control();
    mock.faults().push(
        Fault::on("POST", COMMIT)
            .delay(Duration::from_secs(2))
            .status(503),
    );
    let dropped = tokio::time::timeout(Duration::from_millis(300), add(&client, "AAA")).await;
    assert!(dropped.is_err(), "the operation was not dropped");
    assert_eq!(control.staged_txt(REL), ["AAA"]);
    assert!(control.published_txt(REL).is_empty());
    assert!(control.has_changes("example.org"));

    let other = client_with(&mock, &context());
    let e = add(&other, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.to_string().contains("cannot show"), "{e}");
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    let report = client.check(&[zone()]).await.unwrap();
    let detail = report.zones[0].detail.as_ref().unwrap();
    assert!(detail.as_str().contains("cannot show"), "{detail}");
    assert_eq!(commits(&mock), 1);
    assert!(control.published_txt(REL).is_empty());

    // Committed by hand: the zone is clean, the mark goes, the operation goes on.
    control.commit("example.org");
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    control.stage_record("example.org", "foreign-edit", "TXT", "pending", None);
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(commits(&mock), 1);
    assert!(control.published_txt("foreign-edit").is_empty());
}

/// A refusal carries the `code` attribute of the first `error` element, with status 200 and with
/// an HTTP error status; the kind does not change.
#[tokio::test]
async fn nicru_refusal_carries_the_provider_code() {
    let (mock, client) = setup().await;
    for status in [200, 400] {
        mock.faults()
            .push(Fault::on("PUT", RECORDS).respond(status, fail_body("4004", "refused")));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{status}: {e:?}");
        assert_eq!(e.provider_code().map(|c| c.as_str()), Some("4004"));
    }
    mock.faults().push(Fault::on("PUT", RECORDS).respond(
        200,
        "<response><status>fail</status><errors><error>refused</error></errors></response>",
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code(), None);
}

/// A code that echoes a credential is not carried, and the credential appears nowhere in the
/// error. The three credentials fit the code's alphabet, so only the scrubber keeps them out.
#[tokio::test]
async fn nicru_provider_code_never_carries_a_credential() {
    let (mock, client) = setup().await;
    let seed = Seed::standard();
    for secret in [&seed.password, &seed.client_id, &seed.client_secret] {
        mock.faults()
            .push(Fault::on("PUT", RECORDS).respond(200, fail_body(secret, "refused")));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
        assert_eq!(e.provider_code(), None, "{secret}");
        let text = format!("{e} | {e:?}");
        assert!(!text.contains(secret.as_str()), "{text}");
    }
}

/// A zone found without staged changes clears a stale mark: an edit that was refused, and so
/// staged nothing, must not make a later foreign edit look like ours.
#[tokio::test]
async fn nicru_stale_mark_does_not_cover_foreign_changes() {
    let (mock, client) = setup().await;
    let control = mock.control();
    mock.faults()
        .push(Fault::on("PUT", RECORDS).respond(200, fail_body("4004", "refused")));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(!control.has_changes("example.org"));
    // A clean zone clears the mark ...
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    // ... so a foreign edit staged afterwards is refused, not committed.
    control.stage_record("example.org", "foreign-edit", "TXT", "pending", None);
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(commits(&mock), 0);
    assert!(control.published_txt("foreign-edit").is_empty());
}

/// A refused edit clears the mark at once, without looking at the zone: when someone else
/// stages an edit while the refused request is answered, neither the failed operation nor the
/// next one commits it; the next one refuses the zone. Covers a staging and a deletion, each
/// refused with a `fail` answer and with an HTTP refusal.
#[tokio::test]
async fn nicru_refused_edit_clears_the_mark() {
    for (method, path, fault_status) in [
        ("PUT", RECORDS, None),
        ("PUT", RECORDS, Some(429)),
        ("DELETE", RECORD, None),
        ("DELETE", RECORD, Some(403)),
    ] {
        let (mock, client) = setup().await;
        let control = mock.control();
        if method == "DELETE" {
            add(&client, "AAA").await.unwrap();
        }
        let before = commits(&mock);
        let hook = control.clone();
        // Another writer stages an edit while the refused request is in flight.
        let fault = Fault::on(method, path).run(move || {
            hook.stage_record("example.org", "foreign-edit", "TXT", "pending", None);
        });
        let fault = match fault_status {
            None => fault.respond(200, fail_body("4004", "refused")),
            Some(429) => fault.rate_limited("1"),
            Some(status) => fault.status(status),
        };
        mock.faults().push(fault);
        let result = if method == "PUT" {
            add(&client, "AAA").await.map(drop)
        } else {
            remove(&client, "AAA").await.map(drop)
        };
        let label = format!("{method} {fault_status:?}");
        assert!(result.is_err(), "{label}");
        assert_eq!(commits(&mock), before, "{label}");
        let e = add(&client, "BBB").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{label}: {e:?}");
        assert_eq!(commits(&mock), before, "{label}");
        assert!(control.published_txt("foreign-edit").is_empty(), "{label}");
    }
}

/// An edit whose outcome is unknown (a 502, or an answer the client cannot read) is settled
/// at once by listing the zone again: staged changes there are this edit and are committed;
/// a clean zone clears the mark, so a later foreign edit is refused.
#[tokio::test]
async fn nicru_unknown_edit_outcome_is_settled() {
    // Applied, answer lost: the staging is committed by the failed operation itself.
    let (mock, client) = setup().await;
    let control = mock.control();
    let hook = control.clone();
    mock.faults().push(
        Fault::on("PUT", RECORDS)
            .run(move || {
                hook.stage_record("example.org", REL, "TXT", "AAA", Some("30"));
            })
            .status(502),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(control.published_txt(REL), ["AAA"]);
    assert!(!control.has_changes("example.org"));
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );

    // The same for a deletion.
    let hook = control.clone();
    mock.faults().push(
        Fault::on("DELETE", RECORD)
            .run(move || hook.stage_txt_deletion(REL, "AAA"))
            .status(502),
    );
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(control.published_txt(REL).is_empty());
    assert!(!control.has_changes("example.org"));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );

    // Not applied: the clean zone clears the mark, and a foreign edit staged afterwards is
    // refused. An answer with status `success` and an HTTP error status is unreadable, and
    // takes the same path.
    for fault in [
        Fault::on("PUT", RECORDS).status(502),
        Fault::on("PUT", RECORDS).respond(400, "<response><status>success</status></response>"),
    ] {
        let (mock, client) = setup().await;
        let control = mock.control();
        mock.faults().push(fault);
        let e = add(&client, "AAA").await.unwrap_err();
        assert!(
            matches!(e.kind(), ErrorKind::Transient | ErrorKind::Protocol),
            "{e:?}"
        );
        control.stage_record("example.org", "foreign-edit", "TXT", "pending", None);
        let e = add(&client, "BBB").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
        assert_eq!(commits(&mock), 0);
        assert!(control.published_txt("foreign-edit").is_empty());
    }
}

/// A successful commit clears the mark: a foreign edit staged after a completed operation is
/// refused by the next one, with no clean read in between.
#[tokio::test]
async fn nicru_successful_commit_clears_the_mark() {
    let (mock, client) = setup().await;
    let control = mock.control();
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    control.stage_record("example.org", "foreign-edit", "TXT", "pending", None);
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(commits(&mock), 1);
    assert!(control.published_txt("foreign-edit").is_empty());
}

/// A zone whose staged-change flag is missing or not `true` or `false` is an unexpected
/// answer, never "nothing staged".
#[tokio::test]
async fn nicru_has_changes_must_be_stated() {
    let (mock, client) = setup().await;
    for flag in ["", " has-changes=\"yes\""] {
        let body = format!(
            "<response><status>success</status><data><zone name=\"example.org\" \
             service=\"zwservice\" has-primary=\"true\"{flag}/></data></response>"
        );
        mock.faults()
            .push(Fault::on("GET", ZONES).respond(200, body.clone()));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{flag}: {e:?}");
        mock.faults()
            .push(Fault::on("GET", ZONES).respond(200, body));
        let e = client.check(&[zone()]).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{flag}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);
}

/// The commit attempts of one operation are spaced: three failing attempts take at least the
/// two pauses (200 ms and 400 ms).
#[tokio::test]
async fn nicru_commit_attempts_are_spaced() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("POST", COMMIT).times(3).status(503));
    let start = Instant::now();
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(
        start.elapsed() >= Duration::from_millis(600),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(commits(&mock), 3);
}

// ---- Recovery after a stop (design section 11.3) -----------------------------------------------

/// Where the operation of [`kill`] is stopped: its future dropped while one request is in flight.
#[derive(Clone, Copy, Debug)]
enum Stop {
    /// The edit is staged and its answer has not arrived: the commit was never sent.
    AfterEdit,
    /// The commit was sent and not applied; its answer has not arrived.
    DuringCommit,
    /// The commit was applied; its answer has not arrived, so the mark was never cleared.
    AfterCommit,
    /// The provider refused the commit and the rollback that followed is in flight, not
    /// applied.
    DuringRollback,
}

/// A request whose answer does not come before the operation is dropped: the connection
/// stays silent for five seconds and is then closed.
fn silent() -> Vec<(Duration, zonewright_mock::axum::body::Bytes)> {
    vec![(
        Duration::from_secs(5),
        zonewright_mock::axum::body::Bytes::new(),
    )]
}

/// Adds `AAA` at [`NAME`] with `client` and drops the operation at `stop`. The mock's state is
/// then that of a process killed at that point.
async fn kill(mock: &NicruMock, client: &Nicru, stop: Stop) {
    let control = mock.control().clone();
    match stop {
        Stop::AfterEdit => mock.faults().push(
            Fault::on("PUT", RECORDS)
                .run(move || {
                    control.stage_record("example.org", REL, "TXT", "AAA", None);
                })
                .raw(silent()),
        ),
        Stop::DuringCommit => mock.faults().push(Fault::on("POST", COMMIT).raw(silent())),
        Stop::AfterCommit => mock.faults().push(
            Fault::on("POST", COMMIT)
                .run(move || control.commit("example.org"))
                .raw(silent()),
        ),
        Stop::DuringRollback => {
            mock.faults().push(Fault::on("POST", COMMIT).respond(
                409,
                fail_body("4019", "Address record for host not found in current zone"),
            ));
            mock.faults()
                .push(Fault::on("POST", ROLLBACK).raw(silent()));
        }
    }
    let dropped = tokio::time::timeout(Duration::from_millis(500), add(client, "AAA")).await;
    assert!(dropped.is_err(), "{stop:?}: the operation was not dropped");
    mock.faults().clear();
}

/// The staged change the killed operation was making.
fn the_add() -> StagedChange {
    StagedChange::add_txt_value(name(), &txt("AAA")).unwrap()
}

/// The kill matrix: an `add_txt_value` stopped after its edit, during its commit, after its
/// commit and during the rollback of a refused commit. For each stop, on a fresh `Context` (a
/// restarted process): `staged_state` reports the zone truthfully and no mark; an operation is
/// refused with `Rejection::ForeignStagedChanges` while the zone holds staged changes (and in
/// the stopped process's own context with `Rejection::OwnStagedChangesUnknown`, its mark being
/// unconfirmed); `settle_staged` with `Rollback`, and in a second run with `CommitIf` naming the
/// operation's change, leaves the zone without staged changes; `CommitIf` never commits a
/// foreign staged edit.
#[tokio::test]
async fn nicru_recovery_kill_matrix() {
    for stop in [
        Stop::AfterEdit,
        Stop::DuringCommit,
        Stop::AfterCommit,
        Stop::DuringRollback,
    ] {
        let staged = !matches!(stop, Stop::AfterCommit);

        // Rollback.
        let (mock, client) = setup().await;
        let control = mock.control();
        kill(&mock, &client, stop).await;
        let restarted = client_with(&mock, &context());
        let state = restarted.staged_state(&zone()).await.unwrap();
        assert_eq!(state.staged, staged, "{stop:?}: {state:?}");
        assert_eq!(state.mark, None, "{stop:?}");
        let own = client.staged_state(&zone()).await.unwrap();
        if staged {
            let mark = own.mark.unwrap();
            assert!(!mark.confirmed, "{stop:?}: {mark:?}");
            let e = add(&restarted, "BBB").await.unwrap_err();
            assert_eq!(
                e.rejection(),
                Some(Rejection::ForeignStagedChanges),
                "{stop:?}: {e:?}"
            );
            let e = add(&client, "BBB").await.unwrap_err();
            assert_eq!(
                e.rejection(),
                Some(Rejection::OwnStagedChangesUnknown),
                "{stop:?}: {e:?}"
            );
            let e = restarted.list_rrsets(&zone()).await.unwrap_err();
            assert_eq!(e.rejection(), Some(Rejection::ForeignStagedChanges));
        }
        let commits_before = commits(&mock);
        let settled = restarted
            .settle_staged(&zone(), Resolution::Rollback)
            .await
            .unwrap();
        let expected = if staged {
            Settled::RolledBack
        } else {
            Settled::NothingStaged
        };
        assert_eq!(settled, expected, "{stop:?}");
        assert!(!control.has_changes("example.org"), "{stop:?}");
        assert_eq!(commits(&mock), commits_before, "{stop:?}");
        let published: &[&str] = if staged { &[] } else { &["AAA"] };
        assert_eq!(control.published_txt(REL), published, "{stop:?}");
        // The zone is usable again, in both contexts.
        assert_eq!(
            add(&restarted, "BBB").await.unwrap(),
            if staged {
                AddOutcome::Created
            } else {
                AddOutcome::Appended
            }
        );
        add(&client, "CCC").await.unwrap();

        // Conditional commit, first with a foreign edit staged beside the operation's.
        let (mock, client) = setup().await;
        let control = mock.control();
        kill(&mock, &client, stop).await;
        let foreign = control.stage_record("example.org", "foreign-edit", "TXT", "theirs", None);
        let restarted = client_with(&mock, &context());
        let e = restarted
            .settle_staged(&zone(), Resolution::CommitIf(&[the_add()]))
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{stop:?}: {e:?}");
        assert_eq!(
            e.rejection(),
            Some(Rejection::StagedChangesNotAsExpected),
            "{stop:?}"
        );
        assert!(!e.maybe_applied(), "{stop:?}");
        assert!(control.published_txt("foreign-edit").is_empty(), "{stop:?}");
        assert!(control.has_changes("example.org"), "{stop:?}");
        // Without the foreign edit the expectation holds.
        control.unstage(foreign);
        if let Stop::DuringRollback = stop {
            // The provider still refuses what is staged, as it did for the stopped operation.
            mock.faults().push(Fault::on("POST", COMMIT).respond(
                409,
                fail_body("4019", "Address record for host not found in current zone"),
            ));
        }
        let settled = restarted
            .settle_staged(&zone(), Resolution::CommitIf(&[the_add()]))
            .await;
        match stop {
            // An ordinary refusal with the provider's code; the staged edit stays, and a
            // rollback settles the zone.
            Stop::DuringRollback => {
                let e = settled.unwrap_err();
                assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
                assert_eq!(e.rejection(), None);
                assert_eq!(e.provider_code().map(|c| c.as_str()), Some("4019"));
                assert!(control.has_changes("example.org"));
                assert_eq!(
                    restarted
                        .settle_staged(&zone(), Resolution::Rollback)
                        .await
                        .unwrap(),
                    Settled::RolledBack
                );
                assert!(control.published_txt(REL).is_empty());
            }
            // The zone still shows `has-changes` after the foreign edit was taken away (the
            // mock leaves it set), and the staged zone is the published one with the value:
            // committed, also where the stopped commit had published it already.
            _ => {
                assert_eq!(settled.unwrap(), Settled::Committed, "{stop:?}");
                assert_eq!(control.published_txt(REL), ["AAA"], "{stop:?}");
            }
        }
        assert!(!control.has_changes("example.org"), "{stop:?}");
        assert!(control.published_txt("foreign-edit").is_empty(), "{stop:?}");
        let state = restarted.staged_state(&zone()).await.unwrap();
        assert!(!state.staged && state.mark.is_none(), "{stop:?}: {state:?}");
        // The stopped process's own context finds the zone clean and drops its mark.
        add(&client, "CCC").await.unwrap();
        assert_eq!(client.staged_state(&zone()).await.unwrap().mark, None);
    }
}

/// `Resolution::Commit` publishes whatever is staged, a foreign edit included; a conditional
/// commit that names a change not staged, or names a change twice, is refused with nothing
/// changed; one that names a name outside the zone sends nothing.
#[tokio::test]
async fn nicru_settle_staged_commit_and_refusals() {
    let (mock, client) = setup().await;
    let control = mock.control();
    assert_eq!(
        client
            .settle_staged(&zone(), Resolution::Commit)
            .await
            .unwrap(),
        Settled::NothingStaged
    );
    control.stage_record("example.org", REL, "TXT", "AAA", None);
    control.stage_record("example.org", "foreign-edit", "TXT", "theirs", None);
    let writes_before = writes(&mock);
    let other = StagedChange::add_txt_value(name(), &txt("BBB")).unwrap();
    for changes in [vec![other], vec![the_add(), the_add()], vec![]] {
        let e = client
            .settle_staged(&zone(), Resolution::CommitIf(&changes))
            .await
            .unwrap_err();
        assert_eq!(e.rejection(), Some(Rejection::StagedChangesNotAsExpected));
    }
    let outside = StagedChange::add_txt_value(dn("x.example.net"), &txt("AAA")).unwrap();
    let requests = mock.log().len();
    let e = client
        .settle_staged(&zone(), Resolution::CommitIf(&[outside]))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::NameOutsideZone, "{e:?}");
    assert_eq!(mock.log().len(), requests);
    assert_eq!(writes(&mock), writes_before);
    assert!(control.has_changes("example.org"));
    assert_eq!(
        client
            .settle_staged(&zone(), Resolution::Commit)
            .await
            .unwrap(),
        Settled::Committed
    );
    assert_eq!(control.published_txt(REL), ["AAA"]);
    assert_eq!(control.published_txt("foreign-edit"), ["theirs"]);
    assert!(!control.has_changes("example.org"));
}

/// A commit or rollback of `settle_staged` whose answer is lost but which was applied is
/// settled by the listing after it; one that is not applied is `Transient` and leaves the
/// staged changes as they are. `staged_state` reads only: a zone listing, nothing else.
#[tokio::test]
async fn nicru_settle_staged_attempts_and_probe() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.stage_record("example.org", REL, "TXT", "AAA", None);
    let before = mock.log().len();
    let state = client.staged_state(&zone()).await.unwrap();
    assert!(state.staged && state.mark.is_none(), "{state:?}");
    let sent: Vec<_> = mock.log().entries()[before..]
        .iter()
        .filter(|r| !r.matches(None, TOKEN))
        .cloned()
        .collect();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(sent[0].matches(Some("GET"), ZONES), "{sent:?}");

    // Every attempt unanswered, nothing applied.
    mock.faults()
        .push(Fault::on("POST", ROLLBACK).times(3).status(503));
    let e = client
        .settle_staged(&zone(), Resolution::Rollback)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert!(control.has_changes("example.org"));
    // Applied with the answer lost: settled.
    mock.lose_rollback_answers(1, 0);
    assert_eq!(
        client
            .settle_staged(&zone(), Resolution::Rollback)
            .await
            .unwrap(),
        Settled::RolledBack
    );
    assert!(!control.has_changes("example.org"));
    control.stage_record("example.org", REL, "TXT", "AAA", None);
    mock.lose_commit_answers(1, 0);
    assert_eq!(
        client
            .settle_staged(&zone(), Resolution::Commit)
            .await
            .unwrap(),
        Settled::Committed
    );
    assert_eq!(control.published_txt(REL), ["AAA"]);
}

/// The other providers have no staged state: both calls are `Unsupported` before any request.
#[tokio::test]
async fn staged_calls_are_unsupported_without_staged_changes() {
    for id in ProviderId::ALL {
        let caps = &id.meta().capabilities;
        assert_eq!(caps.staged_changes, *id == ProviderId::Nicru, "{id}");
        assert_eq!(
            caps.supports(zonewright::Operation::SettleStaged),
            caps.staged_changes
        );
        assert!(caps.check_and_list_zones_cancel_safe, "{id}");
    }
}

/// The mock twin of `live_nicru_recovery`: the same steps against the mock, with a writer
/// paced at 300 ms and a fresh `Context` for each restart.
#[tokio::test]
async fn nicru_recovery_steps_hold_against_the_mock() {
    let mock = NicruMock::start(Seed::standard()).await;
    let seed = Seed::standard();
    let mut config = settings(&mock, &seed);
    config.min_request_interval_ms = 300;
    let writer = Nicru::new(
        config,
        credentials(&seed.password, &seed.client_id, &seed.client_secret),
        &context(),
    )
    .unwrap();
    let fresh = || AnyProvider::from(client_with(&mock, &context()));
    nicru_recovery(RecoveryRun {
        writer: Arc::new(AnyProvider::from(writer)),
        fresh: &fresh,
        zone: zone(),
        name: dn("_zw-live-0000000000000001.example.org"),
        tag: "0000000000000001".to_owned(),
        poll: Duration::from_millis(20),
    })
    .await;
    let control = mock.control();
    assert!(!control.has_changes("example.org"));
    assert!(
        control
            .published_all("example.org")
            .iter()
            .all(|r| !r.name.contains("zw-live")),
        "{:?}",
        control.published_all("example.org")
    );
}

/// What [`nicru_recovery`] runs with.
struct RecoveryRun<'a> {
    /// The client whose operations are stopped: paced, so that its edit and its commit are
    /// seconds apart.
    writer: Arc<AnyProvider>,
    /// A client on a fresh `Context`: a restarted process.
    fresh: &'a (dyn Fn() -> AnyProvider + Sync),
    zone: DomainName,
    /// The name the run writes at, under the test label.
    name: DomainName,
    tag: String,
    /// How often the observer asks for the staged state.
    poll: Duration,
}

/// Runs `work` with `run.writer` in a task and aborts the task as soon as a client on a fresh
/// context sees staged changes in the zone: after the edit, before the commit the writer's
/// pacing holds back. Panics when the task ends first (the stop point was missed).
async fn stop_when_staged<F>(run: &RecoveryRun<'_>, what: &str, work: F)
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let observer = (run.fresh)();
    let task = tokio::spawn(work);
    loop {
        if task.is_finished() {
            panic!("recovery: {what}: the operation ended before the stop point");
        }
        if observer.staged_state(&run.zone).await.unwrap().staged {
            task.abort();
            break;
        }
        tokio::time::sleep(run.poll).await;
    }
    let _ = task.await;
}

/// The steps of the recovery test: an add stopped after its edit, recovered on a fresh context
/// by a conditional commit of exactly that change; a removal stopped the same way, where a
/// conditional commit naming another change is refused and a rollback settles the zone. The
/// zone must have no staged changes when the run starts.
#[allow(clippy::print_stderr)]
async fn nicru_recovery(run: RecoveryRun<'_>) {
    let zone = &run.zone;
    let name = &run.name;
    let value = txt(&format!("zw-live-{}-a", run.tag));
    let restarted = (run.fresh)();
    let state = restarted.staged_state(zone).await.unwrap();
    assert!(
        !state.staged,
        "the zone must have no staged changes: {state:?}"
    );

    // An add stopped after its edit.
    let (writer, z, n, v) = (
        run.writer.clone(),
        zone.clone(),
        name.clone(),
        value.clone(),
    );
    stop_when_staged(&run, "add", async move {
        writer.add_txt_value(&z, &n, &v, None).await
    })
    .await;
    let restarted = (run.fresh)();
    let state = restarted.staged_state(zone).await.unwrap();
    eprintln!("live: recovery: after the stopped add: {state:?}");
    assert!(state.staged && state.mark.is_none(), "{state:?}");
    common::live::stop_if_rate_refused("recovery");
    let e = restarted
        .add_txt_value(zone, name, &txt(&format!("zw-live-{}-b", run.tag)), None)
        .await
        .unwrap_err();
    assert_eq!(
        e.rejection(),
        Some(Rejection::ForeignStagedChanges),
        "{e:?}"
    );
    let add = StagedChange::add_txt_value(name.clone(), &value).unwrap();
    assert_eq!(
        restarted
            .settle_staged(zone, Resolution::CommitIf(std::slice::from_ref(&add)))
            .await
            .unwrap(),
        Settled::Committed
    );
    let published = restarted
        .get_rrset(zone, name, RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert!(
        published.contains(&value.to_data().unwrap()),
        "{published:?}"
    );

    // A removal stopped after its edit.
    let (writer, z, n, v) = (
        run.writer.clone(),
        zone.clone(),
        name.clone(),
        value.clone(),
    );
    stop_when_staged(&run, "removal", async move {
        common::live::stop_if_rate_refused("recovery");
        writer.remove_txt_value(&z, &n, &v).await
    })
    .await;
    let restarted = (run.fresh)();
    let e = restarted
        .settle_staged(zone, Resolution::CommitIf(std::slice::from_ref(&add)))
        .await
        .unwrap_err();
    eprintln!("live: recovery: a conditional commit naming another change: {e}");
    assert_eq!(e.rejection(), Some(Rejection::StagedChangesNotAsExpected));
    assert!(restarted.staged_state(zone).await.unwrap().staged);
    assert_eq!(
        restarted
            .settle_staged(zone, Resolution::Rollback)
            .await
            .unwrap(),
        Settled::RolledBack
    );
    let state = restarted.staged_state(zone).await.unwrap();
    assert!(!state.staged, "{state:?}");
    let published = restarted
        .get_rrset(zone, name, RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert!(
        published.contains(&value.to_data().unwrap()),
        "{published:?}"
    );
    common::live::stop_if_rate_refused("recovery");
    assert_eq!(
        restarted
            .remove_txt_value(zone, name, &value)
            .await
            .unwrap(),
        RemoveOutcome::RrsetDeleted
    );
}

// ---- Tokens ------------------------------------------------------------------------------------

/// An expired token (error 4097 on a listing) is replaced and the listing repeated once; an
/// HTTP 401 takes the transport's path. A wrong password is `Auth` without the password in the
/// text, and an unknown zone is `ZoneNotFound`.
#[tokio::test]
async fn nicru_token_expired_reauth_and_bad_password() {
    let (mock, client) = setup().await;
    let control = mock.control();
    add(&client, "AAA").await.unwrap();
    assert_eq!(control.tokens_issued(), 1);
    control.expire_tokens();
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    assert_eq!(control.tokens_issued(), 2);
    mock.faults().push(Fault::on("GET", ZONES).status(401));
    assert_eq!(
        add(&client, "BBB").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(control.tokens_issued(), 3);

    // The token expires between the read and the staging: not repeated, retryable.
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("PUT", RECORDS).run(move || hook.expire_tokens()));
    let e = add(&client, "CCC").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(add(&client, "CCC").await.unwrap(), AddOutcome::Appended);

    // A token that is refused as soon as it is issued is `Auth`.
    mock.faults().push(
        Fault::on("GET", ZONES)
            .times(2)
            .respond(200, fail_body("4097", "Access token expired or not found")),
    );
    let e = add(&client, "DDD").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");

    let seed = Seed::standard();
    let bad = client_for(&mock, &seed, "wrong-canary-2", &context());
    let e = add(&bad, "A").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert!(!format!("{e} {e:?} {bad:?}").contains("wrong-canary-2"));

    let e = client
        .add_txt_value(&dn("example.net"), &dn("x.example.net"), &txt("A"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");
}

// ---- Zones -------------------------------------------------------------------------------------

/// Every zone of a DNS-master service of the contract, sorted, each once; zones of a Secondary
/// service are left out. Wrong credentials are an error.
#[tokio::test]
async fn nicru_list_zones() {
    let (mock, client) = setup().await;
    mock.control()
        .insert_zone("example.net", "otherservice", true);
    mock.control()
        .insert_zone("secondary.example", "secondaryservice", false);
    let zones: Vec<DomainName> = client
        .list_zones()
        .await
        .unwrap()
        .into_iter()
        .map(|z| z.name)
        .collect();
    assert_eq!(zones, [dn("example.net"), dn("example.org")]);
    let seed = Seed::standard();
    let bad = client_for(&mock, &seed, "wrong", &context());
    assert_eq!(bad.list_zones().await.unwrap_err().kind(), ErrorKind::Auth);
}

/// A zone of a Secondary service cannot be written: `Rejected`, nothing staged, and `check`
/// reports it not found with a detail. A zone listed under two DNS-master services is a name
/// the client cannot resolve to one zone: every operation on it is `Config` with a text that
/// says so, nothing is staged, and `check` reports it not found with the same reason.
#[tokio::test]
async fn nicru_secondary_and_ambiguous_zones_are_refused() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_zone("secondary.example", "secondaryservice", false);
    let e = client
        .add_txt_value(
            &dn("secondary.example"),
            &dn("_acme-challenge.secondary.example"),
            &txt("v1"),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    control.insert_zone("example.org", "otherservice", true);
    let ambiguous = |e: Error| {
        assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
        assert!(
            e.to_string().contains("more than one DNS-master service"),
            "{e}"
        );
    };
    ambiguous(add(&client, "v1").await.unwrap_err());
    ambiguous(remove(&client, "v1").await.unwrap_err());
    ambiguous(client.list_rrsets(&zone()).await.unwrap_err());
    ambiguous(
        client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap_err(),
    );
    let set = rr(NAME, RecordType::TXT, None, &["\"v1\""]);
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
    assert_eq!(writes(&mock), 0);
    let report = client
        .check(&[dn("secondary.example"), zone()])
        .await
        .unwrap();
    for check in &report.zones {
        assert!(!check.found);
        assert!(check.detail.is_some());
    }
    let detail = report.zones[1].detail.as_ref().unwrap();
    assert!(
        detail.as_str().contains("more than one DNS-master service"),
        "{detail}"
    );
    // The name is listed once.
    let listed = client.list_zones().await.unwrap();
    assert_eq!(listed.iter().filter(|z| z.name == zone()).count(), 1);
}

/// A zone that the listing holds twice under one service is one zone, not a name that two
/// DNS-master services carry: a zone is addressed by its service and its name, so the two
/// entries are the same zone.
#[tokio::test]
async fn nicru_a_zone_listed_twice_is_one_zone() {
    let (mock, client) = setup().await;
    mock.control().insert_zone("example.org", "zwservice", true);
    assert_eq!(add(&client, "v1").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.control().published_txt(REL), ["v1"]);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found, "{:?}", report.zones[0]);
    assert!(report.zones[0].detail.is_none());
    let listed = client.list_zones().await.unwrap();
    assert_eq!(listed.iter().filter(|z| z.name == zone()).count(), 1);
    assert_eq!(
        remove(&client, "v1").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
}

// ---- Requests ----------------------------------------------------------------------------------

/// The token request is the documented password grant, form-encoded, with the application's
/// credentials in the body and no `Authorization` header; the API calls carry the token as a
/// bearer token and XML.
#[tokio::test]
async fn nicru_requests_have_the_documented_shape() {
    let (mock, client) = setup().await;
    add(&client, "v1").await.unwrap();
    let token = &mock.log().matching(Some("POST"), TOKEN)[0];
    assert_eq!(
        token.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    assert!(token.header("authorization").is_none());
    let body = token.body_str();
    for pair in [
        "grant_type=password",
        "username=123%2FNIC-REG",
        "password=test-only-password",
        "client_id=0123456789abcdef0123456789abcdef",
        "client_secret=test-only-client-secret",
        "scope=.%2B%3A%2Fdns-master%2F.%2B",
    ] {
        assert!(body.split('&').any(|p| p == pair), "{pair} in {body}");
    }

    let put = &mock.log().matching(Some("PUT"), RECORDS)[0];
    assert_eq!(
        put.path,
        "/dns-master/services/zwservice/zones/example.org/records"
    );
    assert_eq!(put.header("content-type"), Some("text/xml"));
    assert_eq!(put.header("accept"), Some("text/xml"));
    assert_eq!(put.header("authorization"), Some("Bearer nic-test-token-1"));
    let body = put.body_str();
    assert!(body.starts_with("<?xml"), "{body}");
    for part in [
        "<request><rr-list><rr>",
        "<name>_acme-challenge</name>",
        "<ttl>30</ttl>",
        "<type>TXT</type>",
        "<txt><string>v1</string></txt>",
    ] {
        assert!(body.contains(part), "{part} in {body}");
    }
    let commit = &mock.log().matching(Some("POST"), COMMIT)[0];
    assert_eq!(
        commit.path,
        "/dns-master/services/zwservice/zones/example.org/commit"
    );
    assert!(commit.body.is_empty());
}

/// TTL: a new rrset gets the caller's TTL or the configured one; a value added to an existing
/// set gets the set's smallest TTL, or none when the set states none; a TTL of 0 is sent as it
/// is; a value with a space at its edge is refused before any request. The apex is written as
/// `@`.
#[tokio::test]
async fn nicru_ttl_and_apex() {
    let (mock, client) = setup().await;
    let control = mock.control();
    client
        .add_txt_value(
            &zone(),
            &name(),
            &txt("v1"),
            Some(RrsetTtl::from_secs(120).unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(control.published(REL, "TXT")[0].ttl.as_deref(), Some("120"));

    control.insert_record("example.org", "set", "TXT", "foreign", Some("300"));
    control.insert_record("example.org", "set", "TXT", "foreign2", Some("600"));
    client
        .add_txt_value(&zone(), &dn("set.example.org"), &txt("v1"), None)
        .await
        .unwrap();
    let ours = control
        .published("set", "TXT")
        .into_iter()
        .find(|r| r.value() == "v1")
        .unwrap();
    assert_eq!(ours.ttl.as_deref(), Some("300"));

    control.insert_record("example.org", "nottl", "TXT", "foreign", None);
    client
        .add_txt_value(&zone(), &dn("nottl.example.org"), &txt("v1"), None)
        .await
        .unwrap();
    let ours = control
        .published("nottl", "TXT")
        .into_iter()
        .find(|r| r.value() == "v1")
        .unwrap();
    assert_eq!(ours.ttl, None);

    client
        .add_txt_value(&zone(), &zone(), &txt("apex"), None)
        .await
        .unwrap();
    assert_eq!(control.published_txt("@"), ["apex"]);

    // Any TTL the API takes is sent as it is (observed on 2026-12-07: 0 to 2147483647).
    client
        .add_txt_value(
            &zone(),
            &dn("zero.example.org"),
            &txt("v9"),
            Some(RrsetTtl::from_secs(0).unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(
        control.published("zero", "TXT")[0].ttl.as_deref(),
        Some("0")
    );
    let before = mock.log().len();
    // Longer than the longest value seen published (32000 octets, observed on 2026-12-08).
    let e = add(&client, &"x".repeat(32_001)).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(mock.log().len(), before);
}

/// Requests are spaced by `min_request_interval_ms`.
#[tokio::test]
async fn nicru_requests_are_paced() {
    let mock = NicruMock::start(Seed::standard()).await;
    let seed = Seed::standard();
    let mut config = settings(&mock, &seed);
    config.min_request_interval_ms = 200;
    let client = Nicru::new(
        config,
        credentials(&seed.password, &seed.client_id, &seed.client_secret),
        &context(),
    )
    .unwrap();
    let start = Instant::now();
    // The token request and the zone listing.
    client.check(&[zone()]).await.unwrap();
    assert!(start.elapsed() >= Duration::from_millis(200));
}

// ---- Configuration -----------------------------------------------------------------------------

/// `from_json` builds the client from the documented keys; a missing required key, an unknown
/// key, an invalid value and malformed credentials are `Config` errors that quote no value.
#[test]
fn nicru_configuration() {
    let ctx = context();
    let build = |settings: &str, credentials: &str| {
        AnyProvider::from_json(
            ProviderId::Nicru,
            settings,
            &SecretString::from(credentials.to_owned()),
            &ctx,
        )
    };
    let creds = r#"{"password":"pw-canary-1","client_id":"id","client_secret":"secret-canary-2"}"#;
    let ok = r#"{"username":"123/NIC-REG","base_url":"http://127.0.0.1:9/dns-master","token_url":"http://127.0.0.1:9/oauth/token"}"#;
    let client = build(ok, creds).unwrap();
    let debug = format!("{client:?}");
    assert!(debug.contains("123/NIC-REG"), "{debug}");
    assert!(!debug.contains("canary"), "{debug}");

    let e = build(r#"{"base_url":"http://127.0.0.1:9"}"#, creds).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config);
    assert!(e.to_string().contains("username"), "{e}");
    for bad in [
        r#"{"username":"u","base_url":"http://127.0.0.1:9","token_url":"http://127.0.0.1:9","unknown":"x-canary"}"#,
        r#"{"username":"u","base_url":"http://127.0.0.1:9","token_url":"http://127.0.0.1:9","ttl":2147483648}"#,
        r#"{"username":"u","base_url":"http://127.0.0.1:9","token_url":"http://127.0.0.1:9","min_request_interval_ms":70000}"#,
        r#"{"username":"u","base_url":"http://127.0.0.1:9","token_url":"http://127.0.0.1:9","scope":""}"#,
        r#"{"username":"","base_url":"http://127.0.0.1:9","token_url":"http://127.0.0.1:9"}"#,
        r#"{"username":"u","base_url":"http://user:x-canary@127.0.0.1:9","token_url":"http://127.0.0.1:9"}"#,
        r#"{"username":"u","base_url":"http://127.0.0.1:9"}"#,
    ] {
        let e = build(bad, creds).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config, "{bad}");
        assert!(!e.to_string().contains("canary"), "{e}");
    }
    for bad in [
        r#"{"password":"pw-canary-1","client_id":"id"}"#,
        r#"{"password":"","client_id":"id","client_secret":"s"}"#,
        r#"{"password":"pw-canary-1","client_id":"","client_secret":"s"}"#,
        r#"["pw-canary-1"]"#,
    ] {
        let e = build(ok, bad).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config, "{bad}");
        assert!(!e.to_string().contains("canary"), "{e}");
    }
}

/// The capabilities say what the client does: every operation, the types whose element the
/// documentation shows, SOA read only, one record per value, one commit per replacement, the
/// slow publication as the propagation timeout.
#[test]
fn nicru_capabilities_match_the_client() {
    use zonewright::{Operation, Preconditions, TtlSupport, ValueGuarantee};
    let meta = ProviderId::Nicru.meta();
    let caps = &meta.capabilities;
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
    for rtype in [
        RecordType::A,
        RecordType::AAAA,
        RecordType::CNAME,
        RecordType::DNAME,
        RecordType::MX,
        RecordType::NS,
        RecordType::PTR,
        RecordType::SRV,
        RecordType::TXT,
        "CAA".parse().unwrap(),
    ] {
        assert!(caps.can_write(rtype), "{rtype}");
    }
    assert!(caps.can_read(RecordType::SOA));
    assert!(!caps.can_write(RecordType::SOA));
    for rtype in ["HINFO", "NAPTR", "RP", "TLSA"] {
        assert!(!caps.can_read(rtype.parse().unwrap()), "{rtype}");
    }
    assert_eq!(caps.preconditions, Preconditions::ReadThenWrite);
    assert!(!caps.atomic_rrset_write);
    assert_eq!(
        caps.ttl,
        TtlSupport::PerRecord {
            min: 0,
            max: 2_147_483_647
        }
    );
    assert_eq!(caps.txt_values, ValueGuarantee::PerValue);
    assert!(!caps.txt_plain_only);
    assert_eq!(
        meta.default_propagation_timeout,
        Some(Duration::from_secs(1200))
    );
}

// ---- Record level ------------------------------------------------------------------------------

/// The TTL a new set gets when the caller gives none: the configured default.
const DEFAULT_TTL: u32 = 30;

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

/// `set` with the configured default TTL when it has none.
fn with_default_ttl(set: &RrSet) -> RrSet {
    set.clone().with_ttl(
        set.ttl()
            .or(Some(RrsetTtl::from_secs(DEFAULT_TTL).unwrap())),
    )
}

/// The zone's listing shows every record at the name, so a CNAME next to other data, or other
/// data next to a CNAME, is refused after the read and before any edit or commit (RFC 1034
/// section 3.6.2). Data at other names does not count.
#[tokio::test]
async fn nicru_cname_next_to_other_data_is_refused() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", "www", "A", "192.0.2.1", None);
    control.insert_record("example.org", "alias", "CNAME", "target.example.net.", None);
    let before = control.published_all("example.org");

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
    assert_eq!(writes(&mock), 0);
    assert_eq!(mock.log().count(Some("POST"), ROLLBACK), 0);
    assert_eq!(control.published_all("example.org"), before);
    assert!(!control.has_changes("example.org"));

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

fn rollbacks(mock: &NicruMock) -> usize {
    mock.log().count(Some("POST"), ROLLBACK)
}

/// The published records of `rel` (relative) and `rtype`, each as its fields joined by spaces,
/// sorted.
fn published(mock: &NicruMock, rel: &str, rtype: &str) -> Vec<String> {
    let mut out: Vec<String> = mock
        .control()
        .published(rel, rtype)
        .iter()
        .map(|r| r.strings.join(" "))
        .collect();
    out.sort();
    out
}

/// The zone's staged records equal its published ones (by identifier): nothing is pending.
fn settled(mock: &NicruMock) -> bool {
    let ids = |records: Vec<zonewright_mock::nicru::Record>| {
        let mut ids: Vec<u64> = records.iter().map(|r| r.id).collect();
        ids.sort_unstable();
        ids
    };
    let control = mock.control();
    !control.has_changes("example.org")
        && ids(control.staged_all("example.org")) == ids(control.published_all("example.org"))
}

/// Every supported type through set, get and list with canonical equality: the apex (written
/// `@`), an IDN name, a wildcard, a delegation, multi-value sets, a TXT value longer than one
/// string; each set is published by exactly one commit; the requests carry the documented
/// elements.
#[tokio::test]
async fn nicru_record_round_trips() {
    let (mock, client) = setup().await;
    let long = Txt::new(format!("v=DKIM1; k=rsa; p={}", "A".repeat(560)))
        .unwrap()
        .to_data()
        .unwrap();
    let long_text = long.as_str().to_owned();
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
            Some(600),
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
            "1.2.example.org",
            RecordType::PTR,
            None,
            &["host.example.net."],
        ),
        rr(
            "old.example.org",
            RecordType::DNAME,
            None,
            &["example.net."],
        ),
        rr(
            "example.org",
            RecordType::TXT,
            None,
            &[&long_text, "\"v=spf1 mx -all\""],
        ),
    ];
    for set in &sets {
        let label = format!("{} {}", set.name(), set.rtype());
        let commits_before = commits(&mock);
        assert_eq!(
            client
                .set_rrset(&zone(), set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{label}"
        );
        assert_eq!(commits(&mock), commits_before + 1, "{label}");
        assert!(settled(&mock), "{label}");
        let got = client
            .get_rrset(&zone(), set.name(), set.rtype())
            .await
            .unwrap();
        assert_eq!(got.as_ref(), Some(&with_default_ttl(set)), "{label}");
        assert!(got.unwrap().records().iter().all(RecordData::is_canonical));
        // A repeat changes nothing.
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
        assert!(listing.rrsets.contains(&with_default_ttl(set)), "{set:?}");
    }

    // What the API stores, and the requests that carried it.
    assert_eq!(published(&mock, "@", "A"), ["192.0.2.1", "192.0.2.2"]);
    assert_eq!(published(&mock, "xn--bcher-kva", "A"), ["192.0.2.3"]);
    assert_eq!(published(&mock, "*", "AAAA"), ["2001:db8::1"]);
    assert_eq!(published(&mock, "www", "CNAME"), ["target.example.net."]);
    // A name inside the zone is stored relative to it, as the live API lists it.
    assert_eq!(
        published(&mock, "@", "MX"),
        ["10 mail", "20 backup.example.net."]
    );
    assert_eq!(
        published(&mock, "_sip._tcp", "SRV"),
        ["1 5 5060 sip", "2 0 5061 sip2"]
    );
    assert_eq!(published(&mock, "1.2", "PTR"), ["host.example.net."]);
    assert_eq!(published(&mock, "old", "DNAME"), ["example.net."]);
    let control = mock.control();
    let dkim = control
        .published("@", "TXT")
        .into_iter()
        .find(|r| r.strings.len() > 1)
        .unwrap();
    assert_eq!(dkim.strings.len(), 3);
    assert!(dkim.strings.iter().all(|s| s.len() <= 255));
    assert_eq!(
        Txt::new(dkim.value()).unwrap().to_data().unwrap().as_str(),
        long_text
    );
    assert!(
        control
            .published("xn--bcher-kva", "A")
            .iter()
            .all(|r| r.ttl.as_deref() == Some("600"))
    );
    assert!(
        control
            .published("@", "MX")
            .iter()
            .all(|r| r.ttl.as_deref() == Some("30"))
    );
    let bodies: Vec<String> = mock
        .log()
        .matching(Some("PUT"), RECORDS)
        .iter()
        .map(|r| r.body_str().into_owned())
        .collect();
    for needle in [
        "<rr><name>@</name><ttl>30</ttl><type>A</type><a>192.0.2.1</a></rr>",
        "<name>xn--bcher-kva</name><ttl>600</ttl><type>A</type>",
        "<type>CNAME</type><cname><name>target.example.net.</name></cname>",
        "<type>NS</type><ns><name>ns1.example.net.</name></ns>",
        "<type>MX</type><mx><preference>10</preference><exchange><name>mail.example.org.</name>\
         </exchange></mx>",
        "<type>SRV</type><srv><priority>1</priority><weight>5</weight><port>5060</port><target>\
         <name>sip.example.org.</name></target></srv>",
        "<type>PTR</type><ptr><name>host.example.net.</name></ptr>",
        "<type>DNAME</type><dname><name>example.net.</name></dname>",
        "<type>TXT</type><txt><string>v=spf1 mx -all</string></txt>",
    ] {
        assert!(
            bodies.iter().any(|b| b.contains(needle)),
            "{needle}: {bodies:?}"
        );
    }

    // A TTL listed in BIND form reads in seconds.
    control.insert_record("example.org", "bind", "A", "192.0.2.9", Some("1h"));
    assert_eq!(
        client
            .get_rrset(&zone(), &dn("bind.example.org"), RecordType::A)
            .await
            .unwrap(),
        Some(rr(
            "bind.example.org",
            RecordType::A,
            Some(3600),
            &["192.0.2.9"]
        ))
    );
}

/// `Expect::Absent` on an existing set and `Expect::Matches` on a different or missing one are
/// `PreconditionFailed` and write nothing; an expectation that holds lets the write through.
#[tokio::test]
async fn nicru_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record("example.org", "www", "A", "192.0.2.1", Some("600"));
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
    assert_eq!(writes(&mock), 0);
    assert_eq!(rollbacks(&mock), 0);
    assert_eq!(published(&mock, "www", "A"), ["192.0.2.1"]);

    // The expectation holds, with the TTL and without one.
    let current = rr(www, RecordType::A, Some(600), &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&current))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(published(&mock, "www", "A"), ["192.0.2.7"]);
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
    assert!(settled(&mock));
}

/// `Any` replaces whatever is there, keeping the TTL of the existing set; a TTL change alone
/// stages each record again with the new TTL; a CNAME is replaced; a delete removes every
/// record and a repeat is `NotPresent`. Each change is one commit.
#[tokio::test]
async fn nicru_set_any_replaces_and_delete_converges() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record("example.org", "www", "A", "192.0.2.1", Some("600"));
    control.insert_record("example.org", "www", "A", "192.0.2.2", Some("600"));

    let next = rr(www, RecordType::A, None, &["192.0.2.2", "192.0.2.3"]);
    assert_eq!(
        client.set_rrset(&zone(), &next, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(published(&mock, "www", "A"), ["192.0.2.2", "192.0.2.3"]);
    assert!(
        control
            .published("www", "A")
            .iter()
            .all(|r| r.ttl.as_deref() == Some("600"))
    );
    assert_eq!((puts(&mock), deletes(&mock), commits(&mock)), (1, 1, 1));

    let retuned = next
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(120).unwrap()));
    assert_eq!(
        client
            .set_rrset(&zone(), &retuned, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(published(&mock, "www", "A"), ["192.0.2.2", "192.0.2.3"]);
    assert!(
        control
            .published("www", "A")
            .iter()
            .all(|r| r.ttl.as_deref() == Some("120"))
    );
    assert_eq!((puts(&mock), deletes(&mock), commits(&mock)), (3, 3, 2));
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(www), RecordType::A)
            .await
            .unwrap(),
        Some(retuned.clone())
    );

    control.insert_record(
        "example.org",
        "alias",
        "CNAME",
        "a.example.net.",
        Some("300"),
    );
    let cname = rr(
        "alias.example.org",
        RecordType::CNAME,
        None,
        &["b.example.net."],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &cname, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(published(&mock, "alias", "CNAME"), ["b.example.net."]);
    assert_eq!(commits(&mock), 3);

    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Matches(&retuned))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(published(&mock, "www", "A").is_empty());
    assert_eq!(commits(&mock), 4);
    let before = writes(&mock);
    for expect in [Expect::Any, Expect::Matches(&retuned)] {
        let result = client
            .delete_rrset(&zone(), &dn(www), RecordType::A, expect)
            .await;
        match expect {
            Expect::Any => assert_eq!(result.unwrap(), DeleteOutcome::NotPresent),
            _ => assert_eq!(result.unwrap_err().kind(), ErrorKind::PreconditionFailed),
        }
    }
    assert_eq!(writes(&mock), before);
    assert!(settled(&mock));
}

/// Values the client has no established encoding for are refused after the read, before any
/// edit: TXT that is empty, longer than 32000 octets, ends with a space, octets that are not valid UTF-8 or a control
/// character, a name with an escaped dot. The TXT value operations refuse the same values
/// before any request.
#[tokio::test]
async fn nicru_values_without_an_encoding_are_refused() {
    let (mock, client) = setup().await;
    let long = format!("\"{}\"", "x".repeat(32_001));
    let unwritable = [
        "\"\"",
        long.as_str(),
        "\"trail \"",
        "\"caf\\233\"",
        "\"tab\\009here\"",
        "\"line\\010break\"",
    ];
    for text in unwritable {
        let set = rr("www.example.org", RecordType::TXT, None, &[text]);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
    }
    let before = mock.log().len();
    for text in unwritable {
        let value = Txt::from_data(&rdata(RecordType::TXT, text)).unwrap();
        for result in [
            client
                .add_txt_value(&zone(), &name(), &value, None)
                .await
                .map(|_| ()),
            client
                .remove_txt_value(&zone(), &name(), &value)
                .await
                .map(|_| ()),
        ] {
            let e = result.unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidInput, "{text}: {e:?}");
        }
    }
    assert_eq!(mock.log().len(), before);
    for set in [rr(
        "www.example.org",
        RecordType::CNAME,
        None,
        &["a\\.b.example.net."],
    )] {
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);
    assert_eq!(rollbacks(&mock), 0);
}

/// TXT values in canonical text and the literal text of the `string` elements the client sends
/// for them, one class each of what was observed against the live API on 2026-12-07: a space,
/// `;`, a double quote, a backslash, text outside ASCII, a value wrapped in quotes, two
/// backslashes, a `\DDD` spelled literally, and a value over 255 octets (cut at 255).
fn literal_txt_forms() -> Vec<(String, Vec<String>)> {
    let long = "x".repeat(300);
    vec![
        ("\"two words\"".into(), vec!["two words".into()]),
        ("\"semi;colon k=v\"".into(), vec!["semi;colon k=v".into()]),
        ("\"a\\\"b\"".into(), vec!["a\"b".into()]),
        ("\"a\\\\b\"".into(), vec!["a\\b".into()]),
        ("\"caf\\195\\169\"".into(), vec!["café".into()]),
        (
            "\"\\\"quoted words\\\"\"".into(),
            vec!["\"quoted words\"".into()],
        ),
        ("\"a\\\\\\\\b\"".into(), vec!["a\\\\b".into()]),
        ("\"caf\\\\195\\\\169\"".into(), vec!["caf\\195\\169".into()]),
        (
            format!("\"{}\" \"{}\"", &long[..255], &long[255..]),
            vec![long[..255].to_owned(), long[255..].to_owned()],
        ),
    ]
}

/// Each observed form is written literally at the record level, one record per value: the
/// mock stores the strings as sent (`a&quot;b` in the request body for `a"b`), the set reads
/// back equal, and a second write changes nothing. The TXT value operations add and remove
/// the same values with the same strings.
#[tokio::test]
async fn nicru_txt_values_are_written_literally() {
    let (mock, client) = setup().await;
    let forms = literal_txt_forms();
    let set = rr(
        "www.example.org",
        RecordType::TXT,
        Some(300),
        &forms.iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>(),
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let mut stored: Vec<Vec<String>> = mock
        .control()
        .published("www", "TXT")
        .into_iter()
        .map(|r| r.strings)
        .collect();
    stored.sort();
    let mut expected: Vec<Vec<String>> = forms.iter().map(|(_, s)| s.clone()).collect();
    expected.sort();
    assert_eq!(stored, expected);
    assert!(
        mock.log()
            .matching(Some("PUT"), RECORDS)
            .iter()
            .any(|sent| String::from_utf8_lossy(&sent.body).contains("<string>a&quot;b</string>"))
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &dn("www.example.org"), RecordType::TXT)
            .await
            .unwrap(),
        Some(set.clone())
    );
    let before = writes(&mock);
    assert_eq!(
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), before);
    assert_eq!(
        client
            .delete_rrset(&zone(), set.name(), RecordType::TXT, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );

    for (text, strings) in &forms {
        let value = Txt::from_data(&rdata(RecordType::TXT, text)).unwrap();
        assert_eq!(
            client
                .add_txt_value(&zone(), &name(), &value, None)
                .await
                .unwrap(),
            AddOutcome::Created,
            "{text}"
        );
        let stored: Vec<Vec<String>> = mock
            .control()
            .published(REL, "TXT")
            .into_iter()
            .map(|r| r.strings)
            .collect();
        assert_eq!(stored, std::slice::from_ref(strings), "{text}");
        assert_eq!(
            client
                .add_txt_value(&zone(), &name(), &value, None)
                .await
                .unwrap(),
            AddOutcome::AlreadyPresent,
            "{text}"
        );
        assert_eq!(
            client
                .remove_txt_value(&zone(), &name(), &value)
                .await
                .unwrap(),
            RemoveOutcome::RrsetDeleted,
            "{text}"
        );
    }
    assert!(settled(&mock));
}

/// Everything the API lists is reported: canonical sets, SOA and the apex NS set, data that
/// does not parse as non-canonical members (a host name stated as `@`, an address
/// that is none, the types without a canonical form), and what cannot be an rrset in
/// `skipped` (a type whose element no source shows, an unknown type name, an invalid owner
/// name). A listed set with a non-canonical member can be written back with a member added.
#[tokio::test]
async fn nicru_listing_reports_skipped_sets() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record(
        "example.org",
        "@",
        "SOA",
        "ns3-l2.nic.ru. dns.nic.ru. 2011112002 1440 3600 2592000 600",
        None,
    );
    control.insert_record("example.org", "@", "NS", "ns3-l2.nic.ru.", None);
    control.insert_record("example.org", "@", "NS", "ns4-l2.nic.ru.", None);
    control.insert_record("example.org", "rel", "MX", "10 @", Some("300"));
    control.insert_raw(
        "example.org",
        "odd",
        "A",
        "<a>not-an-address</a>",
        Some("300"),
    );
    control.insert_record("example.org", "hw", "HINFO", "PC-Intel RUEL", Some("300"));
    control.insert_raw(
        "example.org",
        "@",
        "CAA",
        "<caa><flags>0</flags><tag>issue</tag></caa>",
        None,
    );
    control.insert_raw("example.org", "x", "FOO", "<foo>1</foo>", None);
    control.insert_raw("example.org", "bad name", "A", "<a>192.0.2.1</a>", None);

    let listing = client.list_rrsets(&zone()).await.unwrap();
    let find = |owner: &str, rtype: &str| {
        let rtype: RecordType = rtype.parse().unwrap();
        listing
            .rrsets
            .iter()
            .find(|s| s.name() == &dn(owner) && s.rtype() == rtype)
            .unwrap_or_else(|| panic!("{owner} {rtype}: {:?}", listing.rrsets))
            .clone()
    };
    assert_eq!(
        find("example.org", "SOA").records(),
        [rdata(
            RecordType::SOA,
            "ns3-l2.nic.ru. dns.nic.ru. 2011112002 1440 3600 2592000 600"
        )]
    );
    assert_eq!(find("example.org", "NS").records().len(), 2);
    // `@` inside a value is the zone itself (observed on 2026-12-07).
    let mx = find("rel.example.org", "MX");
    assert_eq!(mx.records(), [rdata(RecordType::MX, "10 example.org.")]);
    let odd = find("odd.example.org", "A");
    assert!(!odd.records()[0].is_canonical());
    let hw = find("hw.example.org", "HINFO");
    assert_eq!(hw.records()[0].as_str(), "PC-Intel RUEL");
    assert!(!hw.records()[0].is_canonical());
    // A CAA element without its value: a CAA set of non-canonical data.
    let caa = find("example.org", "CAA");
    assert!(!caa.records()[0].is_canonical());
    assert_eq!(listing.rrsets.len(), 6, "{:?}", listing.rrsets);

    let mut skipped: Vec<(String, String, SkipReason)> = listing
        .skipped
        .iter()
        .map(|s| (s.name.to_string(), s.type_name.clone(), s.reason))
        .collect();
    skipped.sort_by(|a, b| a.1.cmp(&b.1));
    assert_eq!(
        skipped,
        [
            (
                "example.org.".to_owned(),
                "A".to_owned(),
                SkipReason::UnsupportedName
            ),
            (
                "x.example.org.".to_owned(),
                "FOO".to_owned(),
                SkipReason::UnknownType
            ),
        ]
    );

    // The listed MX set, written back with a member added: the non-canonical record stays as it
    // is, the new one is staged, nothing is deleted.
    let wider = RrSet::new(
        mx.name().clone(),
        RecordType::MX,
        None,
        mx.records()
            .iter()
            .cloned()
            .chain([rdata(RecordType::MX, "20 backup.example.net.")]),
    )
    .unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &wider, Expect::Matches(&mx))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!((puts(&mock), deletes(&mock)), (1, 0));
    assert_eq!(
        published(&mock, "rel", "MX"),
        ["10 @", "20 backup.example.net."]
    );
    // The listed set with its non-canonical member is unchanged; a non-canonical member the
    // zone does not hold is refused before any edit.
    assert_eq!(
        client
            .set_rrset(&zone(), &odd.clone().with_ttl(None), Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    let foreign: RrSet = serde_json::from_value(serde_json::json!({
        "name": "odd.example.org.", "type": "A", "ttl": null,
        "records": [{"raw": "also-not-an-address"}]
    }))
    .unwrap();
    let e = client
        .set_rrset(&zone(), &foreign, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!((puts(&mock), deletes(&mock)), (1, 0));
}

/// A foreign CAA value with a space at an end is read with that space, as non-canonical data,
/// not as the value without it: asking for the value without the space is not `Unchanged`.
/// Indentation around the value (a line break and spaces) is not part of it.
#[tokio::test]
async fn nicru_reads_a_caa_value_with_its_spaces() {
    let caa: RecordType = "CAA".parse().unwrap();
    let wanted = rr(
        "caa.example.org",
        caa,
        None,
        &["0 issue \"ca.example.net\""],
    );
    for value in [" ca.example.net", "ca.example.net "] {
        let (mock, client) = setup().await;
        let element = format!("<caa><flags>0</flags><tag>issue</tag><value>{value}</value></caa>");
        mock.control()
            .insert_raw("example.org", "caa", "CAA", &element, Some("300"));
        let read = client
            .get_rrset(&zone(), &dn("caa.example.org"), caa)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.records().len(), 1, "{value:?}");
        assert!(!read.records()[0].is_canonical(), "{value:?}: {read:?}");
        let outcome = client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap();
        assert_ne!(outcome, SetOutcome::Unchanged, "{value:?}");
        assert!(writes(&mock) > 0, "{value:?}");
    }
    let (mock, client) = setup().await;
    mock.control().insert_raw(
        "example.org",
        "caa",
        "CAA",
        "<caa><flags>0</flags><tag>issue</tag><value>\n    ca.example.net\n  </value></caa>",
        Some("300"),
    );
    let read = client
        .get_rrset(&zone(), &dn("caa.example.org"), caa)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records(), [rdata(caa, "0 issue \"ca.example.net\"")]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), 0);
}

/// A record listing is complete or the operation fails, and nothing is written after it: a
/// listing without its zone element, a record without an identifier, an unclear `has-changes`,
/// and a zone listing without its data element are `Protocol` errors.
#[tokio::test]
async fn nicru_truncated_rrset_listing_fails() {
    let (mock, client) = setup().await;
    let set = rr("www.example.org", RecordType::A, None, &["192.0.2.1"]);
    let no_zone = "<response><status>success</status><data></data></response>";
    let no_id = "<response><status>success</status><data><zone name=\"example.org\" \
                 service=\"zwservice\" has-changes=\"false\"><rr><name>www</name><type>A</type>\
                 <a>192.0.2.1</a></rr></zone></data></response>";
    let unclear = "<response><status>success</status><data><zone name=\"example.org\" \
                   service=\"zwservice\" has-changes=\"maybe\"></zone></data></response>";
    let empty = "<response><status>success</status></response>";
    for fault in [
        Fault::on("GET", RECORDS).always().respond(200, no_zone),
        Fault::on("GET", RECORDS).always().respond(200, no_id),
        Fault::on("GET", RECORDS).always().respond(200, unclear),
        Fault::on("GET", ZONES).always().respond(200, empty),
    ] {
        mock.faults().push(fault);
        let e = client.list_rrsets(&zone()).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
        let e = client
            .get_rrset(&zone(), &dn("www.example.org"), RecordType::A)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
        mock.faults().clear();
    }
    assert_eq!(writes(&mock), 0);
}

/// A zone with staged changes is not read, since the record listing could show them as if
/// published, and not written: foreign staged changes, and a foreign edit staged between the
/// zone lookup and the record listing, are `Rejected` with nothing written.
#[tokio::test]
async fn nicru_staged_changes_block_record_operations() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", "www", "A", "192.0.2.1", None);
    let www = dn("www.example.org");
    let set = rr("www.example.org", RecordType::A, None, &["192.0.2.2"]);
    control.stage_record("example.org", "foreign-edit", "A", "192.0.2.9", None);
    for _ in 0..2 {
        assert_eq!(
            client.list_rrsets(&zone()).await.unwrap_err().kind(),
            ErrorKind::Rejected
        );
        assert_eq!(
            client
                .get_rrset(&zone(), &www, RecordType::A)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::Rejected
        );
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Any)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::Rejected
        );
        assert_eq!(
            client
                .delete_rrset(&zone(), &www, RecordType::A, Expect::Any)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::Rejected
        );
    }
    assert_eq!(writes(&mock) + rollbacks(&mock), 0);
    assert!(control.published("foreign-edit", "A").is_empty());
    // The zone lookup alone decides when the record listing does not state `has-changes`.
    let silent = "<response><status>success</status><data><zone name=\"example.org\" \
                  service=\"zwservice\"><rr id=\"1\"><name>www</name><type>A</type>\
                  <a>192.0.2.1</a></rr></zone></data></response>";
    mock.faults()
        .push(Fault::on("GET", RECORDS).always().respond(200, silent));
    assert_eq!(
        client.list_rrsets(&zone()).await.unwrap_err().kind(),
        ErrorKind::Rejected
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &www, RecordType::A)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::Rejected
    );
    mock.faults().clear();

    // Staged while the operation reads (between its zone lookup and its record listing), for a
    // write and for a listing, each on a zone that was clean when it was looked up.
    for listing in [false, true] {
        let (mock, client) = setup().await;
        let control = mock.control();
        control.insert_record("example.org", "www", "A", "192.0.2.1", None);
        let hook = control.clone();
        mock.faults().push(
            Fault::on("GET", RECORDS)
                .run(move || {
                    hook.stage_record("example.org", "late", "A", "192.0.2.8", None);
                })
                .pass(),
        );
        let e = if listing {
            client.list_rrsets(&zone()).await.unwrap_err()
        } else {
            client
                .set_rrset(&zone(), &set, Expect::Any)
                .await
                .unwrap_err()
        };
        assert_eq!(e.kind(), ErrorKind::Rejected, "{listing}: {e:?}");
        assert_eq!(writes(&mock) + rollbacks(&mock), 0);
        assert_eq!(published(&mock, "www", "A"), ["192.0.2.1"]);
    }
}

/// A replacement that fails part-way is never published: its staged edits are rolled back, the
/// published set stays the old one, and a repeat converges with one commit. Covered: an unknown
/// outcome of the second staging, a refused deletion after the stagings, a CNAME whose old
/// record's deletion is staged when the new record is refused, and an operation dropped
/// between two edits, which leaves the zone refused until it is rolled back by hand. An edit
/// refused before anything was staged rolls nothing back.
#[tokio::test]
async fn nicru_failed_replacement_is_never_published() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record("example.org", "www", "A", "192.0.2.1", Some("300"));
    control.insert_record("example.org", "www", "A", "192.0.2.2", Some("300"));
    let wanted = rr(www, RecordType::A, None, &["192.0.2.3", "192.0.2.4"]);
    let refused = fail_body("4004", "refused");
    for (i, fault) in [
        Fault::on("PUT", RECORDS).skip(1).status(502),
        Fault::on("DELETE", RECORD).respond(200, refused.clone()),
    ]
    .into_iter()
    .enumerate()
    {
        mock.faults().push(fault);
        let e = client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap_err();
        assert!(
            matches!(e.kind(), ErrorKind::Transient | ErrorKind::Rejected),
            "{e:?}"
        );
        assert_eq!(rollbacks(&mock), i + 1);
        assert_eq!(commits(&mock), 0);
        assert_eq!(published(&mock, "www", "A"), ["192.0.2.1", "192.0.2.2"]);
        assert!(settled(&mock));
    }
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(commits(&mock), 1);
    assert_eq!(published(&mock, "www", "A"), ["192.0.2.3", "192.0.2.4"]);

    // A CNAME: the old record's deletion is staged first, then the new record is refused.
    control.insert_record("example.org", "alias", "CNAME", "a.example.net.", None);
    mock.faults()
        .push(Fault::on("PUT", RECORDS).respond(200, refused.clone()));
    let cname = rr(
        "alias.example.org",
        RecordType::CNAME,
        None,
        &["b.example.net."],
    );
    let e = client
        .set_rrset(&zone(), &cname, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(rollbacks(&mock), 3);
    assert_eq!(published(&mock, "alias", "CNAME"), ["a.example.net."]);
    assert!(settled(&mock));

    // Refused before anything was staged: nothing to roll back, and the mark is cleared, so a
    // foreign edit staged afterwards is refused rather than taken for ours.
    mock.faults()
        .push(Fault::on("PUT", RECORDS).respond(200, refused));
    let e = client
        .set_rrset(
            &zone(),
            &rr("new.example.org", RecordType::A, None, &["192.0.2.5"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(rollbacks(&mock), 3);
    control.stage_record("example.org", "foreign-edit", "A", "192.0.2.9", None);
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!((commits(&mock), rollbacks(&mock)), (1, 3));

    // Dropped between the two stagings: the next operation rolls the first one back.
    let mock = Arc::new(NicruMock::start(Seed::standard()).await);
    let ctx = context();
    let first = Arc::new(client_with(&mock, &ctx));
    let control = mock.control().clone();
    control.insert_record("example.org", "www", "A", "192.0.2.1", None);
    mock.faults().push(
        Fault::on("PUT", RECORDS)
            .skip(1)
            .delay(Duration::from_secs(5))
            .pass(),
    );
    let task = {
        let first = first.clone();
        let wanted = wanted.clone();
        tokio::spawn(async move { first.set_rrset(&zone(), &wanted, Expect::Any).await })
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while puts(&mock) < 2 {
        assert!(Instant::now() < deadline, "the second staging was not sent");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    task.abort();
    let _ = task.await;
    assert!(control.has_changes("example.org"));
    mock.faults().clear();
    // The outcome of the second staging is unknown and no listing settled it: the next
    // operation can tell the staged changes from someone else's no better than a stranger, so
    // it refuses the zone and neither commits nor rolls back.
    let second = client_with(&mock, &ctx);
    let e = second
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!((commits(&mock), rollbacks(&mock)), (0, 0));
    assert_eq!(published(&mock, "www", "A"), ["192.0.2.1"]);
    // Rolled back by hand: the next operation goes on.
    control.rollback("example.org");
    second
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap();
    assert_eq!(rollbacks(&mock), 0);
    assert_eq!(published(&mock, "www", "A"), ["192.0.2.1"]);
    assert_eq!(control.published_txt(REL), ["AAA"]);
    assert!(settled(&mock));
}

/// A commit that keeps failing leaves the complete change staged and marked for a commit: the
/// next operation publishes it. A rollback that keeps failing leaves the zone marked for a
/// rollback: the next operation, here a TXT value operation, rolls back first, and the
/// half-applied replacement is never published.
#[tokio::test]
async fn nicru_failed_commit_and_rollback_are_settled_by_the_next_operation() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record("example.org", "www", "A", "192.0.2.1", Some("300"));
    let wanted = rr(www, RecordType::A, None, &["192.0.2.2"]);
    mock.faults()
        .push(Fault::on("POST", COMMIT).always().status(502));
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(commits(&mock), 3);
    assert_eq!(published(&mock, "www", "A"), ["192.0.2.1"]);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found);
    assert!(report.zones[0].detail.is_some());
    mock.faults().clear();
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!((commits(&mock), rollbacks(&mock)), (4, 0));
    assert_eq!(published(&mock, "www", "A"), ["192.0.2.2"]);
    assert!(settled(&mock));

    let next = rr(www, RecordType::A, None, &["192.0.2.3"]);
    mock.faults()
        .push(Fault::on("DELETE", RECORD).respond(200, fail_body("4004", "refused")));
    mock.faults()
        .push(Fault::on("POST", ROLLBACK).always().status(403));
    let e = client
        .set_rrset(&zone(), &next, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(rollbacks(&mock), 3);
    assert!(control.has_changes("example.org"));
    mock.faults().clear();
    // A read settles this process's own leftovers first, as a write does: here it rolls the
    // half-applied replacement back and then lists the published records.
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(rollbacks(&mock), 4);
    assert!(settled(&mock));
    assert!(listing.rrsets.contains(&with_default_ttl(&rr(
        www,
        RecordType::A,
        Some(300),
        &["192.0.2.2"]
    ))));
    add(&client, "AAA").await.unwrap();
    assert_eq!((commits(&mock), rollbacks(&mock)), (5, 4));
    assert_eq!(published(&mock, "www", "A"), ["192.0.2.2"]);
    assert_eq!(control.published_txt(REL), ["AAA"]);
    assert!(settled(&mock));
}

/// `get_rrset` and `list_rrsets` settle this process's own staged changes before they read:
/// a complete change whose commit failed is committed, a half-applied one rolled back. Staged
/// changes this process did not make are still refused.
#[tokio::test]
async fn nicru_reads_settle_own_leftovers() {
    let www = "www.example.org";
    let wanted = rr(www, RecordType::A, None, &["192.0.2.2"]);
    for read_with_get in [true, false] {
        let (mock, client) = setup().await;
        let control = mock.control();
        control.insert_record("example.org", "www", "A", "192.0.2.1", Some("300"));
        mock.faults()
            .push(Fault::on("POST", COMMIT).always().status(502));
        let e = client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
        assert_eq!(commits(&mock), 3);
        mock.faults().clear();
        let expected = rr(www, RecordType::A, Some(300), &["192.0.2.2"]);
        if read_with_get {
            assert_eq!(
                client
                    .get_rrset(&zone(), &dn(www), RecordType::A)
                    .await
                    .unwrap(),
                Some(expected)
            );
        } else {
            let listing = client.list_rrsets(&zone()).await.unwrap();
            assert!(listing.rrsets.contains(&expected), "{listing:?}");
        }
        assert_eq!((commits(&mock), rollbacks(&mock)), (4, 0));
        assert!(settled(&mock));

        // A foreign staged edit is refused by both reads and never committed.
        control.stage_record("example.org", "foreign-edit", "A", "192.0.2.9", None);
        assert_eq!(
            client
                .get_rrset(&zone(), &dn(www), RecordType::A)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::Rejected
        );
        assert_eq!(
            client.list_rrsets(&zone()).await.unwrap_err().kind(),
            ErrorKind::Rejected
        );
        assert_eq!((commits(&mock), rollbacks(&mock)), (4, 0));
        assert!(published(&mock, "foreign-edit", "A").is_empty());
    }
}

/// A read whose settling commit of this process's leftovers fails says whether that commit may
/// have been carried out: `maybe_applied` is false when every attempt was refused by its answer,
/// and true when any attempt, not only the last, got an answer that leaves the outcome open. A
/// write that settles the same leftovers says true either way: it is a write.
#[tokio::test]
async fn nicru_a_read_that_settles_leftovers_says_whether_its_commit_may_have_applied() {
    let www = "www.example.org";
    let wanted = rr(www, RecordType::A, None, &["192.0.2.2"]);
    // A refusal by its HTTP status: nic.ru's own refusals come with status 200, which leaves
    // the outcome of a write open (design section 5.3).
    let refused = || Fault::on("POST", COMMIT).always().status(403);
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", "www", "A", "192.0.2.1", Some("300"));
    mock.faults()
        .push(Fault::on("POST", COMMIT).always().status(502));
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(commits(&mock), 3);

    // Every attempt refused: the read changed nothing.
    mock.faults().clear();
    mock.faults().push(refused());
    for read_with_get in [true, false] {
        let e = if read_with_get {
            client
                .get_rrset(&zone(), &dn(www), RecordType::A)
                .await
                .unwrap_err()
        } else {
            client.list_rrsets(&zone()).await.unwrap_err()
        };
        assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
        assert!(!e.maybe_applied(), "{e:?}");
    }
    assert_eq!(commits(&mock), 9);
    assert!(control.has_changes("example.org"));

    // The first attempt answered 502, the others refused: the outcome is open.
    mock.faults().clear();
    mock.faults().push(Fault::on("POST", COMMIT).status(502));
    mock.faults().push(refused());
    let e = client
        .get_rrset(&zone(), &dn(www), RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(commits(&mock), 12);

    // A write that settles the leftovers first.
    mock.faults().clear();
    mock.faults().push(refused());
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(commits(&mock), 15);
    assert_eq!(published(&mock, "www", "A"), ["192.0.2.1"]);
}

/// When every commit attempt fails but one of them was applied (its answer lost), the zone is
/// listed once more and, being clean, loses its mark: a foreign edit staged before the next
/// operation is refused, not committed as ours.
#[tokio::test]
async fn nicru_lost_commit_answer_clears_the_mark() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let hook = control.clone();
    mock.faults().push(
        Fault::on("POST", COMMIT)
            .always()
            .run(move || hook.commit("example.org"))
            .status(502),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(commits(&mock), 3);
    assert_eq!(control.published_txt(REL), ["AAA"]);
    assert!(!control.has_changes("example.org"));
    mock.faults().clear();
    control.stage_record("example.org", "foreign-edit", "TXT", "pending", None);
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(commits(&mock), 3);
    assert!(control.published_txt("foreign-edit").is_empty());
}

/// The first edit of a record-level operation whose outcome is unknown (here applied, its
/// answer lost) is not taken for refused: the operation rolls the zone back, so the staged
/// edit is neither published nor left behind unmarked.
#[tokio::test]
async fn nicru_unknown_first_edit_is_rolled_back() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let hook = control.clone();
    mock.faults().push(
        Fault::on("PUT", RECORDS)
            .run(move || {
                hook.stage_record("example.org", "www", "A", "192.0.2.1", Some("30"));
            })
            .status(502),
    );
    let wanted = rr("www.example.org", RecordType::A, None, &["192.0.2.1"]);
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!((commits(&mock), rollbacks(&mock)), (0, 1));
    assert!(published(&mock, "www", "A").is_empty());
    assert!(settled(&mock));
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    assert_eq!(published(&mock, "www", "A"), ["192.0.2.1"]);
}

/// A staging answered 502 without being applied, and the listing that
/// should settle it fails as well, leave an unconfirmed rollback mark on a clean zone. A foreign
/// edit staged afterwards is never rolled back: reads and writes refuse the zone. Once the zone
/// is clean again the mark goes, and a later foreign edit is refused as foreign.
#[tokio::test]
async fn nicru_unconfirmed_rollback_mark_is_not_acted_on() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = dn("www.example.org");
    control.insert_record("example.org", "www", "A", "192.0.2.1", None);
    mock.fail_creates_unapplied(1, 3);
    let wanted = rr("www.example.org", RecordType::A, None, &["192.0.2.2"]);
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(!control.has_changes("example.org"));

    control.stage_record("example.org", "foreign-edit", "A", "192.0.2.9", None);
    let e = client
        .get_rrset(&zone(), &www, RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.to_string().contains("cannot show"), "{e}");
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    let report = client.check(&[zone()]).await.unwrap();
    let detail = report.zones[0].detail.as_ref().unwrap();
    assert!(detail.as_str().contains("cannot show"), "{detail}");
    assert_eq!((commits(&mock), rollbacks(&mock)), (0, 0));
    assert_eq!(control.staged("foreign-edit", "A").len(), 1);
    assert_eq!(puts(&mock), 1);

    // The other writer commits: the zone is clean, a read clears the mark.
    control.commit("example.org");
    assert_eq!(
        client
            .get_rrset(&zone(), &www, RecordType::A)
            .await
            .unwrap()
            .unwrap()
            .records()
            .len(),
        1
    );
    control.stage_record("example.org", "foreign-two", "A", "192.0.2.10", None);
    let e = client
        .get_rrset(&zone(), &www, RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    let report = client.check(&[zone()]).await.unwrap();
    let detail = report.zones[0].detail.as_ref().unwrap();
    assert!(detail.as_str().contains("did not make"), "{detail}");
    assert_eq!((commits(&mock), rollbacks(&mock)), (0, 0));
}

/// Every commit attempt is applied with its answer lost, and the listing
/// after the last attempt fails as well, so the zone is clean but keeps an unconfirmed commit
/// mark. Another writer then stages the deletion of a published TXT record: neither a read nor
/// a write commits it. Covered for a TXT value operation and for a record-level write.
#[tokio::test]
async fn nicru_unconfirmed_commit_mark_is_not_acted_on() {
    for record_level in [false, true] {
        let (mock, client) = setup().await;
        let control = mock.control();
        control.insert_record("example.org", "other", "TXT", "keep", None);
        mock.lose_commit_answers(3, 3);
        let e = if record_level {
            client
                .set_rrset(
                    &zone(),
                    &rr("www.example.org", RecordType::A, None, &["192.0.2.1"]),
                    Expect::Any,
                )
                .await
                .unwrap_err()
        } else {
            add(&client, "AAA").await.unwrap_err()
        };
        assert_eq!(e.kind(), ErrorKind::Transient, "{record_level}: {e:?}");
        assert_eq!(commits(&mock), 3, "{record_level}");
        assert!(!control.has_changes("example.org"), "{record_level}");

        control.stage_txt_deletion("other", "keep");
        let e = client.list_rrsets(&zone()).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{record_level}: {e:?}");
        let e = client
            .get_rrset(&zone(), &dn("other.example.org"), RecordType::TXT)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{record_level}: {e:?}");
        let e = add(&client, "BBB").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{record_level}: {e:?}");
        let e = client
            .delete_rrset(&zone(), &dn("www.example.org"), RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{record_level}: {e:?}");
        assert_eq!((commits(&mock), rollbacks(&mock)), (3, 0), "{record_level}");
        assert_eq!(control.published_txt("other"), ["keep"], "{record_level}");
        assert!(control.has_changes("example.org"), "{record_level}");
    }
}

/// A rollback applied with its answer lost, every attempt, leaves a clean zone: the listing
/// after the last attempt clears the mark, so a foreign edit staged afterwards is refused, not
/// rolled back. When that listing fails too, the mark stays unconfirmed and the foreign edit is
/// refused as well.
#[tokio::test]
async fn nicru_lost_rollback_answer_clears_the_mark() {
    for failing_listings in [0, 3] {
        let (mock, client) = setup().await;
        let control = mock.control();
        let www = dn("www.example.org");
        control.insert_record("example.org", "www", "A", "192.0.2.1", None);
        mock.faults()
            .push(Fault::on("DELETE", RECORD).respond(200, fail_body("4004", "refused")));
        mock.lose_rollback_answers(3, failing_listings);
        let wanted = rr("www.example.org", RecordType::A, None, &["192.0.2.2"]);
        let e = client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap_err();
        let label = format!("listings failing: {failing_listings}");
        assert_eq!(e.kind(), ErrorKind::Transient, "{label}: {e:?}");
        assert_eq!(rollbacks(&mock), 3, "{label}");
        assert!(settled(&mock), "{label}");
        assert_eq!(published(&mock, "www", "A"), ["192.0.2.1"], "{label}");

        control.stage_record("example.org", "foreign-edit", "A", "192.0.2.9", None);
        let e = client
            .get_rrset(&zone(), &www, RecordType::A)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{label}: {e:?}");
        let e = client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{label}: {e:?}");
        let expected = if failing_listings == 0 {
            "did not make"
        } else {
            "cannot show"
        };
        assert!(e.to_string().contains(expected), "{label}: {e}");
        assert_eq!((commits(&mock), rollbacks(&mock)), (0, 3), "{label}");
        assert_eq!(control.staged("foreign-edit", "A").len(), 1, "{label}");
    }
}

/// Settling a confirmed mark unconfirms it before the first attempt: when the commit (or
/// rollback) that settles it is applied with its answer lost and the listing after it fails, a
/// foreign edit staged afterwards is refused, not committed (or rolled back) as ours.
#[tokio::test]
async fn nicru_settling_a_confirmed_mark_unconfirms_it_first() {
    // A confirmed commit mark: every commit attempt fails, the listing after them succeeds.
    let (mock, client) = setup().await;
    let control = mock.control();
    mock.faults()
        .push(Fault::on("POST", COMMIT).times(3).status(502));
    assert!(add(&client, "AAA").await.unwrap_err().is_retryable());
    assert!(control.has_changes("example.org"));
    // The next operation settles it; its commits are applied with their answers lost.
    mock.lose_commit_answers(3, 3);
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(control.published_txt(REL), ["AAA"]);
    control.stage_record("example.org", "foreign-edit", "TXT", "pending", None);
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(commits(&mock), 6);
    assert!(control.published_txt("foreign-edit").is_empty());

    // A confirmed rollback mark: a refused deletion, every rollback attempt fails, the listing
    // after them succeeds.
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = dn("www.example.org");
    control.insert_record("example.org", "www", "A", "192.0.2.1", None);
    mock.faults()
        .push(Fault::on("DELETE", RECORD).respond(200, fail_body("4004", "refused")));
    mock.faults()
        .push(Fault::on("POST", ROLLBACK).times(3).status(403));
    let wanted = rr("www.example.org", RecordType::A, None, &["192.0.2.2"]);
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(control.has_changes("example.org"));
    // A read settles it; its rollbacks are applied with their answers lost.
    mock.lose_rollback_answers(3, 3);
    let e = client
        .get_rrset(&zone(), &www, RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(settled(&mock));
    control.stage_record("example.org", "foreign-edit", "A", "192.0.2.9", None);
    let e = client
        .get_rrset(&zone(), &www, RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!((commits(&mock), rollbacks(&mock)), (0, 6));
    assert_eq!(control.staged("foreign-edit", "A").len(), 1);
}

/// A TTL change of a CNAME stages the deletion of the old record before the record with the
/// new TTL, so that two CNAME records are never staged at the name; for other types the new
/// record goes first.
#[tokio::test]
async fn nicru_singleton_ttl_change_stages_the_delete_first() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record(
        "example.org",
        "alias",
        "CNAME",
        "a.example.net.",
        Some("300"),
    );
    control.insert_record("example.org", "www", "A", "192.0.2.1", Some("300"));
    let edits = |mock: &NicruMock| -> Vec<String> {
        mock.log()
            .entries()
            .iter()
            .filter(|r| r.matches(Some("PUT"), RECORDS) || r.matches(Some("DELETE"), RECORD))
            .map(|r| r.method.to_string())
            .collect()
    };
    let cname = rr(
        "alias.example.org",
        RecordType::CNAME,
        Some(120),
        &["a.example.net."],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &cname, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(edits(&mock), ["DELETE", "PUT"]);
    assert_eq!(published(&mock, "alias", "CNAME"), ["a.example.net."]);
    assert_eq!(
        control.published("alias", "CNAME")[0].ttl.as_deref(),
        Some("120")
    );
    mock.log().clear();
    let a = rr("www.example.org", RecordType::A, Some(120), &["192.0.2.1"]);
    assert_eq!(
        client.set_rrset(&zone(), &a, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(edits(&mock), ["PUT", "DELETE"]);
    assert_eq!(commits(&mock), 1);
}

/// A listed record whose TTL is present but does not parse makes the read fail
/// (`Error::Protocol`); it is never read as a record without a TTL.
#[tokio::test]
async fn nicru_unparsable_ttl_is_protocol() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", "www", "A", "192.0.2.1", Some("12x"));
    assert_eq!(
        client
            .get_rrset(&zone(), &dn("www.example.org"), RecordType::A)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::Protocol
    );
    assert_eq!(
        client.list_rrsets(&zone()).await.unwrap_err().kind(),
        ErrorKind::Protocol
    );
    let e = client
        .set_rrset(
            &zone(),
            &rr("www.example.org", RecordType::A, None, &["192.0.2.2"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// Record operations change their own rrset only: other types at the same name and other names
/// keep their records, identifiers and TTLs.
#[tokio::test]
async fn nicru_record_operations_touch_only_their_rrset() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", "www", "TXT", "keep", Some("600"));
    control.insert_record("example.org", "www", "AAAA", "2001:db8::1", Some("600"));
    control.insert_record("example.org", "www2", "A", "192.0.2.1", Some("600"));
    control.insert_record("example.org", "sub.www", "A", "192.0.2.1", Some("600"));
    let others = |mock: &NicruMock| {
        let mut all: Vec<_> = mock
            .control()
            .published_all("example.org")
            .into_iter()
            .filter(|r| !(r.name == "www" && r.rtype == "A"))
            .collect();
        all.sort_by_key(|r| r.id);
        all
    };
    let before = others(&mock);
    let www = dn("www.example.org");
    client
        .set_rrset(
            &zone(),
            &rr("www.example.org", RecordType::A, None, &["192.0.2.1"]),
            Expect::Absent,
        )
        .await
        .unwrap();
    client
        .set_rrset(
            &zone(),
            &rr("www.example.org", RecordType::A, Some(60), &["192.0.2.2"]),
            Expect::Any,
        )
        .await
        .unwrap();
    client
        .delete_rrset(&zone(), &www, RecordType::A, Expect::Any)
        .await
        .unwrap();
    assert_eq!(others(&mock), before);
}

/// Two writes to one name from two clients sharing a `Context` are serialized: the second
/// starts after the first has committed, and each is one commit.
#[tokio::test]
async fn nicru_concurrent_record_writes_are_serialized() {
    let mock = Arc::new(NicruMock::start(Seed::standard()).await);
    let ctx = context();
    let first = Arc::new(client_with(&mock, &ctx));
    let second = client_with(&mock, &ctx);
    mock.faults().push(
        Fault::on("PUT", RECORDS)
            .delay(Duration::from_millis(300))
            .pass(),
    );
    let task = {
        let first = first.clone();
        tokio::spawn(async move {
            first
                .set_rrset(
                    &zone(),
                    &rr("www.example.org", RecordType::A, None, &["192.0.2.1"]),
                    Expect::Absent,
                )
                .await
        })
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while puts(&mock) == 0 {
        assert!(Instant::now() < deadline, "the first staging was not sent");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let second_set = rr("www.example.org", RecordType::A, None, &["192.0.2.2"]);
    assert_eq!(
        second
            .set_rrset(&zone(), &second_set, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(task.await.unwrap().unwrap(), SetOutcome::Created);
    assert_eq!(published(&mock, "www", "A"), ["192.0.2.2"]);
    assert_eq!(commits(&mock), 2);
    let log = mock.log().entries();
    let first_commit = log
        .iter()
        .position(|r| r.method == Method::POST && r.path.ends_with("/commit"))
        .unwrap();
    let second_put = log
        .iter()
        .position(|r| r.method == Method::PUT && r.body_str().contains("192.0.2.2"))
        .unwrap();
    assert!(
        first_commit < second_put,
        "the second write was staged before the first commit"
    );
}

/// Record-level edits are sent once whatever happens: a 502, a 429 and a 401 on the staging of
/// a record or of a deletion are the operation's error with exactly one such request, and an
/// edit that was not applied is neither committed nor needs a rollback.
#[tokio::test]
async fn nicru_record_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", "www", "A", "192.0.2.1", None);
    let set = rr("new.example.org", RecordType::A, None, &["192.0.2.1"]);
    let www = dn("www.example.org");
    for (i, (method, path)) in [("PUT", RECORDS), ("DELETE", RECORD)]
        .into_iter()
        .enumerate()
    {
        for (j, (status, kind)) in [
            (502, ErrorKind::Transient),
            (429, ErrorKind::RateLimited),
            (401, ErrorKind::Transient),
        ]
        .into_iter()
        .enumerate()
        {
            let fault = if status == 429 {
                Fault::on(method, path).rate_limited("1")
            } else {
                Fault::on(method, path).status(status)
            };
            mock.faults().push(fault);
            let e = if i == 0 {
                client.set_rrset(&zone(), &set, Expect::Any).await
            } else {
                client
                    .delete_rrset(&zone(), &www, RecordType::A, Expect::Any)
                    .await
                    .map(|_| SetOutcome::Unchanged)
            }
            .unwrap_err();
            assert_eq!(e.kind(), kind, "{method} {status}: {e:?}");
            assert_eq!(
                mock.log().count(Some(method), path),
                j + 1,
                "{method} {status}"
            );
            assert_eq!(
                (commits(&mock), rollbacks(&mock)),
                (0, 0),
                "{method} {status}"
            );
            assert!(settled(&mock), "{method} {status}");
        }
    }
    assert_eq!(
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
        SetOutcome::Created
    );
    assert_eq!(
        client
            .delete_rrset(&zone(), &www, RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert_eq!((puts(&mock), deletes(&mock), commits(&mock)), (4, 4, 2));
}

// ---- A commit the provider refuses for what is staged -----------------------------------------

/// The provider's refusal of a commit as observed on 2026-12-06: status 409, a `fail` document.
fn refused_commit() -> Fault {
    Fault::on("POST", COMMIT).respond(
        409,
        fail_body(
            "4019",
            "Address record for host 'ns' not found in current zone. Add necessary record or \
             enter absolute value",
        ),
    )
}

/// The delegation the live run of 2026-12-06 wrote: an NS rrset whose target is a name inside
/// the zone that has no address record.
fn delegation_without_address() -> RrSet {
    rr(
        "sub.label.example.org",
        RecordType::NS,
        None,
        &["ns.label.example.org."],
    )
}

/// The sequence that blocked a zone on the live API on 2026-12-06: an AAAA rrset is written and
/// committed, then an NS rrset whose target is inside the zone and has no address record is
/// staged and refused at the commit (`409`, code 4019). The commit is not repeated, the staged
/// record is rolled back with one request, the error is the provider's refusal with nothing
/// applied, and the zone takes the next write and delete.
#[tokio::test]
async fn nicru_commit_refused_for_content_is_rolled_back() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let v6 = rr(
        "v6.label.example.org",
        RecordType::AAAA,
        None,
        &["2001:db8::10"],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &v6, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    assert_eq!((commits(&mock), rollbacks(&mock)), (1, 0));

    let e = client
        .set_rrset(&zone(), &delegation_without_address(), Expect::Absent)
        .await
        .unwrap_err();
    let Error::Rejected { status, code, .. } = &e else {
        panic!("{e:?}");
    };
    assert_eq!(*status, Some(409), "{e:?}");
    assert_eq!(code.as_ref().map(|c| c.as_str()), Some("4019"), "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");
    assert!(!e.is_retryable(), "{e:?}");
    let text = e.to_string();
    assert!(
        text.contains("Address record for host 'ns.label' not found in current zone"),
        "{text}"
    );
    assert!(text.contains("rolled back"), "{text}");
    // One commit, refused; one rollback.
    assert_eq!((commits(&mock), rollbacks(&mock)), (2, 1));
    assert!(settled(&mock));
    assert!(control.staged("sub.label", "NS").is_empty());
    assert_eq!(published(&mock, "v6.label", "AAAA"), ["2001:db8::10"]);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found);
    assert!(report.zones[0].detail.is_none(), "{report:?}");

    // The zone is not blocked: a write and the deletions go through, without another rollback.
    let a = rr("a.label.example.org", RecordType::A, None, &["192.0.2.1"]);
    assert_eq!(
        client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap(),
        SetOutcome::Created
    );
    for (name, rtype) in [
        ("a.label.example.org", RecordType::A),
        ("v6.label.example.org", RecordType::AAAA),
    ] {
        assert_eq!(
            client
                .delete_rrset(&zone(), &dn(name), rtype, Expect::Any)
                .await
                .unwrap(),
            DeleteOutcome::Deleted
        );
    }
    assert_eq!(
        client
            .delete_rrset(
                &zone(),
                &dn("sub.label.example.org"),
                RecordType::NS,
                Expect::Any
            )
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
    assert_eq!((commits(&mock), rollbacks(&mock)), (5, 1));
    assert!(settled(&mock));
    assert!(control.published_all("example.org").is_empty());
}

/// Targets inside the zone, which the API lists relative to the zone (observed on 2026-12-06
/// for NS, CNAME and MX): with an A record at the name server's name the delegation is
/// committed, and each set reads back as the absolute names it was written with, by `get_rrset`
/// and in the listing. Writing a set again changes nothing and sends no edit; a replacement
/// deletes exactly the old record; a deletion removes the set.
#[tokio::test]
async fn nicru_targets_inside_the_zone_read_back_as_written() {
    let (mock, client) = setup().await;
    let glue = rr("ns.label.example.org", RecordType::A, None, &["192.0.2.71"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &glue, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let inside = "ns.label.example.org.";
    let sets = [
        rr("sub.label.example.org", RecordType::NS, None, &[inside]),
        rr("c.label.example.org", RecordType::CNAME, None, &[inside]),
        rr(
            "m.label.example.org",
            RecordType::MX,
            None,
            &["10 ns.label.example.org.", "20 backup.example.net."],
        ),
        rr(
            "label._sip._tcp.example.org",
            RecordType::SRV,
            None,
            &["0 5 5060 ns.label.example.org."],
        ),
    ];
    for set in &sets {
        let rtype = set.rtype();
        assert_eq!(
            client
                .set_rrset(&zone(), set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{rtype}"
        );
        assert_eq!(
            client.get_rrset(&zone(), set.name(), rtype).await.unwrap(),
            Some(with_default_ttl(set)),
            "{rtype}"
        );
        let before = writes(&mock);
        assert_eq!(
            client.set_rrset(&zone(), set, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged,
            "{rtype}"
        );
        assert_eq!(writes(&mock), before, "{rtype}");
    }
    assert_eq!(rollbacks(&mock), 0);
    // What the API holds: the name relative to the zone.
    assert_eq!(published(&mock, "sub.label", "NS"), ["ns.label"]);
    assert_eq!(published(&mock, "c.label", "CNAME"), ["ns.label"]);
    assert_eq!(
        published(&mock, "m.label", "MX"),
        ["10 ns.label", "20 backup.example.net."]
    );
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
    for set in &sets {
        assert!(listing.rrsets.contains(&with_default_ttl(set)), "{set:?}");
    }

    // A replacement that keeps the member inside the zone stages one record and no deletion;
    // one that drops it deletes exactly that record.
    let mx = &sets[2];
    let wider = rr(
        "m.label.example.org",
        RecordType::MX,
        None,
        &[
            "10 ns.label.example.org.",
            "20 backup.example.net.",
            "30 other.example.net.",
        ],
    );
    let (puts_before, deletes_before) = (puts(&mock), deletes(&mock));
    assert_eq!(
        client
            .set_rrset(&zone(), &wider, Expect::Matches(&with_default_ttl(mx)))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        (puts(&mock), deletes(&mock)),
        (puts_before + 1, deletes_before)
    );
    let outside = rr(
        "m.label.example.org",
        RecordType::MX,
        None,
        &["20 backup.example.net.", "30 other.example.net."],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &outside, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        (puts(&mock), deletes(&mock)),
        (puts_before + 1, deletes_before + 1)
    );
    assert_eq!(
        published(&mock, "m.label", "MX"),
        ["20 backup.example.net.", "30 other.example.net."]
    );
    for set in &sets {
        assert_eq!(
            client
                .delete_rrset(&zone(), set.name(), set.rtype(), Expect::Any)
                .await
                .unwrap(),
            DeleteOutcome::Deleted,
            "{}",
            set.rtype()
        );
    }
    assert!(settled(&mock));
}

/// The zone itself as a target, which the API lists as `@` (observed on 2026-12-07 for CNAME,
/// MX, PTR and DNAME): written as the zone's absolute name, stored as `@`, read back equal by
/// `get_rrset` and the listing, unchanged when written again, and deleted with
/// `Expect::Matches`. A DNAME to the zone itself is refused at the commit when the apex has no
/// address record, as it was live, and the client rolls its staged record back.
#[tokio::test]
async fn nicru_the_zone_itself_as_a_target_reads_back_as_written() {
    let (mock, client) = setup().await;
    let sets = [
        rr(
            "c.label.example.org",
            RecordType::CNAME,
            None,
            &["example.org."],
        ),
        rr(
            "m.label.example.org",
            RecordType::MX,
            None,
            &["10 example.org."],
        ),
        rr(
            "p.label.example.org",
            RecordType::PTR,
            None,
            &["example.org."],
        ),
        rr(
            "label._sip._tcp.example.org",
            RecordType::SRV,
            None,
            &["0 5 5060 example.org."],
        ),
    ];
    for set in &sets {
        let rtype = set.rtype();
        assert_eq!(
            client
                .set_rrset(&zone(), set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{rtype}"
        );
        let stored = &mock.control().published_all("example.org");
        assert!(
            stored.iter().any(|r| r.rtype == rtype.to_string()
                && r.strings.last().map(String::as_str) == Some("@")),
            "{rtype}: {stored:?}"
        );
        let read = client.get_rrset(&zone(), set.name(), rtype).await.unwrap();
        assert_eq!(read, Some(with_default_ttl(set)), "{rtype}");
        let before = writes(&mock);
        assert_eq!(
            client.set_rrset(&zone(), set, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged,
            "{rtype}"
        );
        assert_eq!(writes(&mock), before, "{rtype}");
    }
    let listing = client.list_rrsets(&zone()).await.unwrap();
    for set in &sets {
        assert!(listing.rrsets.contains(&with_default_ttl(set)), "{set:?}");
        assert_eq!(
            client
                .delete_rrset(&zone(), set.name(), set.rtype(), Expect::Matches(set))
                .await
                .unwrap(),
            DeleteOutcome::Deleted
        );
    }

    let dname = rr(
        "d.label.example.org",
        RecordType::DNAME,
        None,
        &["example.org."],
    );
    let e = client
        .set_rrset(&zone(), &dname, Expect::Absent)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("4019"));
    assert!(!e.maybe_applied(), "{e:?}");
    assert!(settled(&mock));
}

/// SRV names, as observed on 2026-12-07: a name outside the forms the API takes
/// (`label.sip._tcp`, `a.label._sip._tcp`) is refused after the read and before any edit; a name
/// of the form with a service the API does not take (`_svc._tcp.label`) is refused by the API at
/// the `PUT` (`409`, code 4315), nothing staged; `_sip._tcp.label` and `label._sip._tcp` are
/// written.
#[tokio::test]
async fn nicru_srv_names_outside_the_two_forms_are_refused() {
    let (mock, client) = setup().await;
    let srv = |owner: &str| rr(owner, RecordType::SRV, None, &["0 5 5060 sip.example.net."]);
    for owner in ["srv.label.example.org", "a.label._sip._tcp.example.org"] {
        let e = client
            .set_rrset(&zone(), &srv(owner), Expect::Absent)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{owner}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);
    let e = client
        .set_rrset(&zone(), &srv("_svc._tcp.label.example.org"), Expect::Absent)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("4315"));
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!((puts(&mock), commits(&mock)), (1, 0));
    assert!(settled(&mock));
    for owner in ["_sip._tcp.label.example.org", "label._sip._tcp.example.org"] {
        assert_eq!(
            client
                .set_rrset(&zone(), &srv(owner), Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{owner}"
        );
    }
    let before = writes(&mock);
    // A TXT value with two spaces in a row, which the API would change, likewise.
    let set = rr("t.example.org", RecordType::TXT, None, &["\"two  spaces\""]);
    let e = client
        .set_rrset(&zone(), &set, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    let e = add(&client, "two  spaces").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), before);
}

/// The commit's check is about NS as far as observed: a CNAME whose target is a name inside the
/// zone at which nothing exists is committed.
#[tokio::test]
async fn nicru_cname_to_a_missing_name_inside_the_zone_is_committed() {
    let (mock, client) = setup().await;
    let alias = rr(
        "d.label.example.org",
        RecordType::CNAME,
        None,
        &["nothing.label.example.org."],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &alias, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    assert_eq!((commits(&mock), rollbacks(&mock)), (1, 0));
    assert_eq!(published(&mock, "d.label", "CNAME"), ["nothing.label"]);
    assert_eq!(
        client
            .get_rrset(&zone(), alias.name(), RecordType::CNAME)
            .await
            .unwrap(),
        Some(with_default_ttl(&alias))
    );
}

/// The same refusal ends a TXT value operation the same way: one commit, one rollback, the
/// provider's refusal with nothing applied, and the next add goes through.
#[tokio::test]
async fn nicru_refused_commit_of_a_txt_value_is_rolled_back() {
    let (mock, client) = setup().await;
    let control = mock.control();
    add(&client, "AAA").await.unwrap();
    mock.faults().push(refused_commit());
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("4019"), "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!((commits(&mock), rollbacks(&mock)), (2, 1));
    assert!(settled(&mock));
    assert_eq!(control.staged_txt(REL), ["AAA"]);
    assert_eq!(control.published_txt(REL), ["AAA"]);
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    assert_eq!(control.published_txt(REL), ["AAA", "BBB"]);

    // A removal that deletes two records commits each deletion: when the second commit is
    // refused, the first deletion is published, so the call may have changed something.
    control.insert_record("example.org", REL, "TXT", "BBB", None);
    mock.faults().push(
        Fault::on("POST", COMMIT)
            .when(skip_first())
            .respond(409, fail_body("4019", "refused")),
    );
    let e = remove(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(rollbacks(&mock), 2);
    assert!(settled(&mock));
    assert_eq!(control.published_txt(REL), ["AAA", "BBB"]);
}

/// A predicate for a fault that lets the first matching request through.
fn skip_first() -> impl Fn(&zonewright_mock::LoggedRequest) -> bool + Send + Sync + 'static {
    let seen = std::sync::atomic::AtomicBool::new(false);
    move |_| seen.swap(true, std::sync::atomic::Ordering::SeqCst)
}

/// Staged changes that may be another writer's are never rolled back. The first commit attempt
/// is applied with its answer lost, and before the second attempt another writer stages a
/// record the provider refuses to commit. The client cannot tell whose the staged changes are:
/// it sends no rollback, says so in the error, and refuses the zone until a person has settled
/// it. The foreign record stays staged.
#[tokio::test]
async fn nicru_refused_commit_of_possibly_foreign_changes_is_not_rolled_back() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let hook = control.clone();
    mock.faults().push(
        Fault::on("POST", COMMIT)
            .run(move || {
                hook.commit("example.org");
                hook.stage_record("example.org", "sub", "NS", "ns", Some("300"));
            })
            .status(502),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    let Error::Rejected { status, code, .. } = &e else {
        panic!("{e:?}");
    };
    assert_eq!(*status, Some(409), "{e:?}");
    assert_eq!(code.as_ref().map(|c| c.as_str()), Some("4019"), "{e:?}");
    // The first attempt may have published the value, and here it did.
    assert!(e.maybe_applied(), "{e:?}");
    let text = e.to_string();
    assert!(text.contains("did not roll them back"), "{text}");
    assert!(text.contains("may not be its own"), "{text}");
    assert_eq!((commits(&mock), rollbacks(&mock)), (2, 0));
    assert_eq!(control.published_txt(REL), ["AAA"]);
    assert_eq!(control.staged("sub", "NS").len(), 1);
    assert!(control.has_changes("example.org"));

    // Later operations refuse the zone and send neither a commit nor a rollback.
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!(
        client.list_rrsets(&zone()).await.unwrap_err().kind(),
        ErrorKind::Rejected
    );
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].detail.is_some(), "{report:?}");
    assert_eq!((commits(&mock), rollbacks(&mock)), (2, 0));
    assert_eq!(control.staged("sub", "NS").len(), 1);

    // Once the other writer's change is settled by hand the zone is usable again.
    control.rollback("example.org");
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
}

/// A commit that fails in a way that may pass is still sent three times and reported as
/// `Transient`, and the next operation commits what stayed staged: a 5xx, and a `fail` answer
/// with status 200, which says nothing final (no commit was observed answered so).
#[tokio::test]
async fn nicru_transient_commit_failure_is_still_retried() {
    for attempt in 0..2 {
        let (mock, client) = setup().await;
        let fault = Fault::on("POST", COMMIT).times(3);
        mock.faults().push(if attempt == 0 {
            fault.status(503)
        } else {
            fault.respond(200, fail_body("4019", "refused"))
        });
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient, "{attempt}: {e:?}");
        assert!(e.maybe_applied(), "{attempt}: {e:?}");
        assert_eq!((commits(&mock), rollbacks(&mock)), (3, 0), "{attempt}");
        assert!(mock.control().has_changes("example.org"));
        assert_eq!(
            add(&client, "AAA").await.unwrap(),
            AddOutcome::AlreadyPresent,
            "{attempt}"
        );
        assert_eq!((commits(&mock), rollbacks(&mock)), (4, 0), "{attempt}");
        assert_eq!(mock.control().published_txt(REL), ["AAA"]);
    }
}

/// The rollback after a refused commit fails too: the error says both, the zone still holds the
/// refused record, and the next operation in the zone sends the rollback again, not the commit,
/// before it does its own work.
#[tokio::test]
async fn nicru_failed_rollback_after_a_refused_commit_is_reported() {
    let (mock, client) = setup().await;
    let control = mock.control();
    mock.faults()
        .push(Fault::on("POST", ROLLBACK).always().status(403));
    let e = client
        .set_rrset(&zone(), &delegation_without_address(), Expect::Absent)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    let text = e.to_string();
    assert!(text.contains("(code 4019)"), "{text}");
    assert!(
        text.contains("the rollback that should discard them failed"),
        "{text}"
    );
    assert!(text.contains("the zone still holds them"), "{text}");
    assert_eq!((commits(&mock), rollbacks(&mock)), (1, 3));
    assert!(control.has_changes("example.org"));
    assert_eq!(control.staged("sub.label", "NS").len(), 1);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].detail.is_some(), "{report:?}");

    mock.faults().clear();
    let a = rr("a.label.example.org", RecordType::A, None, &["192.0.2.1"]);
    assert_eq!(
        client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap(),
        SetOutcome::Created
    );
    // The rollback first, then the write's own commit: the refused commit is never repeated.
    assert_eq!((commits(&mock), rollbacks(&mock)), (2, 4));
    assert!(settled(&mock));
    assert!(control.staged("sub.label", "NS").is_empty());
    assert_eq!(published(&mock, "a.label", "A"), ["192.0.2.1"]);
}

/// Staged changes an earlier operation left under a confirmed mark, which the provider then
/// refuses to commit, are rolled back by the next operation, read or write, which returns the
/// refusal; the operation after it finds a clean zone. Nothing loops on the commit.
#[tokio::test]
async fn nicru_refused_leftovers_are_rolled_back_by_the_next_operation() {
    for read in [true, false] {
        let (mock, client) = setup().await;
        let control = mock.control();
        // Refused by its status, so that the staged changes stay certainly this process's.
        mock.faults()
            .push(Fault::on("POST", COMMIT).times(3).status(403));
        let e = client
            .set_rrset(&zone(), &delegation_without_address(), Expect::Absent)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
        assert_eq!((commits(&mock), rollbacks(&mock)), (3, 0));
        assert!(control.has_changes("example.org"));

        let sub = dn("sub.label.example.org");
        let e = if read {
            client
                .get_rrset(&zone(), &sub, RecordType::NS)
                .await
                .unwrap_err()
        } else {
            add(&client, "AAA").await.unwrap_err()
        };
        assert_eq!(e.kind(), ErrorKind::Rejected, "{read}: {e:?}");
        assert_eq!(e.provider_code().map(|c| c.as_str()), Some("4019"), "{e:?}");
        // The rollback of what an earlier operation left staged is a change this call made
        // (decision 137; 0.4.0 said `false` here).
        assert!(e.maybe_applied(), "{read}: {e:?}");
        assert!(
            e.to_string()
                .contains("an earlier operation of this process"),
            "{e}"
        );
        assert_eq!((commits(&mock), rollbacks(&mock)), (4, 1), "{read}");
        assert!(settled(&mock));
        assert!(control.published_all("example.org").is_empty());

        assert_eq!(
            client
                .get_rrset(&zone(), &sub, RecordType::NS)
                .await
                .unwrap(),
            None
        );
        assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
        assert_eq!((commits(&mock), rollbacks(&mock)), (5, 1), "{read}");
    }
}

/// The uncertainty of a commit travels with the mark. The first commit attempt of an operation
/// is applied with its answer lost, another writer then stages a record, and the other two
/// attempts fail without an answer that settles anything: the zone shows staged changes, and
/// they are the other writer's. When the provider refuses the next operation's commit of them,
/// nothing is rolled back: the refusal is reported with the reason, the foreign record stays
/// staged, and the zone is refused until a person has settled it.
#[tokio::test]
async fn nicru_refused_commit_under_an_unsure_mark_is_not_rolled_back() {
    for read in [true, false] {
        let (mock, client) = setup().await;
        let control = mock.control();
        let hook = control.clone();
        mock.faults().push(
            Fault::on("POST", COMMIT)
                .run(move || {
                    hook.commit("example.org");
                    hook.stage_record("example.org", "foreign-edit", "TXT", "pending", None);
                })
                .status(502),
        );
        mock.faults()
            .push(Fault::on("POST", COMMIT).times(2).status(502));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
        assert_eq!((commits(&mock), rollbacks(&mock)), (3, 0));
        assert_eq!(control.published_txt(REL), ["AAA"]);
        assert_eq!(control.staged_txt("foreign-edit"), ["pending"]);

        // The next operation commits under the mark, and the provider refuses what is staged.
        mock.faults().push(refused_commit());
        let e = if read {
            client
                .get_rrset(&zone(), &name(), RecordType::TXT)
                .await
                .unwrap_err()
        } else {
            add(&client, "BBB").await.unwrap_err()
        };
        let Error::Rejected { status, code, .. } = &e else {
            panic!("{read}: {e:?}");
        };
        assert_eq!(*status, Some(409), "{e:?}");
        assert_eq!(code.as_ref().map(|c| c.as_str()), Some("4019"), "{e:?}");
        // The read sent one commit, which was refused; a write says unknown, as for any
        // failed commit.
        assert_eq!(e.maybe_applied(), !read, "{e:?}");
        let text = e.to_string();
        assert!(text.contains("did not roll them back"), "{text}");
        assert!(text.contains("may not be its own"), "{text}");
        assert_eq!((commits(&mock), rollbacks(&mock)), (4, 0), "{read}");
        assert_eq!(control.staged_txt("foreign-edit"), ["pending"]);
        assert!(control.has_changes("example.org"));

        // The zone stays refused, and nothing is sent that could change its staged state.
        let e = add(&client, "BBB").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
        assert_eq!(
            client.list_rrsets(&zone()).await.unwrap_err().kind(),
            ErrorKind::Rejected
        );
        assert_eq!((commits(&mock), rollbacks(&mock)), (4, 0), "{read}");
        assert_eq!(control.staged_txt("foreign-edit"), ["pending"]);
    }
}

/// The same for a rollback. The first rollback attempt of a failed replacement is applied with
/// its answer lost, another writer then stages a record, and the other attempts fail without
/// an answer that settles anything. The zone shows staged changes that are the other writer's:
/// no later operation rolls them back, and the zone is refused until a person has settled it.
#[tokio::test]
async fn nicru_rollback_under_an_unsure_mark_is_not_repeated() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = dn("www.example.org");
    control.insert_record("example.org", "www", "A", "192.0.2.1", None);
    mock.faults()
        .push(Fault::on("DELETE", RECORD).respond(200, fail_body("4004", "refused")));
    let hook = control.clone();
    mock.faults().push(
        Fault::on("POST", ROLLBACK)
            .run(move || {
                hook.rollback("example.org");
                hook.stage_record("example.org", "foreign-edit", "A", "192.0.2.9", None);
            })
            .status(502),
    );
    mock.faults()
        .push(Fault::on("POST", ROLLBACK).times(2).status(502));
    let wanted = rr("www.example.org", RecordType::A, None, &["192.0.2.2"]);
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!((commits(&mock), rollbacks(&mock)), (0, 3));
    assert_eq!(control.staged("foreign-edit", "A").len(), 1);

    for _ in 0..2 {
        let e = client
            .get_rrset(&zone(), &www, RecordType::A)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
        assert!(!e.maybe_applied(), "{e:?}");
        let e = client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    }
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].detail.is_some(), "{report:?}");
    assert_eq!((commits(&mock), rollbacks(&mock)), (0, 3));
    assert_eq!(control.staged("foreign-edit", "A").len(), 1);
    assert_eq!(published(&mock, "www", "A"), ["192.0.2.1"]);

    // Settled by hand, the zone is usable again.
    control.rollback("example.org");
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
}

/// A 3xx in answer to a write is not a certain refusal: the transport counts it as possibly
/// applied. A commit attempt answered so, followed by the provider's refusal, is therefore not
/// followed by a rollback; and an edit answered so is settled by a listing, not taken for
/// refused.
#[tokio::test]
async fn nicru_redirect_to_a_write_is_an_unknown_outcome() {
    let (mock, client) = setup().await;
    let control = mock.control();
    mock.faults().push(Fault::on("POST", COMMIT).status(302));
    mock.faults().push(refused_commit());
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("4019"));
    assert!(e.maybe_applied(), "{e:?}");
    assert!(e.to_string().contains("did not roll them back"), "{e}");
    assert_eq!((commits(&mock), rollbacks(&mock)), (2, 0));
    assert_eq!(control.staged_txt(REL), ["AAA"]);

    // An edit answered with a redirect: the zone is listed again before the mark is cleared.
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("PUT", RECORDS).status(302));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    // The operation's own lookup, and the one that settles the edit.
    assert_eq!(mock.log().count(Some("GET"), ZONES), 2);
    assert_eq!((commits(&mock), rollbacks(&mock)), (0, 0));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

/// A record listing larger than the transport's bound of one answer (4 MiB) is refused as
/// `Error::Protocol`, for a read and before a write: the API returns the whole zone in one
/// answer, so the bound is the size of a zone the client can work with.
#[tokio::test]
async fn nicru_listing_over_the_answer_bound_is_refused() {
    let (mock, client) = setup().await;
    mock.faults().push(
        Fault::on("GET", RECORDS)
            .always()
            .oversized_body(200, 5 * 1024 * 1024),
    );
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// A record listing must say whether the zone has staged changes: one whose `zone` element
/// lacks `has-changes` is `Error::Protocol`, for a read and for a write, and nothing is written.
#[tokio::test]
async fn nicru_listing_without_has_changes_fails_closed() {
    let (mock, client) = setup().await;
    let listing = "<?xml version=\"1.0\" encoding=\"UTF-8\" ?><response><status>success</status>\
        <data><zone admin=\"123/NIC-REG\" id=\"1\" name=\"example.org\" service=\"zwservice\">\
        </zone></data></response>";
    mock.faults()
        .push(Fault::on("GET", RECORDS).always().respond(200, listing));
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    let e = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// The mock's lost commit and rollback answers act on the zone the request names only: the
/// staged changes of another zone stay staged.
#[tokio::test]
async fn nicru_mock_lost_answers_act_on_their_zone() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_zone("example.net", "zwservice", true);
    control.stage_record("example.net", "other", "TXT", "pending", None);
    mock.lose_commit_answers(1, 0);
    // The commit's answer is lost; the listing after it shows the zone clean.
    let _ = add(&client, "AAA").await;
    assert_eq!(control.published_txt(REL), ["AAA"]);
    assert!(control.has_changes("example.net"));
    // A replacement whose deletion is refused is rolled back; the first rollback's answer is
    // lost.
    control.insert_record("example.org", "www", "A", "192.0.2.1", None);
    mock.faults()
        .push(Fault::on("DELETE", RECORD).respond(200, fail_body("4004", "refused")));
    mock.lose_rollback_answers(1, 0);
    let wanted = rr("www.example.org", RecordType::A, None, &["192.0.2.2"]);
    let _ = client.set_rrset(&zone(), &wanted, Expect::Any).await;
    assert!(rollbacks(&mock) >= 1);
    assert!(!control.has_changes("example.org"));
    assert_eq!(published(&mock, "www", "A"), ["192.0.2.1"]);
    assert!(control.has_changes("example.net"));
}

/// A TCP relay on `127.0.0.1` in front of a mock, which a test can take down for a while: while
/// it is down nothing listens on its port, so a connection attempt is refused and a request is
/// certainly never sent. Connections already open are relayed on.
struct Relay {
    addr: std::net::SocketAddr,
    target: std::net::SocketAddr,
    accept: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Relay {
    async fn start(target: std::net::SocketAddr) -> Arc<Relay> {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_reuseaddr(true).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = socket.local_addr().unwrap();
        drop(socket);
        let relay = Arc::new(Relay {
            addr,
            target,
            accept: Mutex::new(None),
        });
        relay.listen();
        relay
    }

    /// Listens on the relay's port again and relays every connection it accepts.
    fn listen(&self) {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_reuseaddr(true).unwrap();
        socket.bind(self.addr).unwrap();
        let listener = socket.listen(64).unwrap();
        let target = self.target;
        let task = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                tokio::spawn(async move {
                    if let Ok(mut outbound) = tokio::net::TcpStream::connect(target).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
            }
        });
        *self.accept.lock().unwrap() = Some(task);
    }

    /// Stops listening (the listener is dropped with its task) until [`Relay::up`].
    fn down(&self) {
        if let Some(task) = self.accept.lock().unwrap().take() {
            task.abort();
        }
    }

    /// Listens again after [`Relay::down`]; nothing when it is listening.
    fn up(&self) {
        if self.accept.lock().unwrap().is_none() {
            self.listen();
        }
    }

    /// `url` of the mock, through the relay.
    fn url(&self, url: &str) -> String {
        url.replace(&self.target.to_string(), &self.addr.to_string())
    }
}

/// A client of `mock` whose requests go through a relay.
async fn setup_relayed() -> (NicruMock, Nicru, Arc<Relay>) {
    let mock = NicruMock::start(Seed::standard()).await;
    let target = mock
        .base_url()
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let relay = Relay::start(target).await;
    let seed = Seed::standard();
    let mut config = settings(&mock, &seed);
    config.base_url = relay.url(&mock.base_url());
    config.token_url = relay.url(&mock.token_url());
    let client = Nicru::new(
        config,
        credentials(&seed.password, &seed.client_id, &seed.client_secret),
        &context(),
    )
    .unwrap();
    (mock, client, relay)
}

/// A fault that passes `method` `path` on to the mock, closes the connection after the answer
/// (so the client opens a new one for its next request) and takes the relay down until the test
/// brings it up ([`Relay::up`]): when the relay is up again depends on what the client did, not
/// on how long it took.
fn relay_down_after(method: &str, path: &str, relay: &Arc<Relay>) -> Fault {
    let relay = relay.clone();
    Fault::on(method, path)
        .header("connection", "close")
        .run(move || relay.down())
}

/// An edit whose connection could not be made was certainly not applied (the transport reports
/// it as never sent): the operation fails without anything applied, nothing is committed, and
/// the zone is not blocked afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn nicru_edit_never_sent_is_not_an_unknown_outcome() {
    let (mock, client, relay) = setup_relayed().await;
    mock.faults().push(relay_down_after("GET", RECORDS, &relay));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!((puts(&mock), commits(&mock), rollbacks(&mock)), (0, 0, 0));
    relay.up();
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.control().published_txt(REL), ["AAA"]);
    assert!(settled(&mock));
}

/// A commit attempt whose connection could not be made was certainly not applied: when the next
/// attempt is the provider's stated refusal, the client rolls its staged change back, as for a
/// refusal at the first attempt, and the error says that nothing was applied.
#[tokio::test(flavor = "multi_thread")]
async fn nicru_commit_never_sent_then_refused_is_rolled_back() {
    let (mock, client, relay) = setup_relayed().await;
    mock.faults().push(relay_down_after("PUT", RECORDS, &relay));
    mock.faults().push(refused_commit());
    // The relay comes up once a commit attempt has failed to connect: the transport's event of
    // that attempt, which has no status, emitted in the call (on this thread) before the next
    // attempt.
    let up = relay.clone();
    let (_capture, _guard) = LogCapture::install_with(move |event| {
        if event.target == "zonewright::http"
            && event.field("method") == Some("POST")
            && event.field("path").is_some_and(|p| p.ends_with("/commit"))
            && event.field("status").is_none()
        {
            up.up();
        }
    });
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("4019"));
    assert!(!e.maybe_applied(), "{e:?}");
    // The first attempt never reached the mock; the second was refused; one rollback.
    assert_eq!((commits(&mock), rollbacks(&mock)), (1, 1));
    assert!(settled(&mock));
    assert!(mock.control().staged_txt(REL).is_empty());
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

/// A `401` to a commit attempt (a cached token the provider no longer takes) is a refusal of
/// that attempt: followed by the provider's stated refusal, the staged change is rolled back.
#[tokio::test]
async fn nicru_commit_answered_401_then_refused_is_rolled_back() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", COMMIT).status(401));
    mock.faults().push(refused_commit());
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!((commits(&mock), rollbacks(&mock)), (2, 1));
    assert!(settled(&mock));
}

/// A `401` to an edit is a certain refusal: the mark is cleared without a listing, so a foreign
/// change staged meanwhile is neither committed nor rolled back.
#[tokio::test]
async fn nicru_edit_answered_401_leaves_foreign_changes_alone() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let hook = control.clone();
    mock.faults().push(
        Fault::on("PUT", RECORDS)
            .run(move || {
                hook.stage_record("example.org", "foreign-edit", "TXT", "pending", None);
            })
            .status(401),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    assert!(!e.maybe_applied(), "{e:?}");
    // The operation's own lookup only: no listing to settle the edit.
    assert_eq!(mock.log().count(Some("GET"), ZONES), 1);
    assert_eq!((commits(&mock), rollbacks(&mock)), (0, 0));
    assert_eq!(control.staged_txt("foreign-edit"), ["pending"]);
    assert!(control.published_txt("foreign-edit").is_empty());
}

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------

/// The connection check, the listings and `get_soa`; writes nothing (`common::live::read_only`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_nicru_read_only() {
    common::live::read_only(ProviderId::Nicru).await;
}

/// The steps of `live_nicru_read_only` against the mock, `get_soa` among them.
#[tokio::test]
async fn nicru_read_only_holds_against_the_mock() {
    let (mock, client) = setup().await;
    mock.control().insert_record(
        "example.org",
        "@",
        "SOA",
        "ns3-l2.nic.ru. dns.nic.ru. 2011112002 1440 3600 2592000 600",
        None,
    );
    common::live::read_only_at(&client, &zone(), || mock.log().len()).await;
    assert_eq!(writes(&mock), 0);
}

/// A zone the account does not hold, an AAAA and an NS set, the bounds of the TTL
/// (`common::live::probes`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_nicru_probes() {
    common::live::probes(ProviderId::Nicru).await;
}

/// The smallest TTL the client accepts, which every set that will change is written with: a
/// changed or deleted rrset can be served from a cache for the TTL it had.
const LIVE_TTL: u32 = 30;

/// `n` seconds as an explicit TTL.
fn live_secs(n: u32) -> Option<RrsetTtl> {
    Some(RrsetTtl::from_secs(n).unwrap())
}

/// A TXT set of `values` at `name` with the TTL `ttl`.
fn live_txt_set(name: &DomainName, ttl: Option<RrsetTtl>, values: &[Txt]) -> RrSet {
    RrSet::new(
        name.clone(),
        RecordType::TXT,
        ttl,
        values.iter().map(|v| v.to_data().unwrap()),
    )
    .unwrap()
}

/// Adds and removes two values under a generated label in the zone the maintainer names, and
/// removes exactly the values it added afterwards, also when the body failed. After every add
/// and every removal that changes the set, every authoritative name server of the zone is asked
/// for the whole set (`Dns::Exact`). Each add and removal is staged and committed by the client;
/// the zone must have no staged changes when the test starts. About 40 requests and five waits
/// for the name servers (35 to 80 s each in the runs of 2026-12-06): about five minutes.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_nicru_add_and_remove() {
    const TEST: &str = "add_and_remove";
    let (client, zone) = common::live::client(ProviderId::Nicru);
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
            assert!(report.zones[0].detail.is_none(), "{report:?}");
            let [a, b] = &values;
            let served = |values: &[&Txt]| {
                common::live::dns(
                    ProviderId::Nicru,
                    &zone,
                    &name,
                    RecordType::TXT,
                    Dns::Exact(values.iter().map(|v| v.to_data().unwrap()).collect()),
                )
            };
            let ttl = live_secs(LIVE_TTL);
            assert_eq!(
                common::live::settle_value(
                    TEST,
                    "add",
                    &client,
                    &zone,
                    &name,
                    a,
                    true,
                    AddOutcome::Created,
                    || { client.add_txt_value(&zone, &name, a, ttl) }
                )
                .await
                .unwrap(),
                AddOutcome::Created
            );
            served(&[a]).await;
            assert_eq!(
                common::live::settle_value(
                    TEST,
                    "add",
                    &client,
                    &zone,
                    &name,
                    b,
                    true,
                    AddOutcome::Appended,
                    || { client.add_txt_value(&zone, &name, b, ttl) }
                )
                .await
                .unwrap(),
                AddOutcome::Appended
            );
            common::live::stop_if_rate_refused(TEST);
            assert_eq!(
                client.add_txt_value(&zone, &name, b, ttl).await.unwrap(),
                AddOutcome::AlreadyPresent
            );
            served(&[a, b]).await;
            assert_eq!(
                common::live::settle_value(
                    TEST,
                    "removal",
                    &client,
                    &zone,
                    &name,
                    a,
                    false,
                    RemoveOutcome::Removed,
                    || { client.remove_txt_value(&zone, &name, a) }
                )
                .await
                .unwrap(),
                RemoveOutcome::Removed
            );
            served(&[b]).await;
            common::live::stop_if_rate_refused(TEST);
            assert_eq!(
                client.remove_txt_value(&zone, &name, a).await.unwrap(),
                RemoveOutcome::NotPresent
            );
            assert_eq!(
                common::live::settle_value(
                    TEST,
                    "removal",
                    &client,
                    &zone,
                    &name,
                    b,
                    false,
                    RemoveOutcome::RrsetDeleted,
                    || { client.remove_txt_value(&zone, &name, b) }
                )
                .await
                .unwrap(),
                RemoveOutcome::RrsetDeleted
            );
            served(&[]).await;
            let report = client.check([&zone]).await.unwrap();
            assert!(report.zones[0].detail.is_none(), "{report:?}");
        })
    };
    let outcome = common::live::body_ended(TEST, &[&name], body.await);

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
    common::live::report_cleanup(TEST, &cleanup);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}

/// Recovery after a stop, against the live API: an add and then a removal of a TXT value under
/// a generated label, each stopped after its edit and before its commit (a client on a fresh
/// `Context` watches `staged_state` and the writer's task is aborted when the zone shows staged
/// changes; the writer is paced at 5 s, so its commit is seconds away). A client on another fresh
/// `Context`, a restarted process, then sees staged changes and no mark, is refused with
/// `Rejection::ForeignStagedChanges`, commits the add with a conditional commit naming it,
/// refuses a conditional commit of the removal that names another change, and rolls the
/// removal back. Afterwards the value is removed, also when the body failed; staged changes
/// left by a failed body are rolled back first. The zone must have no staged changes when the
/// test starts; another writer's edit staged during the test is discarded by the rollbacks.
/// About 40 requests: about two minutes.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_nicru_recovery() {
    const TEST: &str = "recovery";
    let (client, zone) = common::live::client(ProviderId::Nicru);
    let settings = common::live::env("ZONEWRIGHT_LIVE_NICRU_SETTINGS");
    let credentials = common::live::env("ZONEWRIGHT_LIVE_NICRU_CREDENTIALS");
    let build = move |interval_ms: Option<u64>| {
        let mut settings: serde_json::Value = serde_json::from_str(&settings).unwrap();
        if let Some(ms) = interval_ms {
            settings["min_request_interval_ms"] = serde_json::json!(ms);
        }
        AnyProvider::from_json(
            ProviderId::Nicru,
            &settings.to_string(),
            &SecretString::from(credentials.clone()),
            &Context::new(zonewright::ContextOptions::default()).unwrap(),
        )
        .unwrap()
    };
    let tag = format!("{:016x}", common::live::random_u64());
    let name = zone.prepend(&format!("_zw-live-{tag}")).unwrap();
    let value = txt(&format!("zw-live-{tag}-a"));

    common::live::announce(TEST, &[&name]);
    let body = {
        let (build, zone, name, tag) = (build.clone(), zone.clone(), name.clone(), tag.clone());
        tokio::spawn(async move {
            let fresh = || build(None);
            nicru_recovery(RecoveryRun {
                writer: Arc::new(build(Some(5000))),
                fresh: &fresh,
                zone,
                name,
                tag,
                poll: Duration::from_secs(1),
            })
            .await;
        })
    };
    let outcome = common::live::body_ended(TEST, &[&name], body.await);

    // Cleanup: staged changes a failed body left are rolled back, then the value is removed.
    let mut cleanup = Vec::new();
    let restarted = build(None);
    let staged = format!("{zone}: the staged state");
    if common::live::cleanup_may_send(&mut cleanup, &staged) {
        match restarted.staged_state(&zone).await {
            Ok(state) if state.staged => {
                if common::live::cleanup_may_send(&mut cleanup, &format!("{zone}: the rollback"))
                    && let Err(e) = restarted.settle_staged(&zone, Resolution::Rollback).await
                {
                    common::live::note(&e);
                    cleanup.push(format!("{zone}: staged changes not rolled back: {e}"));
                }
            }
            Ok(_) => {}
            Err(e) => {
                common::live::note(&e);
                cleanup.push(format!("{zone}: staged state not read: {e}"));
            }
        }
    }
    if common::live::cleanup_may_send(&mut cleanup, &format!("{name} TXT"))
        && let Err(e) = client.remove_txt_value(&zone, &name, &value).await
    {
        common::live::note(&e);
        cleanup.push(format!("{name} TXT: {e}"));
    }
    common::live::report_cleanup(TEST, &cleanup);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}

/// A record-level round trip under a generated label in the zone the maintainer names: an A
/// rrset created, read, listed, replaced (one member kept, one lost), repeated unchanged without
/// a write, given another TTL alone and deleted with `Expect::Matches`; a TXT rrset of a value
/// longer than one string created, read, listed and deleted. The listing holds those sets and
/// nothing else at the name. After every write and every delete every authoritative name server
/// is asked for the set (`Dns::Exact`). Afterwards it deletes exactly the rrsets of that label it
/// may have created, also when the body failed. The zone must have no staged changes when the
/// test starts. About 60 requests and six waits for the name servers: about six minutes.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_nicru_record_round_trip() {
    const TEST: &str = "record_round_trip";
    let (client, zone) = common::live::client(ProviderId::Nicru);
    let tag = common::live::random_u64();
    let name = zone.prepend(&format!("zw-live-{tag:016x}")).unwrap();
    let owner = name.as_str().to_owned();
    let first = rr(
        &owner,
        RecordType::A,
        Some(LIVE_TTL),
        &["192.0.2.1", "192.0.2.2"],
    );
    let second = rr(
        &owner,
        RecordType::A,
        Some(LIVE_TTL),
        &["192.0.2.2", "192.0.2.3"],
    );
    let third = second.clone().with_ttl(live_secs(60));
    let text = Txt::new(format!("zw-live {tag:016x} {}", "x".repeat(300))).unwrap();
    let txt_set = live_txt_set(&name, live_secs(LIVE_TTL), &[text]);

    common::live::announce(TEST, &[&name]);
    let body = {
        let (client, zone, name) = (client.clone(), zone.clone(), name.clone());
        tokio::spawn(async move {
            let served = |rtype: RecordType, records: &[RecordData]| {
                common::live::dns(
                    ProviderId::Nicru,
                    &zone,
                    &name,
                    rtype,
                    Dns::Exact(records.to_vec()),
                )
            };
            // The rrsets the listing holds at the name.
            let listed = || async {
                let listing = client.list_rrsets(&zone).await.unwrap();
                let mut at: Vec<RrSet> = listing
                    .rrsets
                    .into_iter()
                    .filter(|s| s.name() == &name)
                    .collect();
                at.sort_by_key(|s| s.rtype().to_string());
                at
            };

            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "create",
                    &client,
                    &zone,
                    &first,
                    SetOutcome::Created,
                    || { client.set_rrset(&zone, &first, Expect::Absent) }
                )
                .await
                .unwrap(),
                SetOutcome::Created
            );
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                Some(first.clone())
            );
            assert_eq!(listed().await, std::slice::from_ref(&first));
            served(RecordType::A, first.records()).await;

            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "replacement",
                    &client,
                    &zone,
                    &second,
                    SetOutcome::Replaced,
                    || { client.set_rrset(&zone, &second, Expect::Matches(&first)) }
                )
                .await
                .unwrap(),
                SetOutcome::Replaced
            );
            let log = common::live::log();
            let mark = log.mark();
            common::live::stop_if_rate_refused(TEST);
            assert_eq!(
                client.set_rrset(&zone, &second, Expect::Any).await.unwrap(),
                SetOutcome::Unchanged
            );
            assert!(
                log.since(mark).iter().all(|sent| sent.method == "GET"),
                "{:?}",
                log.since(mark)
            );
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                Some(second.clone())
            );
            served(RecordType::A, second.records()).await;

            // The TTL alone: the value is staged again with the new TTL, the old record deleted.
            assert_eq!(
                common::live::settle(
                    TEST,
                    "change of the TTL",
                    &client,
                    &zone,
                    &name,
                    RecordType::A,
                    |read| read == Some(&third),
                    SetOutcome::Replaced,
                    || { client.set_rrset(&zone, &third, Expect::Any) }
                )
                .await
                .unwrap(),
                SetOutcome::Replaced
            );
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                Some(third.clone())
            );
            served(RecordType::A, third.records()).await;

            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "create",
                    &client,
                    &zone,
                    &txt_set,
                    SetOutcome::Created,
                    || { client.set_rrset(&zone, &txt_set, Expect::Absent) }
                )
                .await
                .unwrap(),
                SetOutcome::Created
            );
            assert_eq!(
                client
                    .get_rrset(&zone, &name, RecordType::TXT)
                    .await
                    .unwrap(),
                Some(txt_set.clone())
            );
            assert_eq!(listed().await, [third.clone(), txt_set.clone()]);
            served(RecordType::TXT, txt_set.records()).await;

            for set in [&third, &txt_set] {
                let rtype = set.rtype();
                assert_eq!(
                    common::live::settle_delete(
                        TEST,
                        "delete",
                        &client,
                        &zone,
                        &name,
                        rtype,
                        DeleteOutcome::Deleted,
                        || { client.delete_rrset(&zone, &name, rtype, Expect::Matches(set)) }
                    )
                    .await
                    .unwrap(),
                    DeleteOutcome::Deleted
                );
                assert_eq!(client.get_rrset(&zone, &name, rtype).await.unwrap(), None);
                served(rtype, &[]).await;
            }
            let report = client.check([&zone]).await.unwrap();
            assert!(report.zones[0].detail.is_none(), "{report:?}");
        })
    };
    let outcome = common::live::body_ended(TEST, &[&name], body.await);

    // Cleanup: the rrsets of the generated name only.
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
    common::live::report_cleanup(TEST, &cleanup);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}

/// The record of the requests a run of the assumptions sent: the live run's (the transport's
/// events) or the mock's request log.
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

    /// The method and the status of every request since `mark`.
    fn since(&self, mark: usize) -> Vec<(String, Option<u16>)> {
        match self {
            Requests::Live(log) => log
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

    /// The number of requests since `mark`.
    fn count_since(&self, mark: usize) -> usize {
        self.since(mark).len()
    }

    /// Method and status of every request since `mark`, for the record of a run.
    fn sent(&self, mark: usize) -> String {
        let sent: Vec<String> = self
            .since(mark)
            .iter()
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
}

/// Everything one run of the assumptions works with.
struct NicruRun {
    /// The client of every step but those of two writers at once.
    client: Arc<AnyProvider>,
    /// A second client with a context, and so name and zone locks, of its own.
    other: Arc<AnyProvider>,
    zone: DomainName,
    /// The fixed test prefix: the label is `<prefix>-<tag>`.
    prefix: String,
    tag: String,
    /// The 16 hex digits of the experiment's label.
    experiment_tag: String,
    requests: Requests,
    /// False against the mock: the name servers are not asked.
    dns: bool,
}

/// [`live_served_all`] when `dns` is set; nothing otherwise.
async fn served_all(dns: bool, zone: &DomainName, checks: Vec<LiveCheck>) -> Vec<String> {
    if dns {
        live_served_all(zone, checks).await
    } else {
        Vec::new()
    }
}

/// `labels` (one or more, dot-separated) below `base`: `prepend` takes one label.
fn live_owner(base: &DomainName, labels: &str) -> DomainName {
    labels
        .rsplit('.')
        .fold(base.clone(), |name, label| name.prepend(label).unwrap())
}

/// The SRV name `<label><suffix>._sip._tcp` below `zone`: the API takes an SRV record only at
/// `_service._protocol` or `name._service._protocol` below the zone (observed on 2026-12-07),
/// so a test's SRV names begin with its label instead of lying below it.
fn live_srv_name(zone: &DomainName, label: &str, suffix: &str) -> DomainName {
    zone.prepend("_tcp")
        .unwrap()
        .prepend("_sip")
        .unwrap()
        .prepend(&format!("{label}{suffix}"))
        .unwrap()
}

/// One question for the name servers: a name, a type, and the exact records expected (none:
/// the rrset is gone).
type LiveCheck = (DomainName, RecordType, Vec<RecordData>);

/// `common::live::dns` with `Dns::Exact` for every check at once, each as a task of its own,
/// so that the waits overlap: what a check costs is the slowest name server, not the sum. A
/// delegation (an NS rrset below the zone) is answered with a referral and not with the set: it
/// is skipped, and the skip is printed. Returns the checks that did not hold, as text; the helper
/// prints each server's last answer itself.
// The output of a live run is its record.
#[allow(clippy::print_stderr)]
async fn live_served_all(zone: &DomainName, checks: Vec<LiveCheck>) -> Vec<String> {
    let mut tasks = Vec::new();
    for (name, rtype, expected) in checks {
        if rtype == RecordType::NS && &name != zone {
            eprintln!(
                "live: dns: SKIPPED for {name} {rtype} (a delegation is answered with a referral)"
            );
            continue;
        }
        let zone = zone.clone();
        let what = format!("{name} {rtype} {expected:?}");
        tasks.push(tokio::spawn(async move {
            let asked = tokio::spawn(async move {
                common::live::dns(ProviderId::Nicru, &zone, &name, rtype, Dns::Exact(expected))
                    .await;
            });
            (what, asked.await.is_ok())
        }));
    }
    let mut failed = Vec::new();
    for task in tasks {
        match task.await {
            Ok((_, true)) => {}
            Ok((what, false)) => {
                failed.push(format!("the name servers do not serve exactly {what}"))
            }
            Err(e) => failed.push(format!("a name-server check did not finish: {e}")),
        }
    }
    failed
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

/// Exercises what the client assumes and the provider's documentation does not show (design
/// section 13.4, items 17, 21 and 22, and the assumptions marked in `src/providers/nicru/`), in
/// the zone `ZONEWRIGHT_LIVE_NICRU_ZONE` under one generated label
/// `<ZONEWRIGHT_LIVE_NICRU_PREFIX>-<16 hex digits>`; it writes nothing at the zone itself. Every
/// step prints what it met (`live: assumptions: ...`); a step that does not meet what the client
/// assumes is noted and the run goes on, and the test fails at its end with the list.
///
/// Every write of the client is staged and then committed by the client, one commit per
/// operation, and the client's API takes one rrset per operation, so nothing can be batched into
/// one commit; what can be batched is the wait for the name servers: the sets of one phase are
/// asked at the same time. Every set that will change has the TTL 30, the smallest the client
/// accepts.
///
/// 1. The zone itself, read only: SOA and NS through `get_rrset`, and the NS rrset at the name
///    servers.
/// 2. Staged state: an NS rrset whose target is a name inside the zone without an address record
///    is refused at the commit; the client returns the refusal (`Rejected`, nothing applied)
///    after rolling its staged record back, and the zone shows no staged changes afterwards.
/// 3. One rrset or more of every type the capabilities call writable (A, AAAA, CAA, CNAME, DNAME,
///    MX, NS, PTR, SRV, TXT; CAA in the forms observed on 2026-12-08), created with `Expect::Absent`, read back equal and canonical with
///    `get_rrset`, and `Unchanged` without a write when set again: names at the label itself,
///    below it, a wildcard (`*.wild`), and for SRV `<label>._sip._tcp` and `_sip._tcp.<label>`
///    (the API takes an SRV record only at `_service._protocol` followed by any labels or
///    `name._service._protocol`, observed on 2026-12-07); sets of two members for A, AAAA, MX, NS,
///    PTR, SRV and TXT; targets outside the zone, inside it (`host`, which has an address record,
///    so that the NS delegation to it is committed) and the zone itself for CNAME, MX, PTR and
///    SRV (the API lists it as `@`, observed on 2026-12-07, which the client reads as the zone
///    itself; a DNAME to it is in step 9); TTL 30 on
///    most sets, none on one (the configured TTL) and the provider's default on one; TXT values
///    of each class observed on 2026-12-07 to be taken literally (a space and `;`, a double
///    quote, a backslash, text outside ASCII, a value wrapped in quotes, one over 255 octets).
/// 4. `list_rrsets` holds every one of those sets with the same records and TTL, and nothing
///    else under the label; what it skipped is printed, with the number of listing requests.
/// 5. The name servers serve exactly each set, the wildcard asked by its own name; the NS
///    delegation is read through the API only.
/// 6. Replacements that keep the TTL: an A set that keeps one member and loses one, a CNAME
///    target, an MX priority only, an SRV port only, one TXT value; then a change of the TTL
///    alone (30 to 60) on one set of every type, and on the set with the provider's default to
///    30 and back. Each set is read back and asked at the name servers.
/// 7. Refusals before any write: TXT values the client cannot write (empty, a space at the end,
///    longer than 32000 octets, two spaces in a row, octets that are not UTF-8, a control
///    character) through `set_rrset` (after its read) and through `add_txt_value` (before any
///    request), an SRV set at `srv.<label>` (not a form the API takes), and a CAA set whose value
///    needs quoting.
/// 8. TXT value operations on the set the record level wrote (a value with a quote, a backslash
///    and text outside ASCII joins it and leaves it; the others stay), and two clients of
///    different contexts adding the same value at a name of its own at once; each asked at the
///    name servers. Then the TXT strings kept (section 6, item 12; `common::live::kept_txt`) at
///    `txt-kept` below the label: a set of the kept reading with a DNS-SD attribute list of two
///    strings of 19 octets of record text and one string of 254 octets (the forms the client
///    writes, decision 149 (8)), read back string for string, `Unchanged` on a repeat,
///    listed in the kept reading and served string for string; its TTL changed in the joined
///    reading with every record's strings kept (each record re-created, as nic.ru has no edit
///    call); a change of the cuts alone written, read back and served; deleted.
/// 9. Observations of what the provider checks at the commit, each printed and deleted at once,
///    never failing the test unless a delete fails or a refusal leaves changes staged: an NS
///    rrset whose target is the zone itself, a name with only an AAAA record, a name a wildcard
///    covers and a CNAME; an MX and an SRV rrset whose target inside the zone does not exist; a
///    DNAME to the zone itself (refused with code 4019 on 2026-12-07, the zone having no address
///    record at its apex); an SRV set at `_svc._tcp.<label>`, a service the API does not take
///    (refused at the `PUT`, code 4315, on 2026-12-07).
/// 10. Deletes: the TXT set by two clients of different contexts at once (the slower one may be
///     refused because the faster one's change is staged, or answered that a record is gone),
///     every other set by one with `Expect::Matches`; a read at once afterwards finds nothing,
///     and then no name server serves any of them (a set whose delete failed is not asked).
/// 11. Last, an experiment that only prints, under a second generated label: the name servers are
///     asked for an A set at `asked-first` before it exists, then it and a wildcard next to it
///     are created and observed for up to 300 s, at the same time as the waits of step 10.
///
/// The zone must have no staged changes when the test starts, and the test checks that it has
/// none at its end. Not covered, because an ordinary account cannot show it or the client never
/// sends it: rate limiting (left to a probe of plain requests); an expired token and
/// the token lifetime; `has-primary="false"` and a zone under several services; changes staged by
/// another writer at the same moment as a commit; the listing while changes are staged and a
/// commit or rollback without staged changes (the client never stages without committing in the
/// same operation; observed with plain requests); a zone larger than the
/// transport's 4 MiB answer bound; the raw text of the API's answers (bodies are never printed).
///
/// About 500 requests (480 on 2026-12-07), at the client's pace of one per 500 ms, and five
/// phases of waits for the name servers (25 to 85 s each on 2026-12-07), with the experiment's
/// waits inside the last: about 8 minutes when every step holds (the run of 2026-12-07 took 27
/// minutes, 20 of them a wait for three sets whose delete had failed). Everything it created is deleted afterwards by name and type, also
/// when a step failed, trying each deletion up to three times (an operation that finds this
/// process's refused changes staged rolls them back and returns the refusal; its repeat does the
/// work), and then it checks that the zone shows no staged changes. If a run is killed, or the
/// cleanup reports that staged changes are left, they have to be discarded by hand before the
/// next run: in the provider's control panel, or with the API's rollback
/// (`POST …/dns-master/services/{service}/zones/{zone}/rollback`), and the records the run
/// announced deleted.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_nicru_assumptions() {
    let log = common::live::log();
    let (client, zone) = common::live::client(ProviderId::Nicru);
    // A second client with a context, and so with name and zone locks, of its own.
    let (other, _) = common::live::client(ProviderId::Nicru);
    nicru_assumptions(NicruRun {
        client,
        other,
        zone,
        prefix: common::live::env("ZONEWRIGHT_LIVE_NICRU_PREFIX"),
        tag: format!("{:016x}", common::live::random_u64()),
        experiment_tag: format!("{:016x}", common::live::random_u64()),
        requests: Requests::Live(log),
        dns: true,
    })
    .await;
}

/// The items of `live_nicru_assumptions`, for the live API or for the mock (`NicruRun`); fails
/// at its end with every item that did not hold, after the cleanup.
// The output of a run is its record.
#[allow(clippy::print_stderr)]
async fn nicru_assumptions(run: NicruRun) {
    const TEST: &str = "assumptions";
    /// The TTL the changes of the TTL alone ask for.
    const RAISED_TTL: u32 = 60;

    let NicruRun {
        client,
        other,
        zone,
        prefix,
        tag,
        experiment_tag,
        requests,
        dns,
    } = run;
    let id = ProviderId::Nicru;
    let capabilities = id.meta().capabilities;
    let base = zone.prepend(&format!("{prefix}-{tag}")).unwrap();
    assert_ne!(base, zone);
    let owner = |labels: &str| live_owner(&base, labels);
    let label = format!("{prefix}-{tag}");
    let srv_name = |suffix: &str| live_srv_name(&zone, &label, suffix);
    let set = |name: DomainName, rtype: RecordType, ttl: Option<RrsetTtl>, texts: &[String]| {
        RrSet::new(name, rtype, ttl, texts.iter().map(|t| rdata(rtype, t))).unwrap()
    };
    let ttl = live_secs(LIVE_TTL);
    let host = owner("host");
    let apex = zone.to_string();
    let s = |text: &str| text.to_owned();

    // The TXT values of each class observed to be taken literally.
    let literal = [
        txt("two words; k=v"),
        txt("a\"b"),
        txt("a\\b"),
        txt("café"),
        txt("\"quoted words\""),
        txt(&format!("zw-live {tag} {}", "x".repeat(280))),
    ];
    let txt_name = owner("txt");
    let sets: Vec<RrSet> = vec![
        // The address of the name the targets inside the zone point at; written first, so that
        // the delegation to it is committed.
        set(
            host.clone(),
            RecordType::A,
            ttl,
            &[s("192.0.2.1"), s("192.0.2.2")],
        ),
        set(
            base.clone(),
            RecordType::AAAA,
            ttl,
            &[s("2001:db8::10"), s("2001:db8::11")],
        ),
        set(owner("*.wild"), RecordType::A, ttl, &[s("192.0.2.20")]),
        set(owner("ttl-none"), RecordType::A, None, &[s("192.0.2.21")]),
        set(
            owner("ttl-default"),
            RecordType::A,
            Some(RrsetTtl::ProviderDefault),
            &[s("192.0.2.22")],
        ),
        set(
            owner("alias"),
            RecordType::CNAME,
            ttl,
            &[s("target.example.net.")],
        ),
        set(
            owner("alias-in"),
            RecordType::CNAME,
            ttl,
            &[host.to_string()],
        ),
        set(
            owner("alias-apex"),
            RecordType::CNAME,
            ttl,
            std::slice::from_ref(&apex),
        ),
        set(owner("dname"), RecordType::DNAME, ttl, &[s("example.net.")]),
        // CAA in the forms observed taken and served on 2026-12-08.
        set(
            owner("caa"),
            "CAA".parse().unwrap(),
            ttl,
            &[
                s("0 issue \"ca.example.net\""),
                s("0 issuewild \";\""),
                s("128 iodef \"mailto:security@example.net\""),
            ],
        ),
        set(
            owner("dname-in"),
            RecordType::DNAME,
            ttl,
            &[host.to_string()],
        ),
        set(
            owner("mx"),
            RecordType::MX,
            ttl,
            &[format!("10 {host}"), s("20 mx.example.net.")],
        ),
        set(
            owner("mx-apex"),
            RecordType::MX,
            ttl,
            &[format!("10 {apex}")],
        ),
        set(
            owner("sub"),
            RecordType::NS,
            ttl,
            &[host.to_string(), s("ns.zw-live.example.net.")],
        ),
        set(
            owner("ptr"),
            RecordType::PTR,
            ttl,
            &[host.to_string(), s("ptr.example.net.")],
        ),
        set(
            owner("ptr-apex"),
            RecordType::PTR,
            ttl,
            std::slice::from_ref(&apex),
        ),
        set(
            srv_name(""),
            RecordType::SRV,
            ttl,
            &[
                format!("10 20 5060 {host}"),
                s("20 0 5061 sip.example.net."),
            ],
        ),
        set(
            srv_name("-apex"),
            RecordType::SRV,
            ttl,
            &[format!("10 20 5060 {apex}")],
        ),
        // `_service._protocol` followed by labels: taken and listed on 2026-12-07.
        set(
            owner("_sip._tcp"),
            RecordType::SRV,
            ttl,
            &[format!("10 20 5061 {host}")],
        ),
        live_txt_set(&txt_name, ttl, &literal),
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
        assert!(s.name() != &zone, "a set at the zone itself");
    }
    // Step 2: a delegation to a name inside the zone without any record there.
    let refused = set(
        owner("sub-refused"),
        RecordType::NS,
        None,
        &[owner("ns").to_string()],
    );
    // Step 9: what the provider checks at the commit.
    let observed = vec![
        set(
            owner("obs-ns-apex"),
            RecordType::NS,
            ttl,
            std::slice::from_ref(&apex),
        ),
        set(owner("obs-ns-v6"), RecordType::NS, ttl, &[base.to_string()]),
        set(
            owner("obs-ns-wild"),
            RecordType::NS,
            ttl,
            &[owner("x.wild").to_string()],
        ),
        set(
            owner("obs-ns-cname"),
            RecordType::NS,
            ttl,
            &[owner("alias-in").to_string()],
        ),
        set(
            owner("obs-mx"),
            RecordType::MX,
            ttl,
            &[format!("10 {}", owner("missing"))],
        ),
        set(
            srv_name("-obs"),
            RecordType::SRV,
            ttl,
            &[format!("10 20 5060 {}", owner("missing"))],
        ),
        // An SRV set with a service the API does not take: refused at the `PUT` (observed on
        // 2026-12-07, code 4315).
        set(
            owner("_svc._tcp"),
            RecordType::SRV,
            ttl,
            &[s("10 20 5060 sip.example.net.")],
        ),
        // A DNAME to the zone itself: refused at the commit where the zone has no address
        // record at its apex (observed on 2026-12-07, code 4019).
        set(
            owner("dname-apex"),
            RecordType::DNAME,
            ttl,
            std::slice::from_ref(&apex),
        ),
    ];
    let refused_txt = owner("txt-refused");
    let race_name = owner("txt-race");
    // The experiment of step 11, under a label of its own.
    let experiment_base = zone.prepend(&format!("{prefix}-{experiment_tag}")).unwrap();
    assert_ne!(experiment_base, base);
    let experiment = [
        set(
            experiment_base.prepend("asked-first").unwrap(),
            RecordType::A,
            ttl,
            &[s("192.0.2.30")],
        ),
        set(
            experiment_base.prepend("*").unwrap(),
            RecordType::A,
            ttl,
            &[s("192.0.2.31")],
        ),
    ];
    // In the order of the cleanup: a delegation before the address record it needs.
    let mut created: Vec<(DomainName, RecordType)> =
        vec![(refused.name().clone(), refused.rtype())];
    created.extend(observed.iter().map(|s| (s.name().clone(), s.rtype())));
    created.extend(sets.iter().rev().map(|s| (s.name().clone(), s.rtype())));
    created.push((refused_txt.clone(), RecordType::TXT));
    created.push((race_name.clone(), RecordType::TXT));
    created.push((common::live::kept_txt_name(&base), RecordType::TXT));
    created.extend(experiment.iter().map(|s| (s.name().clone(), s.rtype())));
    common::live::announce(
        TEST,
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
    );

    let body = tokio::spawn({
        let (client, other, zone, base, sets, host) = (
            client.clone(),
            other.clone(),
            zone.clone(),
            base.clone(),
            sets.clone(),
            host.clone(),
        );
        let (refused, observed, experiment) =
            (refused.clone(), observed.clone(), experiment.clone());
        let (txt_name, refused_txt, race_name, tag) = (
            txt_name.clone(),
            refused_txt.clone(),
            race_name.clone(),
            tag.clone(),
        );
        let requests = requests.clone();
        async move {
            let owner = |labels: &str| live_owner(&base, labels);
            let label = base
                .as_str()
                .split('.')
                .next()
                .unwrap_or_default()
                .to_owned();
            let srv_name = |suffix: &str| live_srv_name(&zone, &label, suffix);
            // A name the test writes: below the label, or an SRV name that begins with it.
            let ours = |name: &DomainName| {
                name.is_within(&base) || name.as_str().starts_with(label.as_str())
            };
            let set =
                |name: DomainName, rtype: RecordType, ttl: Option<RrsetTtl>, texts: &[String]| {
                    RrSet::new(name, rtype, ttl, texts.iter().map(|t| rdata(rtype, t))).unwrap()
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
            let find = |name: &DomainName, rtype: RecordType| {
                sets.iter()
                    .find(|s| s.name() == name && s.rtype() == rtype)
                    .unwrap()
                    .clone()
            };
            let staged_nothing = |report: &zonewright::CheckReport| {
                report.zones.first().is_some_and(|z| z.detail.is_none())
            };

            // 1. The zone itself, read only.
            let report = client.check([&zone]).await.unwrap();
            assert!(
                report.credentials_verified && report.zones[0].found,
                "{report:?}"
            );
            assert!(
                staged_nothing(&report),
                "the zone has staged changes before the test: {report:?}"
            );
            let soa = client.get_rrset(&zone, &zone, RecordType::SOA).await;
            eprintln!("live: {TEST}: the zone's SOA reads as {soa:?}");
            note(
                matches!(&soa, Ok(Some(soa)) if soa.records().iter().all(RecordData::is_canonical)),
                format!("the zone's SOA does not read as canonical data: {soa:?}"),
            );
            let apex_ns = client.get_rrset(&zone, &zone, RecordType::NS).await;
            eprintln!("live: {TEST}: the zone's NS rrset reads as {apex_ns:?}");
            let mut checks: Vec<LiveCheck> = Vec::new();
            match &apex_ns {
                Ok(Some(apex_ns)) => {
                    note(
                        apex_ns.records().iter().all(RecordData::is_canonical),
                        "the zone's NS rrset holds non-canonical data".to_owned(),
                    );
                    checks.push((zone.clone(), RecordType::NS, apex_ns.records().to_vec()));
                }
                read => {
                    note(
                        false,
                        format!("the zone's NS rrset cannot be read: {read:?}"),
                    );
                }
            }

            // 2. The refused delegation: the provider's refusal, and nothing left staged.
            let mark = requests.mark();
            let outcome = common::live::settle_set(
                TEST,
                "create",
                &client,
                &zone,
                &refused,
                SetOutcome::Created,
                || client.set_rrset(&zone, &refused, Expect::Absent),
            )
            .await;
            eprintln!(
                "live: {TEST}: an NS set with a target inside the zone without an address gave \
                 {outcome:?}, sent {}",
                requests.sent(mark)
            );
            note(
                matches!(&outcome, Err(e) if e.kind() == ErrorKind::Rejected && !e.maybe_applied()),
                format!("the refused delegation: {outcome:?}"),
            );
            let report = client.check([&zone]).await;
            note(
                matches!(&report, Ok(report) if staged_nothing(report)),
                format!("staged changes after the refused commit: {report:?}"),
            );
            let read = client
                .get_rrset(&zone, refused.name(), RecordType::NS)
                .await;
            note(
                matches!(read, Ok(None)),
                format!("the refused delegation reads {read:?}"),
            );

            // 3. Every set: created, read back equal and canonical, unchanged on a repeat.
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
                    "live: {TEST}: create {name} {rtype} {:?} TTL {:?}: {outcome:?}, sent {}",
                    set.records(),
                    set.ttl(),
                    requests.sent(mark)
                );
                if !note(
                    matches!(outcome, Ok(SetOutcome::Created)),
                    format!("create {name} {rtype}: {outcome:?}"),
                ) {
                    continue;
                }
                written.push(set.clone());
                let read = client.get_rrset(&zone, name, rtype).await;
                eprintln!("live: {TEST}: read {name} {rtype}: {read:?}");
                let equal = matches!(&read, Ok(Some(read)) if read.same_records(set)
                    && read.records().iter().all(RecordData::is_canonical));
                note(
                    equal,
                    format!("{name} {rtype} does not read back as written: {read:?}"),
                );
                if let (Some(asked), Ok(Some(read))) = (set.ttl(), &read) {
                    note(
                        read.ttl() == Some(asked),
                        format!(
                            "{name} {rtype} written with TTL {asked:?} reads {:?}",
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
                note(
                    matches!(repeat, Ok(SetOutcome::Unchanged)) && !requests.wrote(mark),
                    format!("a repeat of {name} {rtype} is not unchanged: {repeat:?}"),
                );
            }

            // 4. The listing of the zone.
            let mark = requests.mark();
            let listing = client.list_rrsets(&zone).await;
            eprintln!(
                "live: {TEST}: the listing: {:?}, sent {}",
                listing
                    .as_ref()
                    .map(|l| (l.rrsets.len(), l.skipped.len()))
                    .map_err(ToString::to_string),
                requests.sent(mark)
            );
            match &listing {
                Ok(listing) => {
                    for skipped in &listing.skipped {
                        eprintln!(
                            "live: {TEST}: the listing skipped {} {}: {:?}",
                            skipped.name, skipped.type_name, skipped.reason
                        );
                    }
                    let below: Vec<&RrSet> =
                        listing.rrsets.iter().filter(|l| ours(l.name())).collect();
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
                            below.iter().any(|listed| {
                                listed.same_records(set)
                                    && (set.ttl().is_none() || listed.ttl() == set.ttl())
                            }),
                            format!(
                                "{} {} is not in the listing as written",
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

            // 5. The name servers, every set at once (and the zone's NS rrset).
            checks.extend(
                written
                    .iter()
                    .map(|w| (w.name().clone(), w.rtype(), w.records().to_vec())),
            );
            for what in served_all(dns, &zone, checks).await {
                note(false, what);
            }

            // 6. Replacements that keep the TTL, then a change of the TTL alone. The sets as they
            // are now are in `written`, and a change that held takes the place of its set.
            let moved = |name: &DomainName, rtype: RecordType, texts: &[String]| {
                let was = find(name, rtype);
                set(name.clone(), rtype, was.ttl(), texts)
            };
            let mut changes: Vec<RrSet> = vec![
                moved(&host, RecordType::A, &[s("192.0.2.2"), s("192.0.2.3")]),
                moved(&owner("alias"), RecordType::CNAME, &[host.to_string()]),
                moved(
                    &owner("mx"),
                    RecordType::MX,
                    &[format!("30 {host}"), s("20 mx.example.net.")],
                ),
                moved(
                    &srv_name(""),
                    RecordType::SRV,
                    &[
                        format!("10 20 5062 {host}"),
                        s("20 0 5061 sip.example.net."),
                    ],
                ),
            ];
            let mut changed_values = literal.to_vec();
            if let Some(last) = changed_values.get_mut(3) {
                *last = txt(&format!("naïve {tag}"));
            }
            changes.push(live_txt_set(&txt_name, ttl, &changed_values));
            let mut retuned_types = Vec::new();
            let mut checks: Vec<LiveCheck> = Vec::new();
            for after in changes {
                let (name, rtype) = (after.name().clone(), after.rtype());
                let Some(position) = written
                    .iter()
                    .position(|w| w.name() == &name && w.rtype() == rtype)
                else {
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
                let read = client.get_rrset(&zone, &name, rtype).await;
                eprintln!("live: {TEST}: after the replacement {name} {rtype} reads {read:?}");
                let ok = matches!(outcome, Ok(SetOutcome::Replaced))
                    && matches!(&read, Ok(Some(read)) if read == &after);
                if note(
                    ok,
                    format!("the replacement of {name} {rtype} did not hold"),
                ) && let Some(slot) = written.get_mut(position)
                {
                    *slot = after;
                }
            }
            let ttl_default = owner("ttl-default");
            for (name, rtype) in [
                (host.clone(), RecordType::A),
                (base.clone(), RecordType::AAAA),
                (owner("alias"), RecordType::CNAME),
                (owner("dname"), RecordType::DNAME),
                (owner("caa"), "CAA".parse().unwrap()),
                (owner("mx"), RecordType::MX),
                (owner("sub"), RecordType::NS),
                (owner("ptr"), RecordType::PTR),
                (srv_name(""), RecordType::SRV),
                (txt_name.clone(), RecordType::TXT),
                (ttl_default.clone(), RecordType::A),
                (ttl_default.clone(), RecordType::A),
            ] {
                let Some(position) = written
                    .iter()
                    .position(|w| w.name() == &name && w.rtype() == rtype)
                else {
                    continue;
                };
                let Some(now) = written.get(position).cloned() else {
                    continue;
                };
                // The set with the provider's default goes to 30 and back.
                let new_ttl = if name == ttl_default {
                    if now.ttl() == Some(RrsetTtl::ProviderDefault) {
                        ttl
                    } else {
                        Some(RrsetTtl::ProviderDefault)
                    }
                } else {
                    live_secs(RAISED_TTL)
                };
                let retuned = now.clone().with_ttl(new_ttl);
                let mark = requests.mark();
                // The records stay as they were: settled by the whole set, its TTL included.
                let outcome = common::live::settle(
                    TEST,
                    "change of the TTL",
                    &client,
                    &zone,
                    &name,
                    rtype,
                    |read| read == Some(&retuned),
                    SetOutcome::Replaced,
                    || client.set_rrset(&zone, &retuned, Expect::Any),
                )
                .await;
                eprintln!(
                    "live: {TEST}: TTL alone on {name} {rtype} to {new_ttl:?}: {outcome:?}, sent {}",
                    requests.sent(mark)
                );
                let read = client.get_rrset(&zone, &name, rtype).await;
                eprintln!("live: {TEST}: after the TTL change {name} {rtype} reads {read:?}");
                let ok = matches!(outcome, Ok(SetOutcome::Replaced))
                    && matches!(&read, Ok(Some(read)) if read == &retuned);
                if note(
                    ok,
                    format!(
                        "a TTL change of {name} {rtype} did not leave the set with the new TTL"
                    ),
                ) {
                    retuned_types.push(rtype);
                    if let Some(slot) = written.get_mut(position) {
                        *slot = retuned;
                    }
                }
            }
            for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
                note(
                    retuned_types.contains(rtype),
                    format!("no TTL change of a set of type {rtype} held"),
                );
            }
            // Every set a replacement or a TTL change touched, as it is now.
            checks.extend(
                written
                    .iter()
                    .filter(|w| !sets.contains(w))
                    .map(|w| (w.name().clone(), w.rtype(), w.records().to_vec())),
            );
            for what in served_all(dns, &zone, checks).await {
                note(false, what);
            }

            // 7. Refusals before any write.
            for (value, what) in [
                (Txt::new(Vec::new()).unwrap(), "an empty TXT value"),
                (
                    txt(&"x".repeat(32_001)),
                    "a TXT value longer than 32000 octets",
                ),
                (txt("trailing space "), "a TXT value with a trailing space"),
                (txt("two  spaces"), "a TXT value with two spaces in a row"),
                (txt("two  spaces"), "a TXT value with two spaces in a row"),
                (
                    Txt::new(vec![b'a', 0xff]).unwrap(),
                    "a TXT value that is not UTF-8",
                ),
                (txt("tab\there"), "a TXT value with a control character"),
            ] {
                let refused_set = live_txt_set(&refused_txt, ttl, std::slice::from_ref(&value));
                let mark = requests.mark();
                common::live::stop_if_rate_refused(TEST);
                let outcome = client.set_rrset(&zone, &refused_set, Expect::Any).await;
                eprintln!(
                    "live: {TEST}: {what} through set_rrset: {:?}, sent {}",
                    outcome.as_ref().map_err(Error::kind),
                    requests.sent(mark)
                );
                note(
                    matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
                        && !requests.wrote(mark),
                    format!("{what} was not refused by set_rrset before a write"),
                );
                let mark = requests.mark();
                common::live::stop_if_rate_refused(TEST);
                let outcome = client.add_txt_value(&zone, &refused_txt, &value, ttl).await;
                eprintln!(
                    "live: {TEST}: {what} through add_txt_value: {:?}, sent {}",
                    outcome.as_ref().map_err(Error::kind),
                    requests.sent(mark)
                );
                note(
                    matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput)
                        && requests.count_since(mark) == 0,
                    format!("{what} was not refused by add_txt_value before any request"),
                );
            }
            for (refused_set, what) in [
                (
                    set(
                        owner("srv"),
                        RecordType::SRV,
                        ttl,
                        &[s("10 20 5060 sip.example.net.")],
                    ),
                    "an SRV set at a name outside the forms the API takes",
                ),
                (
                    set(
                        owner("caa-refused"),
                        "CAA".parse().unwrap(),
                        ttl,
                        &[s("0 issue \"a b\"")],
                    ),
                    "a CAA set with a value that needs quoting",
                ),
            ] {
                let mark = requests.mark();
                common::live::stop_if_rate_refused(TEST);
                let outcome = client.set_rrset(&zone, &refused_set, Expect::Any).await;
                eprintln!(
                    "live: {TEST}: {what} through set_rrset: {:?}, sent {}",
                    outcome.as_ref().map_err(Error::kind),
                    requests.sent(mark)
                );
                note(
                    matches!(&outcome, Err(e) if matches!(
                        e.kind(),
                        ErrorKind::InvalidInput | ErrorKind::UnsupportedRecordType
                    )) && !requests.wrote(mark),
                    format!("{what} was not refused before a write"),
                );
            }

            // 8. TXT value operations on the set the record level wrote, and two clients adding
            // the same value at a name of its own at once.
            let mut checks: Vec<LiveCheck> = Vec::new();
            let txt_now = written
                .iter()
                .find(|w| w.name() == &txt_name && w.rtype() == RecordType::TXT)
                .cloned();
            let joined = txt(&format!("added \"q\" \\ é {tag}"));
            if let Some(txt_now) = &txt_now {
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
                eprintln!("live: {TEST}: a value added to {txt_name} TXT: {added:?}");
                note(
                    matches!(added, Ok(AddOutcome::Appended)),
                    format!("a value added to the TXT set: {added:?}"),
                );
                common::live::stop_if_rate_refused(TEST);
                let again = client.add_txt_value(&zone, &txt_name, &joined, None).await;
                note(
                    matches!(again, Ok(AddOutcome::AlreadyPresent)),
                    format!("the value added again: {again:?}"),
                );
                let mut with_joined = txt_now.records().to_vec();
                with_joined.push(joined.to_data().unwrap());
                let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
                eprintln!("live: {TEST}: with the value {txt_name} TXT reads {read:?}");
                note(
                    matches!(&read, Ok(Some(read)) if read.records().len() == with_joined.len()
                        && with_joined.iter().all(|r| read.contains(r))),
                    "the TXT set does not hold its values and the added one".to_owned(),
                );
                checks.push((txt_name.clone(), RecordType::TXT, with_joined));
            }
            let raced = txt(&format!("zw-live-{tag}-raced"));
            let (a, b) = tokio::join!(
                client.add_txt_value(&zone, &race_name, &raced, ttl),
                other.add_txt_value(&zone, &race_name, &raced, ttl),
            );
            eprintln!(
                "live: {TEST}: two clients of different contexts added one value at once: {a:?} \
                 and {b:?}"
            );
            let added = |o: &Result<AddOutcome, Error>| {
                matches!(
                    o,
                    Ok(AddOutcome::Created | AddOutcome::Appended | AddOutcome::AlreadyPresent)
                )
            };
            let refused_or_added = |o: &Result<AddOutcome, Error>| {
                added(o) || matches!(o, Err(e) if e.kind() == ErrorKind::Rejected)
            };
            note(
                (added(&a) && refused_or_added(&b)) || (added(&b) && refused_or_added(&a)),
                format!("two adds of one value at once: {a:?} and {b:?}"),
            );
            let read = client.get_rrset(&zone, &race_name, RecordType::TXT).await;
            eprintln!("live: {TEST}: after the two adds {race_name} TXT reads {read:?}");
            note(
                matches!(&read, Ok(Some(read)) if read.contains(&raced.to_data().unwrap())),
                format!("the value added twice at once is not there: {read:?}"),
            );
            checks.push((
                race_name.clone(),
                RecordType::TXT,
                vec![raced.to_data().unwrap()],
            ));
            for what in served_all(dns, &zone, checks).await {
                note(false, what);
            }
            if let Some(txt_now) = &txt_now {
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
                note(
                    matches!(removed, Ok(RemoveOutcome::Removed)),
                    format!("the value removed from the TXT set: {removed:?}"),
                );
                let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
                note(
                    matches!(&read, Ok(Some(read)) if read == txt_now),
                    format!("after the removal the TXT set reads {read:?}"),
                );
            }
            let removed = common::live::settle_value(
                TEST,
                "removal",
                &client,
                &zone,
                &race_name,
                &raced,
                false,
                RemoveOutcome::RrsetDeleted,
                || client.remove_txt_value(&zone, &race_name, &raced),
            )
            .await;
            note(
                matches!(removed, Ok(RemoveOutcome::RrsetDeleted)),
                format!("the value added twice, removed: {removed:?}"),
            );
            let mut checks: Vec<LiveCheck> = vec![(race_name.clone(), RecordType::TXT, Vec::new())];
            if let Some(txt_now) = &txt_now {
                checks.push((
                    txt_name.clone(),
                    RecordType::TXT,
                    txt_now.records().to_vec(),
                ));
            }
            for what in served_all(dns, &zone, checks).await {
                note(false, what);
            }

            // 8a. The TXT strings kept (`TESTING_PROVIDERS.md`, section 6, item 12), at a name
            // of their own, deleted by the step. The client writes only the forms seen served as
            // listed (`kept_form_seen` in `records.rs`, note 3; decision 149 (8)): one string of
            // at most 254 octets and two strings of a record text of at most 19 octets.
            let kept_forms = [
                zonewright::CharacterStrings::new(["txtvers=1", "pdl=a/b"]).unwrap(),
                zonewright::CharacterStrings::new(["x".repeat(254)]).unwrap(),
            ];
            for finding in common::live::kept_txt(
                TEST,
                &client,
                &zone,
                &common::live::kept_txt_name(&base),
                &kept_forms,
                (LIVE_TTL, RAISED_TTL),
                dns,
                || requests.mark(),
                |mark| requests.wrote(mark),
            )
            .await
            {
                note(false, finding);
            }

            // 9. What the provider checks at the commit: observations, deleted at once.
            for probe in &observed {
                let (name, rtype) = (probe.name(), probe.rtype());
                let mark = requests.mark();
                let outcome = common::live::settle_set(
                    TEST,
                    "create",
                    &client,
                    &zone,
                    probe,
                    SetOutcome::Created,
                    || client.set_rrset(&zone, probe, Expect::Absent),
                )
                .await;
                eprintln!(
                    "live: {TEST}: observation: {name} {rtype} {:?}: {outcome:?}, sent {}",
                    probe.records(),
                    requests.sent(mark)
                );
                if outcome.is_ok() {
                    let read = client.get_rrset(&zone, name, rtype).await;
                    eprintln!("live: {TEST}: observation: {name} {rtype} reads {read:?}");
                    let deleted = common::live::settle_delete(
                        TEST,
                        "delete",
                        &client,
                        &zone,
                        name,
                        rtype,
                        DeleteOutcome::Deleted,
                        || client.delete_rrset(&zone, name, rtype, Expect::Any),
                    )
                    .await;
                    note(
                        matches!(deleted, Ok(DeleteOutcome::Deleted)),
                        format!("observation: delete {name} {rtype}: {deleted:?}"),
                    );
                } else {
                    note(
                        matches!(&outcome, Err(e) if e.kind() == ErrorKind::Rejected),
                        format!("observation: {name} {rtype} failed otherwise: {outcome:?}"),
                    );
                }
            }
            let report = client.check([&zone]).await;
            note(
                matches!(&report, Ok(report) if staged_nothing(report)),
                format!("staged changes after the observations: {report:?}"),
            );

            // 11 (started here, so that its waits overlap those of step 10): the experiment.
            let [asked_first, _] = &experiment;
            eprintln!(
                "live: {TEST}: experiment: {} A asked for before it exists",
                asked_first.name()
            );
            if dns {
                live_observe(
                    &zone,
                    asked_first.name(),
                    RecordType::A,
                    Vec::new(),
                    Duration::from_secs(10),
                )
                .await;
            }
            let mut observing = Vec::new();
            for probe in &experiment {
                let outcome = common::live::settle_set(
                    TEST,
                    "create",
                    &client,
                    &zone,
                    probe,
                    SetOutcome::Created,
                    || client.set_rrset(&zone, probe, Expect::Absent),
                )
                .await;
                eprintln!(
                    "live: {TEST}: experiment: create {} A: {outcome:?}",
                    probe.name()
                );
                note(
                    matches!(outcome, Ok(SetOutcome::Created)),
                    format!("experiment: create {} A: {outcome:?}", probe.name()),
                );
                let (zone, probe) = (zone.clone(), probe.clone());
                observing.push(tokio::spawn(async move {
                    if !dns {
                        return;
                    }
                    eprintln!(
                        "live: {TEST}: experiment: {} A observed for up to 300 s",
                        probe.name()
                    );
                    live_observe(
                        &zone,
                        probe.name(),
                        RecordType::A,
                        probe.records().to_vec(),
                        Duration::from_secs(300),
                    )
                    .await;
                }));
            }

            // 10. Deletes, and a read at once after each, in the reverse order of the creates:
            // the delegation to `host` goes before the address record it needs. Only the sets
            // whose delete held are asked at the name servers afterwards: a set that is still
            // there would hold the wait for the whole propagation timeout.
            let mut gone: Vec<RrSet> = Vec::new();
            for set in written.iter().rev() {
                let (name, rtype) = (set.name(), set.rtype());
                let mark = requests.mark();
                if rtype == RecordType::TXT {
                    // Two clients that do not share a lock: both read the records, both delete
                    // them. The slower one may find the faster one's deletions staged (refused)
                    // or the records gone.
                    let (a, b) = tokio::join!(
                        client.delete_rrset(&zone, name, rtype, Expect::Any),
                        other.delete_rrset(&zone, name, rtype, Expect::Any),
                    );
                    eprintln!(
                        "live: {TEST}: two deletes of {name} {rtype} at once: {a:?} and {b:?}, \
                         sent {}",
                        requests.sent(mark)
                    );
                    let deleted =
                        |o: &Result<DeleteOutcome, Error>| matches!(o, Ok(DeleteOutcome::Deleted));
                    let other_end = |o: &Result<DeleteOutcome, Error>| {
                        matches!(o, Ok(DeleteOutcome::Deleted | DeleteOutcome::NotPresent))
                            || matches!(o, Err(e) if e.kind() == ErrorKind::Rejected)
                    };
                    if note(
                        (deleted(&a) && other_end(&b)) || (deleted(&b) && other_end(&a)),
                        format!("two deletes of {name} {rtype} at once: {a:?} and {b:?}"),
                    ) {
                        gone.push(set.clone());
                    }
                } else {
                    // Whatever TTL the steps above left: an expectation without one.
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
                    if note(
                        matches!(outcome, Ok(DeleteOutcome::Deleted)),
                        format!("delete {name} {rtype}: {outcome:?}"),
                    ) {
                        gone.push(set.clone());
                    }
                }
                let read = client.get_rrset(&zone, name, rtype).await;
                note(
                    matches!(read, Ok(None)),
                    format!("a read at once after the delete of {name} {rtype}: {read:?}"),
                );
            }
            let report = client.check([&zone]).await;
            note(
                matches!(&report, Ok(report) if staged_nothing(report)),
                format!("staged changes after the deletes: {report:?}"),
            );
            let checks: Vec<LiveCheck> = gone
                .iter()
                .map(|w| (w.name().clone(), w.rtype(), Vec::new()))
                .collect();
            for what in served_all(dns, &zone, checks).await {
                note(false, what);
            }
            for observer in observing {
                let _ = observer.await;
            }
            for probe in &experiment {
                let outcome = common::live::settle_delete(
                    TEST,
                    "delete",
                    &client,
                    &zone,
                    probe.name(),
                    probe.rtype(),
                    DeleteOutcome::Deleted,
                    || client.delete_rrset(&zone, probe.name(), probe.rtype(), Expect::Any),
                )
                .await;
                note(
                    matches!(outcome, Ok(DeleteOutcome::Deleted)),
                    format!("experiment: delete {} A: {outcome:?}", probe.name()),
                );
            }
            eprintln!("live: {TEST}: {} requests sent", requests.mark());
            failed
        }
    });
    let outcome = common::live::body_ended(
        TEST,
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
        body.await,
    );

    // Cleanup: every name and type the test wrote at, then the zone's staged state.
    let mut left = Vec::new();
    for (name, rtype) in &created {
        let what = format!("{name} {rtype}");
        let mut last = None;
        for _ in 0..3 {
            if !common::live::cleanup_may_send(&mut left, &what) {
                break;
            }
            match client.delete_rrset(&zone, name, *rtype, Expect::Any).await {
                Ok(_) => {
                    last = None;
                    break;
                }
                Err(e) => {
                    common::live::note(&e);
                    last = Some(e);
                }
            }
        }
        if let Some(e) = last {
            left.push(format!("{what}: {e}"));
        }
    }
    let staged = if common::live::cleanup_may_send(&mut left, "the zone's staged state") {
        Some(client.check([&zone]).await)
    } else {
        None
    };
    match staged {
        None => {}
        Some(Ok(report)) => {
            if let Some(detail) = report.zones.first().and_then(|z| z.detail.as_ref()) {
                left.push(format!(
                    "staged changes ({detail}); discard them in the provider's control panel or \
                     with the API's rollback (`POST …/zones/{{zone}}/rollback`) before the next run"
                ));
            }
        }
        Some(Err(e)) => {
            common::live::note(&e);
            left.push(format!(
                "the zone's staged state is unknown ({e}); check it, and discard staged changes \
                 in the provider's control panel or with the API's rollback before the next run"
            ));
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

/// The items of `live_nicru_assumptions` rehearsed against the mock, without the name servers:
/// every item holds, the cleanup leaves nothing under the labels and nothing staged.
#[tokio::test]
async fn nicru_assumptions_steps_hold_against_the_mock() {
    let mock = NicruMock::start(Seed::standard()).await;
    // The zone's own records, which the first item reads: synthetic, in the provider's form.
    let control = mock.control();
    control.insert_record(
        "example.org",
        "@",
        "SOA",
        "ns3-l2.nic.ru. dns.nic.ru. 2011112002 1440 3600 2592000 600",
        None,
    );
    control.insert_record("example.org", "@", "NS", "ns3-l2.nic.ru.", None);
    control.insert_record("example.org", "@", "NS", "ns4-l2.nic.ru.", None);
    let seed = Seed::standard();
    let build = || {
        let settings = serde_json::json!({
            "username": seed.username,
            "base_url": mock.base_url(),
            "token_url": mock.token_url(),
            "min_request_interval_ms": 0,
        })
        .to_string();
        let credentials = serde_json::json!({
            "password": seed.password,
            "client_id": seed.client_id,
            "client_secret": seed.client_secret,
        })
        .to_string();
        Arc::new(
            AnyProvider::from_json(
                ProviderId::Nicru,
                &settings,
                &SecretString::from(credentials),
                &context(),
            )
            .unwrap(),
        )
    };
    nicru_assumptions(NicruRun {
        client: build(),
        other: build(),
        zone: zone(),
        prefix: "zw-live".to_owned(),
        tag: "0123456789abcdef".to_owned(),
        experiment_tag: "fedcba9876543210".to_owned(),
        requests: Requests::Mock(mock.log().clone()),
        dns: false,
    })
    .await;
    let left: Vec<_> = control
        .published_all("example.org")
        .into_iter()
        .chain(control.staged_all("example.org"))
        .filter(|r| r.name.contains("zw-live-"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    assert!(!control.has_changes("example.org"));
}

/// The zone's default TTL (design section 3.6): a record without `<ttl>`. A set staged without
/// one, a switch from a number to it (the value staged again without `<ttl>`, the old record
/// deleted) and back, unchanged round trips in both states, expectations of each kind, the
/// `ttl` setting's spelling, and a TXT value added with it.
#[tokio::test]
async fn nicru_provider_default_ttl() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let default = Some(RrsetTtl::ProviderDefault);
    let www = "www.example.org";
    let set = |ttl: Option<RrsetTtl>| rr(www, RecordType::A, None, &["192.0.2.1"]).with_ttl(ttl);
    let ttls = || -> Vec<Option<String>> {
        control
            .published("www", "A")
            .into_iter()
            .map(|r| r.ttl)
            .collect()
    };
    let puts = |mock: &NicruMock| -> Vec<String> {
        mock.log()
            .matching(Some("PUT"), RECORDS)
            .iter()
            .map(|r| r.body_str().into_owned())
            .collect()
    };

    // Staged without `<ttl>`.
    assert_eq!(
        client
            .set_rrset(&zone(), &set(default), Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let staged = puts(&mock);
    assert_eq!(staged.len(), 1);
    assert!(!staged[0].contains("<ttl>"), "{}", staged[0]);
    assert_eq!(ttls(), [None]);
    let read = client
        .get_rrset(&zone(), &dn(www), RecordType::A)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, set(default));
    let before = writes(&mock);
    for wanted in [read.clone(), set(None)] {
        assert_eq!(
            client
                .set_rrset(&zone(), &wanted, Expect::Matches(&read))
                .await
                .unwrap(),
            SetOutcome::Unchanged
        );
    }
    let e = client
        .set_rrset(
            &zone(),
            &set(None),
            Expect::Matches(&set(Some(RrsetTtl::from_secs(30).unwrap()))),
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed);
    assert_eq!(writes(&mock), before);

    // Default to explicit and back: the value staged again, the old record deleted.
    let explicit = set(Some(RrsetTtl::from_secs(600).unwrap()));
    mock.log().clear();
    assert_eq!(
        client
            .set_rrset(&zone(), &explicit, Expect::Matches(&set(default)))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert!(puts(&mock)[0].contains("<ttl>600</ttl>"));
    assert_eq!(ttls(), [Some("600".to_owned())]);
    let before = writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &explicit, Expect::Matches(&explicit))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), before);
    mock.log().clear();
    assert_eq!(
        client
            .set_rrset(&zone(), &set(default), Expect::Matches(&explicit))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let staged = puts(&mock);
    assert_eq!(staged.len(), 1);
    assert!(!staged[0].contains("<ttl>"), "{}", staged[0]);
    assert_eq!(ttls(), [None]);

    // A TXT value added with the default is staged without `<ttl>`.
    mock.log().clear();
    client
        .add_txt_value(&zone(), &name(), &txt("v1"), default)
        .await
        .unwrap();
    assert!(!puts(&mock)[0].contains("<ttl>"));
    assert_eq!(control.published(REL, "TXT")[0].ttl, None);

    // The setting "provider_default": a new set without a TTL.
    let seed = Seed::standard();
    let mut config = settings(&mock, &seed);
    config.ttl = RrsetTtl::ProviderDefault;
    let configured = Nicru::new(
        config,
        credentials(&seed.password, &seed.client_id, &seed.client_secret),
        &context(),
    )
    .unwrap();
    configured
        .set_rrset(
            &zone(),
            &rr("new.example.org", RecordType::A, None, &["192.0.2.9"]),
            Expect::Absent,
        )
        .await
        .unwrap();
    assert_eq!(control.published("new", "A")[0].ttl, None);
}

// ---- Served over DNS ---------------------------------------------------------------------------

/// What the mock publishes, its committed state, is answered by the DNS mock through a link.
#[cfg(feature = "inspector")]
mod served_over_dns {
    use std::sync::{Arc, Mutex};

    use zonewright::RecordType;
    use zonewright_mock::Fault;
    use zonewright_mock::changes::{ChangeSource as _, Origin};
    use zonewright_mock::dns::{DnsMock, Role};
    use zonewright_mock::link::{LinkOptions, link};

    use super::common::link::{NAME, ZONE, ask, is_absent, rd, txt, txt_round_trip, values};
    use super::{COMMIT, REL, setup};

    /// A TXT value goes to DNS and away again. A staged change reports nothing; the commit
    /// reports it. A name inside a value stored without the trailing dot is read relative to the
    /// zone, as a zone file reads it.
    #[tokio::test]
    async fn nicru_txt_value_is_served_over_dns() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = txt_round_trip(&mock, &client, &dns).await;

        // What the hub had emitted and what the mock held when each commit request arrived.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let hook = {
            let (seen, hub, control) =
                (seen.clone(), mock.changes().clone(), mock.control().clone());
            move || {
                seen.lock().unwrap().push((
                    hub.emitted(),
                    control.staged_txt(REL),
                    control.published_txt(REL),
                ))
            }
        };
        mock.faults()
            .push(Fault::on("POST", COMMIT).always().run(hook));
        let mut stream = mock.changes().subscribe();
        let emitted = mock.changes().emitted();
        super::add(&client, "staged-first").await.unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            [(emitted, vec!["staged-first".to_owned()], Vec::new())]
        );
        let change = stream.try_next().unwrap();
        assert_eq!(change.name, NAME);
        assert_eq!(change.origin, Origin::Api);
        assert_eq!(change.rrset.unwrap().values, ["\"staged-first\""]);
        assert!(stream.try_next().is_none());
        link.settled().await;
        assert_eq!(
            values(ask(dns.addr(), NAME, RecordType::TXT).await),
            [txt("staged-first")]
        );

        // A deletion is staged too, and reported by its commit.
        seen.lock().unwrap().clear();
        super::remove(&client, "staged-first").await.unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            [(emitted + 1, Vec::new(), vec!["staged-first".to_owned()])]
        );
        let change = stream.try_next().unwrap();
        assert_eq!((change.name.as_str(), change.rrset), (NAME, None));
        mock.faults().clear();

        mock.control()
            .insert_record(ZONE, "www", "CNAME", "target", Some("1h"));
        link.settled().await;
        assert_eq!(
            values(ask(dns.addr(), "www.example.org", RecordType::CNAME).await),
            [rd(RecordType::CNAME, "target.example.org.")]
        );
        let answer = ask(dns.addr(), NAME, RecordType::TXT).await;
        assert!(is_absent(&answer), "{answer:?}");
        assert_eq!(link.skipped(), 0);
    }

    /// A TXT set of every observed literal form is served as the values written: the mock
    /// publishes each string as the octets of its text, as the provider's name server did.
    #[tokio::test]
    async fn nicru_literal_txt_values_are_served_as_written() {
        use zonewright::Provider as _;

        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        let forms = super::literal_txt_forms();
        let set = super::rr(
            "www.example.org",
            RecordType::TXT,
            Some(300),
            &forms.iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>(),
        );
        client
            .set_rrset(&super::zone(), &set, zonewright::Expect::Absent)
            .await
            .unwrap();
        link.settled().await;
        let mut served = values(ask(dns.addr(), "www.example.org", RecordType::TXT).await);
        served.sort();
        let mut expected = set.records().to_vec();
        expected.sort();
        assert_eq!(served, expected);
        assert_eq!(link.skipped(), 0);
    }

    /// A reset returns the mock to its seed: the record written through the client is gone from
    /// the mock and from DNS, the request log and the issued tokens are empty, and the client
    /// works again.
    #[tokio::test]
    async fn nicru_reset_returns_to_the_seed() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        let mut stream = mock.changes().subscribe();
        super::add(&client, "before-reset").await.unwrap();
        link.settled().await;
        assert_eq!(
            values(ask(dns.addr(), NAME, RecordType::TXT).await),
            [txt("before-reset")]
        );
        assert!(stream.try_next().is_some());

        mock.control().reset();
        let removal = stream.try_next().unwrap();
        assert_eq!((removal.name.as_str(), removal.rrset), (NAME, None));
        assert!(mock.control().published_all(ZONE).is_empty());
        assert!(mock.control().staged_all(ZONE).is_empty());
        assert!(mock.log().is_empty());
        assert_eq!(mock.control().tokens_issued(), 0);
        link.settled().await;
        let answer = ask(dns.addr(), NAME, RecordType::TXT).await;
        assert!(is_absent(&answer), "{answer:?}");

        super::add(&client, "after-reset").await.unwrap();
        assert_eq!(mock.control().published_txt(REL), ["after-reset"]);
        assert_eq!(mock.control().tokens_issued(), 1);
    }
}

// ---- TXT strings kept, and what is not offered --------------------------------------------------

/// The owner name of the kept-reading tests, relative and absolute.
const KEPT_REL: &str = "kept";
const KEPT: &str = "kept.example.org";

/// A TXT record of the kept reading from its strings.
fn kept(strings: &[&[u8]]) -> zonewright::CharacterStrings {
    zonewright::CharacterStrings::new(strings.iter().map(|s| s.to_vec())).unwrap()
}

/// A TXT rrset of the kept reading at `name`.
fn kept_set(name: &str, records: &[&[&[u8]]]) -> RrSet {
    RrSet::new_txt_kept(dn(name), None, records.iter().map(|r| kept(r))).unwrap()
}

/// The strings of the published TXT records at [`KEPT_REL`], sorted.
fn kept_published(mock: &NicruMock) -> Vec<Vec<String>> {
    let mut strings: Vec<Vec<String>> = mock
        .control()
        .published(KEPT_REL, "TXT")
        .into_iter()
        .map(|r| r.strings)
        .collect();
    strings.sort();
    strings
}

/// What the mock publishes for the TXT records at `name`, as a DNS server would serve them.
fn served(mock: &NicruMock, name: &str) -> Vec<String> {
    use zonewright_mock::changes::ChangeSource as _;
    let mut values: Vec<String> = mock
        .published()
        .rrsets
        .into_iter()
        .filter(|c| c.name == name && c.rtype == "TXT")
        .flat_map(|c| c.rrset.map(|r| r.values).unwrap_or_default())
        .collect();
    values.sort();
    values
}

/// The kept reading: records with their own strings are staged one `string` element per string
/// and committed, read back in the kept reading equal and canonical, published as written, and
/// `Unchanged` on a repeat with no write; the joined reading of the same records is their joined
/// values; a change of the cuts alone is `Replaced`; the kept listing holds the set; a delete
/// under `Matches` removes it.
#[tokio::test]
async fn nicru_kept_txt_round_trip() {
    let (mock, client) = setup().await;
    // The forms seen served as listed (decision 149 (8)): two strings of a record text of 19
    // octets, and one string of 254 octets, the longest offered for one string.
    let long = [b'x'; 254];
    let set = kept_set(KEPT, &[&[b"part one", b"part two"], &[&long]]);
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let long_text = "x".repeat(254);
    assert_eq!(
        kept_published(&mock),
        [
            vec!["part one".to_owned(), "part two".to_owned()],
            vec![long_text.clone()],
        ]
    );
    let mut texts: Vec<String> = set
        .records()
        .iter()
        .map(|r| r.as_str().to_owned())
        .collect();
    texts.sort();
    assert_eq!(served(&mock, KEPT), texts);
    let read = client
        .get_rrset_with(
            &zone(),
            &dn(KEPT),
            RecordType::TXT,
            zonewright::TxtBoundaries::Kept,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.txt_boundaries(), zonewright::TxtBoundaries::Kept);
    assert!(read.same_records(&set), "{read:?}");
    assert!(read.records().iter().all(RecordData::is_canonical));

    let before = writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), before);

    let joined = client
        .get_rrset(&zone(), &dn(KEPT), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(joined.txt_boundaries(), zonewright::TxtBoundaries::Joined);
    assert!(
        joined
            .records()
            .iter()
            .any(|r| Txt::from_data(r).unwrap().as_bytes() == b"part onepart two")
    );

    let recut = kept_set(KEPT, &[&[b"part", b" onepart two"], &[&long]]);
    assert_eq!(
        client
            .set_rrset(&zone(), &recut, Expect::Matches(&set))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let listing = client
        .list_rrsets_with(&zone(), zonewright::TxtBoundaries::Kept)
        .await
        .unwrap();
    let listed = listing
        .rrsets
        .iter()
        .find(|s| s.name() == &dn(KEPT) && s.rtype() == RecordType::TXT)
        .unwrap();
    assert_eq!(listed.txt_boundaries(), zonewright::TxtBoundaries::Kept);
    assert!(listed.same_records(&recut), "{listed:?}");

    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(KEPT), RecordType::TXT, Expect::Matches(&recut))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(kept_published(&mock).is_empty());
}

/// Refused after the read and before any write, in the kept reading: a form not seen served as
/// listed (decision 149 (8)): a record of one string whose text (a quote or a backslash counted
/// twice) is over 254 octets, of two strings whose text (joined by `" "`) is over 19, and of
/// three strings or more; the name servers serve some of them cut otherwise than listed
/// (observed on 2026-12-08 and 2026-12-09: 255 and another, 254 and `x`, `x` and 255, 255, 255
/// and `x`), the others were not tried. An empty string (the API refuses it,
/// code 4305), a string with a space at its end or two in a row (the API rewrites them), a tab,
/// and octets that are not UTF-8; the joined reading of the same values is not affected by the
/// record-text rule. A kept `Expect::Matches` against a joined write is `InvalidInput` before
/// any request.
#[tokio::test]
async fn nicru_kept_txt_refuses_unseen_forms() {
    let (mock, client) = setup().await;
    let full = [b'x'; 255];
    let x254 = [b'x'; 254];
    let x247 = [b'x'; 247];
    let x126 = [b'x'; 126];
    let quotes = [b'"'; 126];
    for records in [
        &[&[b"a" as &[u8], b"", b"b"] as &[&[u8]]] as &[&[&[u8]]],
        &[&[&full, b"y"]],
        &[&[b"y", &full]],
        &[&[&full]],
        &[&[&full, &full, b"y"]],
        &[&[&x254, b"y"]],
        &[&[&x126, &x126]],
        &[&[&x247, b"tail"]],
        &[&[&x247, b"tail "]],
        &[&[b"part one", b"part two!"]],
        &[&[b"txtvers=1", b"rp=printers/1"]],
        &[&[b"a", b"b", b"c"]],
        &[&[&quotes, b"y"]],
        &[&[b"end ", b"x"]],
        &[&[b"two  spaces"]],
        &[&[b"tab\there"]],
        &[&[b"caf\xc3", b"\xa9"]],
    ] {
        let set = kept_set(KEPT, records);
        let before = writes(&mock);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
        assert_eq!(writes(&mock), before, "{set:?}");
    }
    assert!(kept_published(&mock).is_empty());

    // The same octets as one joined value are written, in the joined reading's cuts.
    let mut value = full.to_vec();
    value.push(b'y');
    let joined = RrSet::new(
        dn(KEPT),
        RecordType::TXT,
        None,
        [Txt::new(value).unwrap().to_data().unwrap()],
    )
    .unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &joined, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Created
    );

    let plain = rr(KEPT, RecordType::TXT, None, &["\"ab\""]);
    let kept = kept_set(KEPT, &[&[b"a", b"b"]]);
    let requests = mock.log().len();
    let e = client
        .set_rrset(&zone(), &plain, Expect::Matches(&kept))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(mock.log().len(), requests);
}

/// Records another writer stored, read in the kept reading as the name servers serve them: the
/// elements of a record of a form seen served as listed (two strings of at most 19 octets of
/// record text) one string each, one element over 255 octets as its cuts of 255 (300, 510 and
/// 1000 octets were served so); a record whose text is longer reads as non-canonical data with
/// its listed elements preserved, since the name servers serve it cut otherwise than listed
/// (observed on 2026-12-08 and 2026-12-09), and so do two strings of more than 19 octets and
/// three strings, not seen served (decision 149 (8)). The joined reading of each is its joined
/// value. A joined value added next to them keeps them.
#[tokio::test]
async fn nicru_kept_read_of_foreign_forms() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let element = |strings: &[String]| {
        let inner: String = strings
            .iter()
            .map(|s| format!("<string>{s}</string>"))
            .collect();
        format!("<txt>{inner}</txt>")
    };
    let x300 = "x".repeat(300);
    let y255 = "y".repeat(255);
    let z510 = "z".repeat(510);
    let w510 = "w".repeat(510);
    let v254 = "v".repeat(254);
    for strings in [
        vec!["one".to_owned(), " two".to_owned()],
        vec![x300.clone()],
        vec![y255.clone(), "after".to_owned()],
        vec!["before".to_owned(), z510.clone()],
        vec![w510.clone()],
        vec![v254.clone(), "x".to_owned()],
        vec!["txtvers=1".to_owned(), "rp=printers/1".to_owned()],
        vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
    ] {
        control.insert_raw("example.org", KEPT_REL, "TXT", &element(&strings), None);
    }
    let read = client
        .get_rrset_with(
            &zone(),
            &dn(KEPT),
            RecordType::TXT,
            zonewright::TxtBoundaries::Kept,
        )
        .await
        .unwrap()
        .unwrap();
    let mut canonical: Vec<String> = read
        .records()
        .iter()
        .filter(|r| r.is_canonical())
        .map(|r| r.as_str().to_owned())
        .collect();
    canonical.sort();
    let mut expected: Vec<String> = [
        kept(&[b"one", b" two"]),
        kept(&[&[b'x'; 255], &[b'x'; 45]]),
        kept(&[&[b'w'; 255], &[b'w'; 255]]),
    ]
    .iter()
    .map(|k| k.to_data().unwrap().as_str().to_owned())
    .collect();
    expected.sort();
    assert_eq!(canonical, expected);
    let mut raw: Vec<String> = read
        .records()
        .iter()
        .filter(|r| !r.is_canonical())
        .map(|r| r.as_str().to_owned())
        .collect();
    raw.sort();
    let mut expected_raw = [
        &[y255.as_str(), "after"][..],
        &["before", &z510],
        &[&v254, "x"],
        &["txtvers=1", "rp=printers/1"],
        &["a", "b", "c"],
    ]
    .map(|strings| format!("\u{1e}{}", serde_json::to_string(strings).unwrap()));
    expected_raw.sort();
    assert_eq!(raw, expected_raw);

    // The joined reading: every record is its joined value.
    let joined = client
        .get_rrset(&zone(), &dn(KEPT), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(joined.records().len(), 8);
    assert!(joined.records().iter().all(RecordData::is_canonical));

    let before = control.published_all("example.org").len();
    client
        .add_txt_value(&zone(), &dn(KEPT), &txt("added"), None)
        .await
        .unwrap();
    let after = control.published_all("example.org");
    assert_eq!(after.len(), before + 1);
    assert_eq!(
        after
            .iter()
            .filter(|r| r.name == KEPT_REL && r.raw.is_some())
            .count(),
        8
    );
}

/// Distinct unsupported cuts remain distinct in a kept read. Matching against the previous
/// cuts, including a stored snapshot using the former joined format, refuses the write.
#[tokio::test]
async fn nicru_kept_txt_matches_distinguish_opaque_cuts() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let before = "<txt><string>a</string><string>b</string><string>cd</string></txt>";
    let after = "<txt><string>a</string><string>bc</string><string>d</string></txt>";
    let read = || async {
        client
            .get_rrset_with(
                &zone(),
                &dn(KEPT),
                RecordType::TXT,
                zonewright::TxtBoundaries::Kept,
            )
            .await
            .unwrap()
            .unwrap()
    };

    let first = control.insert_raw("example.org", KEPT_REL, "TXT", before, None);
    let stale = read().await;
    control.insert_raw("example.org", KEPT_REL, "TXT", after, None);
    let both = read().await;
    assert_eq!(both.records().len(), 2);
    assert!(both.records().iter().all(|record| !record.is_canonical()));
    assert!(both.records().contains(&stale.records()[0]));

    control.unstage(first);
    control.commit("example.org");
    let current = read().await;
    assert_ne!(stale, current);
    let wanted = kept_set(KEPT, &[&[b"new"]]);
    let legacy = |raw| -> RrSet {
        serde_json::from_value(serde_json::json!({
            "name": KEPT,
            "type": "TXT",
            "txt_boundaries": "kept",
            "records": [{"raw": raw}],
        }))
        .unwrap()
    };
    for expected in [stale, legacy("abcd"), legacy(r#"["a","bc","d"]"#)] {
        let error = client
            .delete_rrset(
                &zone(),
                &dn(KEPT),
                RecordType::TXT,
                Expect::Matches(&expected),
            )
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PreconditionFailed);
        let error = client
            .set_rrset(&zone(), &wanted, Expect::Matches(&expected))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PreconditionFailed);
    }

    let stored: RrSet = serde_json::from_str(&serde_json::to_string(&current).unwrap()).unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &stored, Expect::Matches(&stored))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(read().await, current);
    let published = control.published(KEPT_REL, "TXT");
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].raw.as_deref(), Some(after));
}

/// The kept reading tells `"a" "b"` from `"ab"`, and a change of the cuts alone is a write
/// (`common::kept`).
#[tokio::test]
async fn nicru_kept_txt_tells_cuts_apart() {
    let (_mock, client) = setup().await;
    common::kept::tells_cuts_apart(&client, &zone(), "kept-cuts").await;
}

/// A joined write, a TTL change and the TXT value operations next to a record of several
/// strings keep its strings (`common::kept`).
#[tokio::test]
async fn nicru_kept_txt_joined_writes_keep_cuts() {
    let (_mock, client) = setup().await;
    common::kept::joined_writes_keep_cuts(&client, &zone(), "kept-joined").await;
}

/// The TXT record of another writer, `<txt>` with the strings `strings`, inserted at
/// [`KEPT_REL`]; then a TTL change of the rrset under `Expect::Matches` of its read in
/// `reading`. Returns the outcome, the kept read before and after, what the mock serves after
/// (records inserted raw are served only once a commit has published the zone), and the number
/// of write requests.
async fn ttl_change_next_to(
    strings: &[&str],
    reading: zonewright::TxtBoundaries,
) -> (Result<SetOutcome, Error>, [RrSet; 2], Vec<String>, usize) {
    let (mock, client) = setup().await;
    let inner: String = strings
        .iter()
        .map(|s| format!("<string>{s}</string>"))
        .collect();
    mock.control().insert_raw(
        "example.org",
        KEPT_REL,
        "TXT",
        &format!("<txt>{inner}</txt>"),
        None,
    );
    let kept_read = || async {
        client
            .get_rrset_with(
                &zone(),
                &dn(KEPT),
                RecordType::TXT,
                zonewright::TxtBoundaries::Kept,
            )
            .await
            .unwrap()
            .unwrap()
    };
    let before = kept_read().await;
    let read = client
        .get_rrset_with(&zone(), &dn(KEPT), RecordType::TXT, reading)
        .await
        .unwrap()
        .unwrap();
    let wanted = read
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(600).unwrap()));
    let writes_before = writes(&mock);
    let outcome = client
        .set_rrset(&zone(), &wanted, Expect::Matches(&read))
        .await;
    let after = kept_read().await;
    (
        outcome,
        [before, after],
        served(&mock, KEPT),
        writes(&mock) - writes_before,
    )
}

/// A TTL change re-creates every record of the rrset (the API has no edit call). A record of
/// another writer with several strings is re-created with exactly its listed `string` elements,
/// in the joined reading and in the kept one, so its strings and what is served stay as they
/// were; only the TTL changes.
#[tokio::test]
async fn nicru_ttl_change_keeps_listed_strings() {
    for reading in [
        zonewright::TxtBoundaries::Joined,
        zonewright::TxtBoundaries::Kept,
    ] {
        let (outcome, [before, after], served, _) =
            ttl_change_next_to(&["txtvers=1", "rp=printers/1"], reading).await;
        assert_eq!(outcome.unwrap(), SetOutcome::Replaced, "{reading:?}");
        assert_eq!(before.records(), after.records(), "{reading:?}");
        assert_eq!(after.ttl(), Some(RrsetTtl::from_secs(600).unwrap()));
        assert_eq!(served, ["\"txtvers=1\" \"rp=printers/1\""], "{reading:?}");
    }
}

/// A listed `string` element of 300 octets, which the API takes and serves in cuts of 255 and
/// 45, is re-created by a TTL change as that one element, never as two strings of 255 and 45
/// (which nic.ru would serve with an empty string between them), in either reading.
#[tokio::test]
async fn nicru_ttl_change_keeps_a_long_listed_string() {
    let x300 = "x".repeat(300);
    for reading in [
        zonewright::TxtBoundaries::Joined,
        zonewright::TxtBoundaries::Kept,
    ] {
        let (outcome, [before, after], served, _) = ttl_change_next_to(&[&x300], reading).await;
        assert_eq!(outcome.unwrap(), SetOutcome::Replaced, "{reading:?}");
        assert_eq!(before.records(), after.records(), "{reading:?}");
        let cuts = format!("\"{}\" \"{}\"", "x".repeat(255), "x".repeat(45));
        assert_eq!(served, [cuts], "{reading:?}");
    }
}

/// A listed record with an element the API would rewrite (a space at its end) cannot be
/// re-created unchanged: its TTL change is `InvalidInput` before any write.
#[tokio::test]
async fn nicru_ttl_change_refuses_a_record_it_cannot_send_unchanged() {
    let (outcome, [before, after], _, writes) =
        ttl_change_next_to(&["a ", "b"], zonewright::TxtBoundaries::Joined).await;
    let e = outcome.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes, 0);
    assert_eq!(before, after);
}

/// The same refusal in a set where another record can be re-created: the check runs record by
/// record while the change is staged, so a record handled before the refused one may already
/// have its re-creation staged. Nothing is published: the operation rolls back what it staged,
/// commits nothing, leaves no change staged, and every record keeps its TTL and strings.
#[tokio::test]
async fn nicru_ttl_change_refused_mid_set_publishes_nothing() {
    let (mock, client) = setup().await;
    for inner in [
        "<string>fine</string>",
        "<string>a </string><string>b</string>",
    ] {
        mock.control().insert_raw(
            "example.org",
            KEPT_REL,
            "TXT",
            &format!("<txt>{inner}</txt>"),
            None,
        );
    }
    let kept_read = || async {
        client
            .get_rrset_with(
                &zone(),
                &dn(KEPT),
                RecordType::TXT,
                zonewright::TxtBoundaries::Kept,
            )
            .await
            .unwrap()
            .unwrap()
    };
    let before = kept_read().await;
    let read = client
        .get_rrset(&zone(), &dn(KEPT), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    let wanted = read
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(600).unwrap()));
    let commits_before = commits(&mock);
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Matches(&read))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    // The record handled first had its re-creation staged before the refusal.
    assert!(puts(&mock) > 0);
    assert_eq!(commits(&mock), commits_before);
    assert!(!mock.control().has_changes("example.org"));
    assert_eq!(kept_read().await, before);
}

/// `get_soa` reads the SOA record of the zone listing: every field and its TTL (the zone's
/// default where the record has none), with the requests a `get_rrset` of the SOA sends. A zone
/// without an SOA record is `Error::Protocol`.
#[tokio::test]
async fn nicru_get_soa() {
    let (mock, client) = setup().await;
    let e = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.control().insert_record(
        "example.org",
        "@",
        "SOA",
        "ns3-l2.nic.ru. dns.nic.ru. 2011112002 1440 3600 2592000 600",
        None,
    );
    mock.log().clear();
    let soa = client.get_soa(&zone()).await.unwrap();
    let sent = mock.log().len();
    assert_eq!(
        soa,
        zonewright::SoaFields {
            mname: Some(zonewright::TargetName::parse("ns3-l2.nic.ru.").unwrap()),
            rname: Some(zonewright::TargetName::parse("dns.nic.ru.").unwrap()),
            serial: Some(2_011_112_002),
            refresh: Some(1440),
            retry: Some(3600),
            expire: Some(2_592_000),
            minimum: Some(600),
            ttl: Some(RrsetTtl::ProviderDefault),
        }
    );
    mock.log().clear();
    client
        .get_rrset(&zone(), &zone(), RecordType::SOA)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mock.log().len(), sent, "the requests of a get_rrset");
}

/// What nic.ru does not offer is `Unsupported` before any request: `update_soa` (no write of
/// the SOA is documented) and a write of the NS rrset at the zone apex.
#[tokio::test]
async fn nicru_extras_not_offered_send_nothing() {
    let (mock, client) = setup().await;
    let update = zonewright::SoaFields {
        minimum: Some(300),
        ..zonewright::SoaFields::default()
    };
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
    let apex = rr("example.org", RecordType::NS, None, &["ns1.example.net."]);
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
