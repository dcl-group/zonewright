//! Tests of the Selectel v2 client (`selectel_v2`) against its mock.
#![cfg(feature = "selectel_v2")]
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
use zonewright::providers::selectel_v2::{SelectelV2, SelectelV2Config, SelectelV2Credentials};
use zonewright::{
    AddOutcome, AnyProvider, CharacterStrings, Context, DeleteOutcome, DomainName, Error,
    ErrorKind, Expect, Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet,
    RrsetTtl, SetOutcome, SkipReason, Soa, SoaFields, Txt, TxtBoundaries,
};
use zonewright_mock::Fault;
use zonewright_mock::axum;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::echo::{DEFAULT_ISSUED_TOKEN, EchoServer, Echoed, Render};
use zonewright_mock::selectel_v2::{Seed, SeedZone, SelectelV2Mock};

use common::echo::{CANARY_KEY, CANARY_PASSWORD, LogCapture, REDACTED, assert_clean, dialects};
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The password of the standard seed's user.
const PASSWORD: &str = "test-only-password";

/// The owner name most tests write to.
const NAME: &str = "_acme-challenge.example.org";

/// Fault patterns of the mock's paths.
const ZONES: &str = "/domains/v2/zones";
const RRSETS: &str = "/domains/v2/zones/*/rrset";
const RRSET: &str = "/domains/v2/zones/*/rrset/*";
const TOKENS: &str = "/identity/v3/auth/tokens";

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
fn settings(mock: &SelectelV2Mock) -> SelectelV2Config {
    let mut config = SelectelV2Config::new("123456".into(), "zw-test-user".into());
    config.project_id = Some("project-a".into());
    config.base_url = mock.base_url();
    config.auth_url = mock.auth_url();
    config
}

fn credentials(password: &str) -> SelectelV2Credentials {
    SelectelV2Credentials::new(SecretString::from(password.to_owned()))
}

fn client_with(mock: &SelectelV2Mock, password: &str, ctx: &Context) -> SelectelV2 {
    SelectelV2::new(settings(mock), credentials(password), ctx).unwrap()
}

async fn setup() -> (SelectelV2Mock, SelectelV2) {
    setup_with(Seed::standard()).await
}

async fn setup_with(seed: Seed) -> (SelectelV2Mock, SelectelV2) {
    let mock = SelectelV2Mock::start(seed).await;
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
fn writes(mock: &SelectelV2Mock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), RRSETS)
        + log.count(Some("PATCH"), RRSET)
        + log.count(Some("DELETE"), RRSET)
}

/// Canonical data of `rtype`.
fn rd(rtype: RecordType, text: &str) -> RecordData {
    RecordData::parse(rtype, text).unwrap()
}

/// The rrset of `name` and `rtype` with `texts`, each parsed as canonical data.
fn rrset(name: &str, rtype: RecordType, ttl: Option<u32>, texts: &[&str]) -> RrSet {
    RrSet::new(
        dn(name),
        rtype,
        ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
        texts.iter().map(|t| rd(rtype, t)),
    )
    .unwrap()
}

/// The owner name most record-level tests write to.
const REC: &str = "rec.example.org";

/// The settings JSON of `from_json` for the standard seed.
fn settings_json(mock: &SelectelV2Mock) -> String {
    serde_json::json!({
        "account_id": "123456",
        "project_id": "project-a",
        "username": "zw-test-user",
        "base_url": mock.base_url(),
        "auth_url": mock.auth_url(),
    })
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

assert_not_impl!(SelectelV2: std::fmt::Display, serde::Serialize);
assert_not_impl!(SelectelV2Credentials: std::fmt::Display, serde::Serialize);

/// The user name the client sends next to the password is registered for redaction, as other
/// clients register their login: an identity service that quotes it back does not put it into
/// the error.
#[tokio::test]
async fn selectel_v2_user_name_never_reaches_an_error() {
    const USER: &str = "zw-test-user";
    let (mock, client) = setup().await;
    let body = format!(
        r#"{{"error":{{"code":400,"title":"Bad Request","message":"Invalid user {USER} in domain"}}}}"#
    );
    mock.faults()
        .push(Fault::on("POST", TOKENS).respond(400, body));
    let e = add(&client, "AAA").await.unwrap_err();
    let text = format!("{e} | {e:?}");
    assert!(!text.contains(USER), "{text}");
    assert!(
        text.contains(REDACTED),
        "the message did not reach the error: {text}"
    );
}

/// `check` and a write against an echo that quotes every request back, for every dialect: no
/// canary and no issued token in any error, `ZoneCheck::detail` or `Debug`, and the write's
/// error shows the redaction. Two passes per dialect and status: the API echoes (the issued
/// token in `X-Auth-Token`), and the identity service echoes (the password in the token
/// request).
#[tokio::test]
async fn selectel_v2_secret_echo() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    let secrets = [CANARY_PASSWORD, DEFAULT_ISSUED_TOKEN];
    for dialect in dialects() {
        for status in [400, 401] {
            let label = format!("{} {:?} {status} api", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status));
            let client = echo_client(&echo, &echo.token_url(), &ctx);
            echo_round(&label, &client, &secrets).await;
            assert!(echo.api_requests() > 0, "{label}: the API was not reached");
            assert!(echo.token_requests() > 0, "{label}: no token was issued");

            let label = format!("{} {:?} {status} identity", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status).token_path("/no-token-endpoint"));
            let client = echo_client(&echo, &echo.url("/identity/v3"), &ctx);
            echo_round(&label, &client, &secrets).await;
            assert!(
                echo.log().count(Some("POST"), TOKENS) > 0,
                "{label}: the identity service was not reached"
            );
        }
        // The listings answer normally, so the write itself reaches the echo: a create (no
        // rrset) and an update (an rrset with a foreign value).
        for status in [400, 403, 422, 500] {
            for existing in [false, true] {
                let label = format!(
                    "{} {:?} {status} write existing={existing}",
                    dialect.name, dialect.spelling
                );
                echo.reset(dialect.echo(status).render_under(
                    "/domains/v2/zones",
                    listings_then(dialect.render.clone(), existing),
                ));
                let client = echo_client(&echo, &echo.token_url(), &ctx);
                echo_round(&label, &client, &secrets).await;
                // The value operation and the set each reached the write.
                let (method, path) = if existing {
                    ("PATCH", RRSET)
                } else {
                    ("POST", RRSETS)
                };
                assert_eq!(
                    echo.log().count(Some(method), path),
                    2,
                    "{label}: the writes did not reach the echo"
                );
                assert_eq!(
                    echo.log().count(Some("DELETE"), RRSET),
                    usize::from(existing),
                    "{label}: the delete did not reach the echo"
                );
            }
        }
    }
}

/// A renderer that answers the zone and rrset listings like the API (one zone; no rrset, or a
/// TXT rrset with a foreign value) and every other request with `errors`.
fn listings_then(errors: Render, existing: bool) -> Render {
    Arc::new(move |e: &Echoed| {
        if e.method != Method::GET {
            return errors(e);
        }
        let result = if e.path.ends_with("/zones") {
            serde_json::json!([{
                "id": "00000000-0000-4000-8000-000000000001",
                "name": "example.org.",
                "project_id": "project-a"
            }])
        } else if existing {
            serde_json::json!([{
                "id": "00000000-0000-4000-8000-000000000002",
                "zone_id": "00000000-0000-4000-8000-000000000001",
                "name": "_acme-challenge.example.org.",
                "type": "TXT",
                "ttl": 60,
                "records": [{"content": "\"foreign\"", "disabled": false}]
            }])
        } else {
            serde_json::json!([])
        };
        let count = result.as_array().map_or(0, Vec::len);
        let body = serde_json::json!({"count": count, "next_offset": 0, "result": result});
        (StatusCode::OK, axum::Json(body)).into_response()
    })
}

fn echo_client(echo: &EchoServer, auth_url: &str, ctx: &Context) -> SelectelV2 {
    let mut config = SelectelV2Config::new("123456".into(), "zw-test-user".into());
    config.project_id = Some("project-a".into());
    config.base_url = echo.url("/domains/v2");
    config.auth_url = auth_url.to_owned();
    SelectelV2::new(config, credentials(CANARY_PASSWORD), ctx).unwrap()
}

async fn echo_round(label: &str, client: &SelectelV2, secrets: &[&str]) {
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
    let write = match client
        .add_txt_value(&zone(), &name(), &txt("v1"), None)
        .await
    {
        Ok(outcome) => panic!("{label}: the echo accepted a write: {outcome:?}"),
        Err(e) => format!("{e} | {e:?}"),
    };
    assert!(
        write.contains(REDACTED),
        "{label}: the echo did not reach the error: {write}"
    );
    texts.push(write);
    // The record-level writes: a set (a create, or an update of the existing rrset) and a
    // delete.
    let set = rrset(NAME, RecordType::TXT, Some(120), &["\"ours\""]);
    let write = match client.set_rrset(&zone(), &set, Expect::Any).await {
        Ok(outcome) => panic!("{label}: the echo accepted a set: {outcome:?}"),
        Err(e) => format!("{e} | {e:?}"),
    };
    assert!(
        write.contains(REDACTED),
        "{label}: the echo did not reach the set's error: {write}"
    );
    texts.push(write);
    match client
        .delete_rrset(&zone(), &name(), RecordType::TXT, Expect::Any)
        .await
    {
        // Without an rrset at the name there is nothing to delete and nothing is sent.
        Ok(DeleteOutcome::NotPresent) => {}
        Ok(outcome) => panic!("{label}: the echo accepted a delete: {outcome:?}"),
        Err(e) => texts.push(format!("{e} | {e:?}")),
    }
    match client.list_rrsets(&zone()).await {
        Ok(listing) => texts.push(format!("{listing:?}")),
        Err(e) => texts.push(format!("{e} | {e:?}")),
    }
    for text in &texts {
        assert_clean(label, text, secrets);
    }
}

/// A `TRACE` capture over a success, a renewed token, repeated 401s, a 500 and a wrong
/// password: the transport's events are there, and no canary and no issued token is.
#[tokio::test(flavor = "current_thread")]
async fn selectel_v2_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.users[0].password = CANARY_PASSWORD.into();
    let mock = SelectelV2Mock::start(seed).await;
    let client = client_with(&mock, CANARY_PASSWORD, &context());
    let mut texts = Vec::new();

    client
        .add_txt_value(&zone(), &name(), &txt("v1"), None)
        .await
        .unwrap();
    client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.1"]),
            Expect::Any,
        )
        .await
        .unwrap();
    client.list_rrsets(&zone()).await.unwrap();
    mock.control().revoke_tokens();
    client
        .add_txt_value(&zone(), &name(), &txt("v2"), None)
        .await
        .unwrap();

    mock.faults()
        .push(Fault::on("GET", RRSETS).always().status(401));
    let e = client
        .add_txt_value(&zone(), &name(), &txt("v3"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?}"));
    mock.faults().clear();

    mock.faults().push(Fault::on("PATCH", RRSET).status(500));
    let e = client
        .add_txt_value(&zone(), &name(), &txt("v3"), None)
        .await
        .unwrap_err();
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
    let tokens = mock.control().issued_tokens();
    assert!(tokens.len() >= 2);
    let mut secrets = vec![CANARY_PASSWORD, CANARY_KEY];
    secrets.extend(tokens.iter().map(String::as_str));
    for text in &texts {
        assert_clean("selectel_v2 logs and errors", text, &secrets);
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request, token requests included: another
/// zone, a name that merely ends with the zone's text, the zone's text inside another name, and
/// a sibling zone.
#[tokio::test]
async fn selectel_v2_name_outside_zone_sends_nothing() {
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
        let e = client
            .get_rrset(&zone, &name, RecordType::A)
            .await
            .unwrap_err();
        assert!(matches!(e, Error::NameOutsideZone { .. }), "{e:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
    assert_eq!(mock.control().tokens_issued(), 0);
}

/// `Created`, `Appended` for a second value (the apex and the wildcard of one certificate share
/// a name), then `AlreadyPresent` without a write.
#[tokio::test]
async fn selectel_v2_add_is_idempotent() {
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
/// leaves the foreign records, the TTL and the comment as they were. A single foreign value is
/// never a reason to delete the rrset.
#[tokio::test]
async fn selectel_v2_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(
        "example.org",
        NAME,
        "TXT",
        600,
        &["\"foreign\"", "\"foreign-disabled\""],
    );
    control.set_txt_disabled(NAME, "foreign-disabled", true);
    control.set_comment(NAME, "TXT", Some("set by hand"));
    control.set_managed_by(NAME, "TXT", Some("00000000-0000-4000-8000-0000000000aa"));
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
    assert_eq!(during.ttl, 600);
    assert_eq!(during.comment.as_deref(), Some("set by hand"));
    assert_eq!(
        during.managed_by.as_deref(),
        Some("00000000-0000-4000-8000-0000000000aa")
    );
    let patch = mock.log().matching(Some("PATCH"), RRSET).pop().unwrap();
    assert_eq!(patch.body_json().unwrap()["comment"], "set by hand");
    assert_eq!(
        patch.header("x-managed-by"),
        Some("00000000-0000-4000-8000-0000000000aa")
    );
    assert_eq!(
        control.txt_values(NAME),
        ["foreign", "foreign-disabled", "ours"]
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
    assert_eq!(after.comment, original.comment);
    assert_eq!(after.managed_by, original.managed_by);

    // A single foreign value: nothing is deleted.
    let other = "_acme-challenge.www.example.org";
    control.insert_rrset("example.org", other, "TXT", 60, &["\"foreign\""]);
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
async fn selectel_v2_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    client
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap();
    assert_eq!(
        client
            .remove_txt_value(&zone(), &name(), &txt("AAA"))
            .await
            .unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().rrsets().is_empty());
    assert_eq!(mock.log().count(Some("DELETE"), RRSET), 1);
    assert_eq!(mock.log().count(Some("PATCH"), RRSET), 0);
}

#[tokio::test]
async fn selectel_v2_remove_is_idempotent() {
    let (mock, client) = setup().await;
    // No rrset at all.
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    client
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap();
    client
        .add_txt_value(&zone(), &name(), &txt("BBB"), None)
        .await
        .unwrap();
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

/// Two clients sharing a `Context` add to one name at once, the first write delayed: both values
/// end up in the rrset. Without the name lock both would read "no rrset" and the second create
/// would be refused.
#[tokio::test]
async fn selectel_v2_concurrent_adds_are_serialized() {
    let mock = SelectelV2Mock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, PASSWORD, &ctx);
    let b = client_with(&mock, PASSWORD, &ctx);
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
    let mut values = mock.control().txt_values(NAME);
    values.sort();
    assert_eq!(values, ["AAA", "BBB"]);
}

/// The zone is deleted and created again under a new identifier while the client has the old
/// one cached. A read with the stale identifier is answered 404, the zone is looked up again and
/// the read repeated: a removal never reports `NotPresent` for a value that is there. A write
/// that meets the stale identifier fails cleanly with a retryable error and drops it; the next
/// operation succeeds.
#[tokio::test]
async fn selectel_v2_stale_zone_id() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for value in ["v1", "v2"] {
        client
            .add_txt_value(&zone(), &name(), &txt(value), None)
            .await
            .unwrap();
    }
    let lookups = || mock.log().count(Some("GET"), ZONES);
    assert_eq!(lookups(), 1);

    control.recreate_zone("example.org");
    assert_eq!(
        client
            .remove_txt_value(&zone(), &name(), &txt("v1"))
            .await
            .unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(lookups(), 2);
    control.recreate_zone("example.org");
    assert_eq!(
        client
            .add_txt_value(&zone(), &name(), &txt("v3"), None)
            .await
            .unwrap(),
        AddOutcome::Appended
    );
    assert_eq!(control.txt_values(NAME), ["v2", "v3"]);

    // The zone is recreated between the read and the write.
    let hook = control.clone();
    mock.faults().push(Fault::on("PATCH", RRSET).run(move || {
        hook.recreate_zone("example.org");
    }));
    let e = client
        .add_txt_value(&zone(), &name(), &txt("v4"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(
        client
            .add_txt_value(&zone(), &name(), &txt("v4"), None)
            .await
            .unwrap(),
        AddOutcome::Appended
    );
    assert_eq!(control.txt_values(NAME), ["v2", "v3", "v4"]);

    // The record level under a stale identifier: reads resolve the zone again and repeat, a
    // delete never reports `NotPresent` for an rrset that is there, a write that meets the
    // stale identifier fails cleanly and its repeat succeeds.
    control.recreate_zone("example.org");
    let set = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(set.records().len(), 3);
    control.recreate_zone("example.org");
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.rrsets.iter().any(|s| s.name() == &name()));
    control.recreate_zone("example.org");
    let wanted = rrset(NAME, RecordType::TXT, None, &["\"v2\""]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let hook = control.clone();
    mock.faults().push(Fault::on("PATCH", RRSET).run(move || {
        hook.recreate_zone("example.org");
    }));
    let other = rrset(NAME, RecordType::TXT, None, &["\"v5\""]);
    let e = client
        .set_rrset(&zone(), &other, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(
        client
            .set_rrset(&zone(), &other, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    control.recreate_zone("example.org");
    assert_eq!(
        client
            .delete_rrset(&zone(), &name(), RecordType::TXT, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(control.rrset(NAME, "TXT").is_none());
}

/// Every operation is offered now; what the client does not offer is record types. A type
/// outside the record-level list (TLSA and PTR, which the API does not accept; any other) is
/// `UnsupportedRecordType` for a read and a write, SOA is not writable, a query type is
/// `InvalidInput`, and nothing is sent.
#[tokio::test]
async fn selectel_v2_unsupported_operations_send_nothing() {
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
        (RecordType::TLSA, rd(RecordType::TLSA, "3 1 1 0a1b")),
        (RecordType::PTR, rd(RecordType::PTR, "host.example.net.")),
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
    let soa = rrset(
        "example.org",
        RecordType::SOA,
        None,
        &["ns1.example.org. admin.example.org. 1 7200 3600 1209600 300"],
    );
    let e = client
        .set_rrset(&zone(), &soa, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{e:?}");
    let any = "ANY".parse::<RecordType>().unwrap();
    let e = client.get_rrset(&zone(), &dn(REC), any).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

/// Retry behavior: a create, an update and a delete of the rrset are each sent once whatever
/// happens (a 5xx is the operation's error, and the repeat starts with a read). A repeated
/// delete could remove a value another writer added after the read.
#[tokio::test]
async fn selectel_v2_writes_are_sent_once() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", RRSETS).status(500));
    let e = client
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(mock.log().count(Some("POST"), RRSETS), 1);
    assert!(mock.control().rrsets().is_empty());
    assert_eq!(
        client
            .add_txt_value(&zone(), &name(), &txt("AAA"), None)
            .await
            .unwrap(),
        AddOutcome::Created
    );

    mock.faults().push(Fault::on("PATCH", RRSET).status(503));
    let e = client
        .add_txt_value(&zone(), &name(), &txt("BBB"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(mock.log().count(Some("PATCH"), RRSET), 1);
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);

    // The delete is answered 502 and not applied; meanwhile another writer adds a value. A
    // repeat of the delete would remove it.
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("DELETE", RRSET)
            .run(move || {
                let mut records = hook.txt_values(NAME);
                records.push("foreign".into());
                let quoted: Vec<String> = records.iter().map(|v| format!("\"{v}\"")).collect();
                let quoted: Vec<&str> = quoted.iter().map(String::as_str).collect();
                hook.delete_rrset(NAME, "TXT");
                hook.insert_rrset("example.org", NAME, "TXT", 60, &quoted);
            })
            .status(502),
    );
    let e = client
        .remove_txt_value(&zone(), &name(), &txt("AAA"))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(mock.log().count(Some("DELETE"), RRSET), 1);
    assert_eq!(mock.control().txt_values(NAME), ["AAA", "foreign"]);
    // The repeat reads the new state and removes only our value.
    assert_eq!(
        client
            .remove_txt_value(&zone(), &name(), &txt("AAA"))
            .await
            .unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(mock.control().txt_values(NAME), ["foreign"]);

    // A rejected token on a write is not repeated with a new one: the operation fails and its
    // repeat obtains the new token.
    mock.faults().push(Fault::on("PATCH", RRSET).status(401));
    let e = client
        .add_txt_value(&zone(), &name(), &txt("CCC"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    mock.faults().push(Fault::on("POST", RRSETS).status(401));
    let other = dn("_acme-challenge.www.example.org");
    let e = client
        .add_txt_value(&zone(), &other, &txt("CCC"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    // A rate limit on a write is reported, not waited out and repeated.
    mock.faults()
        .push(Fault::on("PATCH", RRSET).rate_limited("1"));
    let e = client
        .add_txt_value(&zone(), &name(), &txt("CCC"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(mock.log().count(Some("PATCH"), RRSET), 4);
    assert_eq!(mock.log().count(Some("POST"), RRSETS), 3);
    assert_eq!(mock.control().txt_values(NAME), ["foreign"]);
    assert_eq!(add(&client, "CCC").await.unwrap(), AddOutcome::Appended);

    // The record level: a create, an update and a delete of an rrset are each sent once for a
    // 502, a 429 and a 401, and each failed write leaves the rrset as it was.
    let set = |texts: &[&str]| rrset(REC, RecordType::A, None, texts);
    for status in [502, 429, 401] {
        let control = mock.control();
        control.delete_rrset(REC, "A");
        let expected = |status: u16| match status {
            429 => ErrorKind::RateLimited,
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
        let posts = mock.log().count(Some("POST"), RRSETS);
        inject("POST", RRSETS);
        let e = client
            .set_rrset(&zone(), &set(&["192.0.2.1"]), Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), expected(status), "{status}: {e:?}");
        assert_eq!(
            mock.log().count(Some("POST"), RRSETS),
            posts + 1,
            "{status}"
        );
        assert!(control.rrset(REC, "A").is_none());
        client
            .set_rrset(&zone(), &set(&["192.0.2.1"]), Expect::Absent)
            .await
            .unwrap();

        let patches = mock.log().count(Some("PATCH"), RRSET);
        inject("PATCH", RRSET);
        let e = client
            .set_rrset(&zone(), &set(&["192.0.2.2"]), Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), expected(status), "{status}: {e:?}");
        assert_eq!(
            mock.log().count(Some("PATCH"), RRSET),
            patches + 1,
            "{status}"
        );
        assert_eq!(
            control.contents(REC, "A"),
            [("192.0.2.1".to_owned(), false)]
        );

        let deletes = mock.log().count(Some("DELETE"), RRSET);
        inject("DELETE", RRSET);
        let e = client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), expected(status), "{status}: {e:?}");
        assert_eq!(
            mock.log().count(Some("DELETE"), RRSET),
            deletes + 1,
            "{status}"
        );
        assert_eq!(
            control.contents(REC, "A"),
            [("192.0.2.1".to_owned(), false)]
        );
    }
}

/// A delete answered 404 is a success only when a new read finds no rrset: removed meanwhile
/// by someone else, the rrset is gone; with the zone recreated (and the rrset in it) the value
/// is still published, and the answer is a retryable `Conflict`.
#[tokio::test]
async fn selectel_v2_delete_not_found_reads_again() {
    let (mock, client) = setup().await;
    let control = mock.control();
    add(&client, "AAA").await.unwrap();
    let hook = control.clone();
    mock.faults().push(Fault::on("DELETE", RRSET).run(move || {
        hook.delete_rrset(NAME, "TXT");
    }));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.rrsets().is_empty());

    add(&client, "AAA").await.unwrap();
    let hook = control.clone();
    mock.faults().push(Fault::on("DELETE", RRSET).run(move || {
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
    assert!(control.rrsets().is_empty());
}

// ---- TXT records and rrsets --------------------------------------------------------------------

/// The first value creates the rrset: absolute name, the configured TTL, the value quoted.
#[tokio::test]
async fn selectel_v2_add_creates_rrset() {
    let (mock, client) = setup().await;
    assert_eq!(
        client
            .add_txt_value(&zone(), &name(), &txt("AAA"), None)
            .await
            .unwrap(),
        AddOutcome::Created
    );
    let rrsets = mock.control().rrsets();
    assert_eq!(rrsets.len(), 1);
    assert_eq!(rrsets[0].name, "_acme-challenge.example.org.");
    assert_eq!(rrsets[0].rtype, "TXT");
    assert_eq!(rrsets[0].ttl, 60);
    assert_eq!(rrsets[0].records[0].content, "\"AAA\"");
    // A TTL given by the caller is used for a new rrset only.
    let other = dn("_acme-challenge.www.example.org");
    let ttl = zonewright::RrsetTtl::from_secs(300).unwrap();
    client
        .add_txt_value(&zone(), &other, &txt("BBB"), Some(ttl))
        .await
        .unwrap();
    assert_eq!(
        mock.control()
            .rrset("_acme-challenge.www.example.org", "TXT")
            .unwrap()
            .ttl,
        300
    );
    client
        .add_txt_value(
            &zone(),
            &other,
            &txt("CCC"),
            Some(zonewright::RrsetTtl::from_secs(900).unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(
        mock.control()
            .rrset("_acme-challenge.www.example.org", "TXT")
            .unwrap()
            .ttl,
        300
    );
    // A TTL outside the provider's range is refused before any request.
    let requests = mock.log().len();
    let e = client
        .add_txt_value(
            &zone(),
            &name(),
            &txt("DDD"),
            Some(zonewright::RrsetTtl::from_secs(4).unwrap()),
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(mock.log().len(), requests);
}

/// A second value is appended after the first, in order, with one PATCH carrying both.
#[tokio::test]
async fn selectel_v2_add_appends_second_value() {
    let (mock, client) = setup().await;
    client
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap();
    client
        .add_txt_value(&zone(), &name(), &txt("BBB"), None)
        .await
        .unwrap();
    let rrsets = mock.control().rrsets();
    assert_eq!(rrsets.len(), 1);
    let contents: Vec<&str> = rrsets[0]
        .records
        .iter()
        .map(|r| r.content.as_str())
        .collect();
    assert_eq!(contents, ["\"AAA\"", "\"BBB\""]);
    let patch = mock.log().matching(Some("PATCH"), RRSET).pop().unwrap();
    let body = patch.body_json().unwrap();
    // The update form has no name and no type.
    assert_eq!(
        body,
        serde_json::json!({"ttl": 60, "records": [
            {"content": "\"AAA\"", "disabled": false},
            {"content": "\"BBB\"", "disabled": false}
        ]})
    );
}

/// A value present only in a disabled record is not published: adding it enables that record
/// instead of adding a duplicate, and a second add is `AlreadyPresent`.
#[tokio::test]
async fn selectel_v2_add_enables_disabled_same_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset("example.org", NAME, "TXT", 60, &["\"foreign\"", "\"AAA\""]);
    control.set_txt_disabled(NAME, "AAA", true);
    let outcome = client
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap();
    assert_eq!(outcome, AddOutcome::Appended);
    assert_eq!(control.txt_values(NAME), ["foreign", "AAA"]);
    assert!(control.txt_disabled(NAME).is_empty());
    assert_eq!(
        client
            .add_txt_value(&zone(), &name(), &txt("AAA"), None)
            .await
            .unwrap(),
        AddOutcome::AlreadyPresent
    );
    // A disabled copy of a value does not make its removal touch it.
    control.set_txt_disabled(NAME, "foreign", true);
    assert_eq!(
        client
            .remove_txt_value(&zone(), &name(), &txt("foreign"))
            .await
            .unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(control.txt_disabled(NAME), ["foreign"]);
}

/// The rrset is read from the zone's listing, which holds names that contain ours (as the API's
/// `name` filter, which matches substrings, would): only the exact name is touched.
#[tokio::test]
async fn selectel_v2_exact_name_match_ignores_noisy_filter() {
    let (mock, client) = setup().await;
    let noise = "www._acme-challenge.example.org";
    mock.control()
        .insert_rrset("example.org", noise, "TXT", 60, &["\"noise\""]);
    client
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap();
    assert_eq!(mock.control().txt_values(noise), ["noise"]);
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
    client
        .remove_txt_value(&zone(), &name(), &txt("AAA"))
        .await
        .unwrap();
    assert_eq!(mock.control().txt_values(noise), ["noise"]);
    // The read is the zone's listing without filters: a filtered read leaves out disabled
    // records (observed on 2026-12-08, the client's `rrset.rs`).
    let read = mock.log().matching(Some("GET"), RRSETS).pop().unwrap();
    let query = read.query.unwrap();
    assert!(!query.contains("name="), "{query}");
    assert!(!query.contains("rrset_types="), "{query}");
}

/// A disabled record of another writer survives a write: a read by name or by ID would not
/// state it (observed on 2026-12-08, the mock does the same), so the client reads the zone's
/// listing, and an add of a value next to the enabled one writes the disabled record back.
#[tokio::test]
async fn selectel_v2_a_disabled_record_hidden_from_a_read_by_name_survives_a_write() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset("example.org", NAME, "TXT", 60, &["\"on\"", "\"off\""]);
    control.set_txt_disabled(NAME, "off", true);
    client
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap();
    assert_eq!(control.txt_disabled(NAME), ["off"]);
    let set = rrset(NAME, RecordType::TXT, None, &["\"on\"", "\"BBB\""]);
    client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
    assert_eq!(control.txt_disabled(NAME), ["off"]);
}

/// The TXT dialect: quoted character-strings are joined, and content the rule cannot decode is
/// a foreign value written back unchanged; unquoted content, which the API refuses to store
/// (observed 2026-12-06) and whose meaning in a listing is therefore not known, is never taken
/// for a value, so the value is added next to it (`selectel_v2_txt_levels_agree` has every
/// spelling). Such content reaches the listing here through the mock's control interface.
#[tokio::test]
async fn selectel_v2_txt_dialect() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let undecodable = "\"a\" b \"";
    control.insert_rrset(
        "example.org",
        NAME,
        "TXT",
        60,
        &["\"part1\" \"part2\"", undecodable],
    );
    assert_eq!(
        client
            .add_txt_value(&zone(), &name(), &txt("part1part2"), None)
            .await
            .unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        client
            .remove_txt_value(&zone(), &name(), &txt("part1part2"))
            .await
            .unwrap(),
        RemoveOutcome::Removed
    );
    let records = control.rrset(NAME, "TXT").unwrap().records;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].content, undecodable);

    let other = "_acme-challenge.www.example.org";
    control.insert_rrset("example.org", other, "TXT", 60, &["plain"]);
    assert_eq!(
        client
            .add_txt_value(&zone(), &dn(other), &txt("plain"), None)
            .await
            .unwrap(),
        AddOutcome::Appended
    );
    assert_eq!(
        control.contents(other, "TXT"),
        [("plain".to_owned(), false), ("\"plain\"".to_owned(), false)]
    );
}

/// Both levels read stored TXT content by one rule: for each spelling, the TXT value operations
/// take the record for a value of theirs exactly when `get_rrset` reports that value. Content
/// "wrapped in quotes" is read; anything else is non-canonical at record level, and the value
/// operations put the value next to it and answer `NotPresent` to its removal, leaving it
/// untouched.
#[tokio::test]
async fn selectel_v2_txt_levels_agree() {
    // Stored content, what `get_rrset` reports (`None`: non-canonical), the plain value probed.
    let cases: &[(&str, Option<&str>, &str)] = &[
        // One quoted string.
        (r#""abc""#, Some(r#""abc""#), "abc"),
        // Several quoted strings, with and without whitespace between them: a provider's
        // answer is not held to the rule that a closing quote is followed by whitespace.
        (r#""ab" "c""#, Some(r#""abc""#), "abc"),
        ("\"ab\"\t\"c\"", Some(r#""abc""#), "abc"),
        (r#""ab""c""#, Some(r#""abc""#), "abc"),
        // Escapes inside quotes.
        (r#""a\059b""#, Some(r#""a;b""#), "a;b"),
        (r#""a\"b""#, Some(r#""a\"b""#), "ab"),
        // Empty.
        (r#""""#, Some(r#""""#), "x"),
        ("", None, "x"),
        // Undecided: unquoted without and with spaces, mixed, an unterminated quote.
        ("abc", None, "abc"),
        ("ab c", None, "abc"),
        (r"a\059b", None, "a;b"),
        (r#""ab" c"#, None, "abc"),
        (r#"ab "c""#, None, "abc"),
        (r#""a" b ""#, None, "ab"),
    ];
    for &(spelling, reported, probe) in cases {
        let (mock, client) = setup().await;
        let control = mock.control();
        control.insert_rrset("example.org", NAME, "TXT", 60, &[spelling]);
        let read = client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap()
            .unwrap();
        let record = read.records()[0].clone();
        match reported {
            Some(text) => assert_eq!(record, rd(RecordType::TXT, text), "{spelling}"),
            None => {
                assert!(!record.is_canonical(), "{spelling}");
                assert_eq!(record.as_str(), spelling);
            }
        }
        let value = txt(probe).to_data().unwrap();
        let stored = |mock: &SelectelV2Mock| -> Vec<String> {
            mock.control()
                .contents(NAME, "TXT")
                .into_iter()
                .map(|(content, _)| content)
                .collect()
        };
        if record == value {
            assert_eq!(
                add(&client, probe).await.unwrap(),
                AddOutcome::AlreadyPresent,
                "{spelling}"
            );
            assert_eq!(writes(&mock), 0, "{spelling}");
            assert_eq!(
                remove(&client, probe).await.unwrap(),
                RemoveOutcome::RrsetDeleted,
                "{spelling}"
            );
            assert!(stored(&mock).is_empty(), "{spelling}");
        } else {
            assert_eq!(
                remove(&client, probe).await.unwrap(),
                RemoveOutcome::NotPresent,
                "{spelling}"
            );
            assert_eq!(writes(&mock), 0, "{spelling}");
            assert_eq!(
                add(&client, probe).await.unwrap(),
                AddOutcome::Appended,
                "{spelling}"
            );
            assert_eq!(stored(&mock), [spelling.to_owned(), format!("\"{probe}\"")]);
            let read = client
                .get_rrset(&zone(), &name(), RecordType::TXT)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(read.records().len(), 2, "{spelling}");
            assert!(read.records().contains(&record), "{spelling}");
            assert!(read.records().contains(&value), "{spelling}");
            assert_eq!(
                remove(&client, probe).await.unwrap(),
                RemoveOutcome::Removed,
                "{spelling}"
            );
            assert_eq!(stored(&mock), [spelling], "{spelling}");
        }
    }
}

/// What one level writes, the other reads back as the same value: a value added by the TXT
/// value operations (quoted) is that value at record level, and a `set_rrset` of it is
/// `Unchanged`; a value written by `set_rrset` is found by the value operations and removed by
/// them.
#[tokio::test]
async fn selectel_v2_txt_round_trips_through_both_levels() {
    let long = "z".repeat(255);
    for probe in ["abc", "a;b", "v=DKIM1;k=rsa", long.as_str()] {
        let value = txt(probe).to_data().unwrap();
        // Value operation, then record level.
        let (mock, client) = setup().await;
        assert_eq!(add(&client, probe).await.unwrap(), AddOutcome::Created);
        assert_eq!(
            mock.control().contents(NAME, "TXT"),
            [(format!("\"{probe}\""), false)]
        );
        let read = client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.records(), std::slice::from_ref(&value), "{probe}");
        let set = RrSet::new(name(), RecordType::TXT, None, [value.clone()]).unwrap();
        assert_eq!(
            client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged,
            "{probe}"
        );
        assert_eq!(writes(&mock), 1, "{probe}");
        // Record level, then value operation.
        let (mock, client) = setup().await;
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created
        );
        assert_eq!(
            add(&client, probe).await.unwrap(),
            AddOutcome::AlreadyPresent,
            "{probe}"
        );
        assert_eq!(writes(&mock), 1, "{probe}");
        assert_eq!(
            remove(&client, probe).await.unwrap(),
            RemoveOutcome::RrsetDeleted,
            "{probe}"
        );
        assert!(mock.control().rrset(NAME, "TXT").is_none(), "{probe}");
    }
}

/// An rrset created by someone else between the read and the create is a retryable `Conflict`;
/// nothing is overwritten, and the repeat appends. The API answers such a create with `409`
/// `this_rrset_is_already_exists` (observed 2026-12-06; the mock's own answer, `None` below),
/// which its documentation does not list; whatever the refusal, the client reads again and
/// decides by what it finds. A refusal with no rrset there is the refusal.
#[tokio::test]
async fn selectel_v2_create_conflict_is_conflict() {
    for status in [None, Some(422), Some(400)] {
        create_conflict(status).await;
    }
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("POST", RRSETS).respond(422, r#"{"error":"validation error"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert!(
        matches!(
            e,
            Error::Rejected {
                status: Some(422),
                ..
            }
        ),
        "{e:?}"
    );
    assert!(mock.control().rrsets().is_empty());
}

/// A foreign create races ours; the mock answers with its own 409 (`None`) or with `status`.
async fn create_conflict(status: Option<u16>) {
    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    let fault = Fault::on("POST", RRSETS).run(move || {
        hook.insert_rrset("example.org", NAME, "TXT", 60, &["\"foreign\""]);
    });
    mock.faults().push(match status {
        None => fault,
        Some(status) => fault.respond(status, r#"{"error":"refused"}"#),
    });
    let e = client
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(mock.control().txt_values(NAME), ["foreign"]);
    assert_eq!(
        client
            .add_txt_value(&zone(), &name(), &txt("AAA"), None)
            .await
            .unwrap(),
        AddOutcome::Appended
    );
    assert_eq!(mock.control().txt_values(NAME), ["foreign", "AAA"]);
}

/// An rrset holds at most 100 records: the 101st value is refused before the write.
#[tokio::test]
async fn selectel_v2_rrset_record_limit() {
    let (mock, client) = setup().await;
    let contents: Vec<String> = (0..100).map(|i| format!("\"v{i}\"")).collect();
    let contents: Vec<&str> = contents.iter().map(String::as_str).collect();
    mock.control()
        .insert_rrset("example.org", NAME, "TXT", 60, &contents);
    let e = client
        .add_txt_value(&zone(), &name(), &txt("one-too-many"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), 0);
    assert_eq!(
        client
            .remove_txt_value(&zone(), &name(), &txt("v7"))
            .await
            .unwrap(),
        RemoveOutcome::Removed
    );
}

// ---- Zones -------------------------------------------------------------------------------------

/// The zone is found on the second page of the filtered listing.
#[tokio::test]
async fn selectel_v2_zone_lookup_reads_every_page() {
    let mut seed = Seed::standard();
    seed.zones = (0..1500)
        .map(|i| SeedZone {
            name: format!("z{i}.example.org."),
            project_id: "project-a".into(),
        })
        .chain(std::iter::once(SeedZone {
            name: "example.org.".into(),
            project_id: "project-a".into(),
        }))
        .collect();
    let (mock, client) = setup_with(seed).await;
    client
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap();
    assert_eq!(mock.log().count(Some("GET"), ZONES), 2);
}

#[tokio::test]
async fn selectel_v2_zone_not_found() {
    let (mock, client) = setup().await;
    let missing = dn("example.net");
    let e = client
        .add_txt_value(
            &missing,
            &dn("_acme-challenge.example.net"),
            &txt("A"),
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    let e = client
        .remove_txt_value(&missing, &dn("_acme-challenge.example.net"), &txt("A"))
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// A disabled zone is reported by `check` with a detail and refuses writes.
#[tokio::test]
async fn selectel_v2_disabled_zone() {
    let (mock, client) = setup().await;
    mock.control().set_zone_disabled("example.org", true);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(!report.zones[0].found);
    assert!(
        report.zones[0]
            .detail
            .as_ref()
            .unwrap()
            .as_str()
            .contains("disabled")
    );
    let e = client
        .add_txt_value(&zone(), &name(), &txt("A"), None)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Rejected { status: None, .. }), "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// The token is scoped to one project. A zone of another project is either not listed (not
/// found) or listed and refused with 403, which is `Forbidden` without a repeat; nothing is
/// written either way.
#[tokio::test]
async fn selectel_v2_foreign_project_zone() {
    for listed in [false, true] {
        let mut seed = Seed::standard();
        seed.zones.push(SeedZone {
            name: "example.net.".into(),
            project_id: "project-b".into(),
        });
        seed.list_foreign_zones = listed;
        let (mock, client) = setup_with(seed).await;
        let e = client
            .add_txt_value(
                &dn("example.net"),
                &dn("_acme-challenge.example.net"),
                &txt("A"),
                None,
            )
            .await
            .unwrap_err();
        if listed {
            assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
            assert_eq!(mock.log().count(Some("GET"), RRSETS), 1, "no repeat");
        } else {
            assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");
        }
        assert_eq!(writes(&mock), 0);
        assert!(mock.control().rrsets().is_empty());
    }
}

/// Several zones of one name. The zone of the configured project is used when it is the only
/// one of the project; otherwise the client never takes the first: two zones of the project,
/// and two zones of other projects with none of the project's, are `Config` for every
/// operation on the name, with a text that says which, and nothing is written. `check` reports
/// the zone as not found with the same reason; `list_zones` lists a name of the project once
/// and caches no identifier for an ambiguous one.
#[tokio::test]
async fn selectel_v2_several_zones_with_one_name() {
    let another = |name: &str, project: &str| SeedZone {
        name: name.into(),
        project_id: project.into(),
    };
    let every_operation_is = |text: &'static str| {
        move |e: Error| {
            assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
            assert!(e.to_string().contains(text), "{e}");
        }
    };

    // One of the project and one of another project: the project's zone is used.
    let mut seed = Seed::standard();
    seed.zones.push(another("example.org.", "project-b"));
    seed.list_foreign_zones = true;
    let (mock, client) = setup_with(seed).await;
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    let own = mock
        .control()
        .zones()
        .into_iter()
        .find(|z| z.name == "example.org." && z.project_id == "project-a")
        .unwrap();
    let written = mock.control().rrsets();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].zone_id, own.id);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found);

    // Two of the project.
    let mut seed = Seed::standard();
    seed.zones.push(another("example.org.", "project-a"));
    let (mock, client) = setup_with(seed).await;
    let ambiguous = every_operation_is("the configured project holds more than one zone");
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
        detail.as_str().contains("more than one zone of this name"),
        "{detail}"
    );
    let listed = client.list_zones().await.unwrap();
    assert_eq!(listed.iter().filter(|z| z.name == zone()).count(), 1);
    // The listing cached nothing for the name: the next operation looks it up and refuses.
    ambiguous(add(&client, "AAA").await.unwrap_err());
    assert_eq!(writes(&mock), 0);
    assert_eq!(mock.log().count(None, RRSETS), 0);
    assert!(mock.control().rrsets().is_empty());

    // Two of other projects and none of the project's.
    let mut seed = Seed::standard();
    seed.zones.push(another("example.net.", "project-b"));
    seed.zones.push(another("example.net.", "project-c"));
    seed.list_foreign_zones = true;
    let (mock, client) = setup_with(seed).await;
    let foreign = dn("example.net");
    let ambiguous = every_operation_is("the API lists several zones of this name");
    ambiguous(
        client
            .add_txt_value(
                &foreign,
                &dn("_acme-challenge.example.net"),
                &txt("AAA"),
                None,
            )
            .await
            .unwrap_err(),
    );
    ambiguous(client.list_rrsets(&foreign).await.unwrap_err());
    let report = client.check(&[foreign.clone(), zone()]).await.unwrap();
    assert!(!report.zones[0].found);
    let detail = report.zones[0].detail.as_ref().unwrap();
    assert!(detail.as_str().contains("project_id"), "{detail}");
    assert!(report.zones[1].found);
    assert_eq!(writes(&mock), 0);
    assert_eq!(mock.log().count(None, RRSETS), 0);
    // The project's own zone is not affected.
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

/// A zone that the listing holds twice, under one identifier, is one zone and not a name that
/// two zones carry.
#[tokio::test]
async fn selectel_v2_a_zone_listed_twice_is_one_zone() {
    let (mock, client) = setup().await;
    let id = mock.control().zone_id("example.org");
    let entry = serde_json::json!({
        "id": id, "name": "example.org.", "project_id": "project-a", "disabled": false,
    });
    let body = serde_json::json!({
        "count": 2, "next_offset": 0, "result": [entry.clone(), entry],
    });
    mock.faults()
        .push(Fault::on("GET", ZONES).respond(200, body.to_string()));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

/// `list_zones` caches an identifier only where an operation's lookup would find one: a zone
/// that states no project next to a zone of another project with the same name is listed, but
/// its identifier is not cached, and the operation after it is `Config` and writes nothing.
#[tokio::test]
async fn selectel_v2_list_zones_caches_no_name_the_lookup_calls_ambiguous() {
    let (mock, client) = setup().await;
    let id = mock.control().zone_id("example.org");
    let body = serde_json::json!({
        "count": 2, "next_offset": 0, "result": [
            {"id": id, "name": "example.org.", "disabled": false},
            {
                "id": "00000000-0000-4000-8000-0000000000b1", "name": "example.org.",
                "project_id": "project-b", "disabled": false,
            },
        ],
    });
    mock.faults().push(
        Fault::on("GET", ZONES)
            .always()
            .respond(200, body.to_string()),
    );
    let zones = client.list_zones().await.unwrap();
    assert_eq!(zones.len(), 1);
    assert_eq!(zones[0].name, zone());
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// A zone whose identifier is cached and that is disabled since is left out of `list_zones`,
/// which also drops the identifier: the operation after it is refused before any write, where
/// it would have gone on with the cached identifier.
#[tokio::test]
async fn selectel_v2_list_zones_forgets_a_disabled_zone() {
    let (mock, client) = setup().await;
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    let written = writes(&mock);
    mock.control().set_zone_disabled("example.org", true);
    assert!(client.list_zones().await.unwrap().is_empty());
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(writes(&mock), written);
}

#[tokio::test]
async fn selectel_v2_check_reports_zones() {
    let (mock, client) = setup().await;
    let report = client
        .check(&[zone(), dn("missing.example")])
        .await
        .unwrap();
    assert!(report.credentials_verified);
    assert_eq!(report.zones.len(), 2);
    assert_eq!(report.zones[0].zone, zone());
    assert!(report.zones[0].found);
    assert!(report.zones[0].detail.is_none());
    assert!(!report.zones[1].found);
    // Without zones the credentials are still verified: a token is obtained.
    let (mock2, client2) = setup().await;
    let report = client2.check(&[]).await.unwrap();
    assert!(report.credentials_verified);
    assert!(report.zones.is_empty());
    assert_eq!(mock2.control().tokens_issued(), 1);
    // A cached token proves nothing about the credentials now: every `check` exchanges them.
    client2.check(&[]).await.unwrap();
    assert_eq!(mock2.control().tokens_issued(), 2);
    add(&client2, "AAA").await.unwrap();
    assert_eq!(
        mock2.control().tokens_issued(),
        2,
        "the new token is cached"
    );
    // `check` looks zones up afresh every time.
    client.check(&[zone()]).await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), ZONES), 3);
}

/// `list_zones` reads every page of the unfiltered listing and returns the enabled zones of
/// the configured project only, even when the API lists others. The identifiers are cached.
#[tokio::test]
async fn selectel_v2_list_zones_own_project_all_pages() {
    let mut seed = Seed::standard();
    seed.zones.extend((0..1100).map(|i| SeedZone {
        name: format!("z{i}.example.org."),
        project_id: "project-a".into(),
    }));
    seed.zones.push(SeedZone {
        name: "example.net.".into(),
        project_id: "project-b".into(),
    });
    seed.list_foreign_zones = true;
    let (mock, client) = setup_with(seed).await;
    mock.control().set_zone_disabled("z7.example.org", true);
    let zones: Vec<DomainName> = client
        .list_zones()
        .await
        .unwrap()
        .into_iter()
        .map(|z| z.name)
        .collect();
    assert_eq!(zones.len(), 1100);
    assert!(zones.contains(&zone()));
    assert!(!zones.contains(&dn("example.net")), "foreign project");
    assert!(!zones.contains(&dn("z7.example.org")), "disabled");
    assert!(zones.windows(2).all(|w| w[0] < w[1]), "sorted");
    assert_eq!(mock.log().count(Some("GET"), ZONES), 2);
    client
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap();
    assert_eq!(
        mock.log().count(Some("GET"), ZONES),
        2,
        "the zone was cached"
    );
}

/// Names are sent in Unicode form (design section 11.3): the zone filter and the name of a new
/// rrset. The mock stores Unicode names, so an ASCII-compatible spelling would not be found.
#[tokio::test]
async fn selectel_v2_internationalized_names_are_sent_in_unicode() {
    let mut seed = Seed::standard();
    seed.zones = vec![SeedZone {
        name: "пример.рф.".into(),
        project_id: "project-a".into(),
    }];
    let (mock, client) = setup_with(seed).await;
    let zone = dn("пример.рф");
    let name = dn("_acme-challenge.пример.рф");
    assert!(zone.as_str().starts_with("xn--"));
    assert_eq!(
        client
            .add_txt_value(&zone, &name, &txt("AAA"), None)
            .await
            .unwrap(),
        AddOutcome::Created
    );
    assert_eq!(
        mock.control().rrsets()[0].name,
        "_acme-challenge.пример.рф."
    );
    assert_eq!(
        client
            .remove_txt_value(&zone, &name, &txt("AAA"))
            .await
            .unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(client.check(&[zone]).await.unwrap().zones[0].found);
}

/// Records of another type at the same name are never touched.
#[tokio::test]
async fn selectel_v2_other_types_at_the_name_are_untouched() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset("example.org", NAME, "A", 300, &["192.0.2.1"]);
    let before = control.rrset(NAME, "A").unwrap();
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
    let after = control.rrset(NAME, "A").unwrap();
    assert_eq!(after.id, before.id);
    assert_eq!(after.records, before.records);
    assert_eq!(after.ttl, before.ttl);
    assert!(control.rrset(NAME, "TXT").is_none());
}

/// A listing that stops short of the number of items it states is an error, never a shorter
/// result.
#[tokio::test]
async fn selectel_v2_truncated_listing_is_protocol() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("GET", ZONES).respond(
        200,
        r#"{"count":3,"next_offset":0,"result":[{"id":"00000000-0000-4000-8000-000000000001","name":"example.org.","project_id":"project-a"}]}"#,
    ));
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

/// Of two zones with the same name, the one of the token's project is used.
#[tokio::test]
async fn selectel_v2_zone_of_the_own_project_is_preferred() {
    let mut seed = Seed::standard();
    seed.zones = vec![
        SeedZone {
            name: "example.org.".into(),
            project_id: "project-b".into(),
        },
        SeedZone {
            name: "example.org.".into(),
            project_id: "project-a".into(),
        },
    ];
    seed.list_foreign_zones = true;
    let (mock, client) = setup_with(seed).await;
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    let own = mock
        .control()
        .zones()
        .into_iter()
        .find(|z| z.project_id == "project-a")
        .unwrap();
    assert_eq!(mock.control().rrsets()[0].zone_id, own.id);
}

// ---- Authentication ----------------------------------------------------------------------------

/// The project given by name (design section 11.3): the token is scoped by the name within the
/// account's domain, the operations work, and `list_zones` tells the project's zones from
/// others by the project ID the identity service states for the token.
#[tokio::test]
async fn selectel_v2_project_name_scope() {
    let mut seed = Seed::standard();
    seed.zones.push(SeedZone {
        name: "example.net.".into(),
        project_id: "project-b".into(),
    });
    seed.list_foreign_zones = true;
    let mock = SelectelV2Mock::start(seed).await;
    let mut config = settings(&mock);
    config.project_id = None;
    config.project_name = Some("dns-project".into());
    config.user_domain_name = Some("123456".into());
    let client = SelectelV2::new(config.clone(), credentials(PASSWORD), &context()).unwrap();

    let zones: Vec<DomainName> = client
        .list_zones()
        .await
        .unwrap()
        .into_iter()
        .map(|z| z.name)
        .collect();
    assert_eq!(zones, [zone()]);
    let token_request = mock.log().matching(Some("POST"), TOKENS).pop().unwrap();
    assert_eq!(
        token_request.body_json().unwrap()["auth"]["scope"],
        serde_json::json!({"project": {"name": "dns-project", "domain": {"name": "123456"}}})
    );
    assert!(client.check(&[zone()]).await.unwrap().zones[0].found);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );

    // From stored configuration too.
    let json = serde_json::json!({
        "account_id": "123456",
        "project_name": "dns-project",
        "username": "zw-test-user",
        "base_url": mock.base_url(),
        "auth_url": mock.auth_url(),
    });
    let any = AnyProvider::from_json(
        ProviderId::SelectelV2,
        &json.to_string(),
        &SecretString::from(format!("{{\"password\": \"{PASSWORD}\"}}")),
        &context(),
    )
    .unwrap();
    assert!(any.check(&[zone()]).await.unwrap().zones[0].found);

    // A project name the account does not have is refused by the identity service.
    config.project_name = Some("no-such-project".into());
    let wrong = SelectelV2::new(config, credentials(PASSWORD), &context()).unwrap();
    let e = wrong.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
}

/// The Keystone request: the password method, the user in the account's domain (or the
/// configured one), the project scope by ID; the API gets the token in `X-Auth-Token`.
#[tokio::test]
async fn selectel_v2_keystone_request_shape() {
    let (mock, client) = setup().await;
    client.check(&[zone()]).await.unwrap();
    let token_request = mock.log().matching(Some("POST"), TOKENS).pop().unwrap();
    assert_eq!(
        token_request.body_json().unwrap(),
        serde_json::json!({"auth": {
            "identity": {"methods": ["password"], "password": {"user": {
                "name": "zw-test-user",
                "domain": {"name": "123456"},
                "password": PASSWORD
            }}},
            "scope": {"project": {"id": "project-a"}}
        }})
    );
    let api_request = mock.log().matching(Some("GET"), ZONES).pop().unwrap();
    assert_eq!(
        api_request.header("x-auth-token"),
        Some(mock.control().issued_tokens()[0].as_str())
    );
    assert!(api_request.header("authorization").is_none());

    let mut config = settings(&mock);
    config.user_domain_name = Some("other-domain".into());
    let other = SelectelV2::new(config, credentials(PASSWORD), &context()).unwrap();
    let e = other.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    let token_request = mock.log().matching(Some("POST"), TOKENS).pop().unwrap();
    assert_eq!(
        token_request.body_json().unwrap()["auth"]["identity"]["password"]["user"]["domain"],
        serde_json::json!({"name": "other-domain"})
    );
}

#[tokio::test]
async fn selectel_v2_token_is_cached() {
    let (mock, client) = setup().await;
    for i in 0..5 {
        client
            .add_txt_value(&zone(), &name(), &txt(&format!("V{i}")), None)
            .await
            .unwrap();
    }
    assert_eq!(mock.control().tokens_issued(), 1);
}

/// A token whose stated expiry is already reached, which is what a host clock that runs ahead
/// makes of any token, is not fetched again for every request: it is kept for the floor of the
/// token cache (design section 5.7), and the requests of two operations share it.
#[tokio::test]
async fn selectel_v2_token_stated_expired_is_not_fetched_for_every_request() {
    let (mock, client) = setup().await;
    mock.control().set_token_ttl(0);
    client
        .add_txt_value(&zone(), &name(), &txt("A1"), None)
        .await
        .unwrap();
    client
        .add_txt_value(&zone(), &name(), &txt("A2"), None)
        .await
        .unwrap();
    assert!(mock.log().count(None, "/domains/**") >= 4);
    assert_eq!(mock.control().tokens_issued(), 1);
}

/// Concurrent operations of one client share one token request.
#[tokio::test]
async fn selectel_v2_token_single_flight() {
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
async fn selectel_v2_rejected_token_is_renewed() {
    let (mock, client) = setup().await;
    client
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap();
    mock.control().revoke_tokens();
    client
        .add_txt_value(&zone(), &name(), &txt("BBB"), None)
        .await
        .unwrap();
    assert_eq!(mock.control().tokens_issued(), 2);
}

/// A 401 for a freshly obtained token is `Auth`.
#[tokio::test]
async fn selectel_v2_repeated_401_is_auth() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", RRSETS).times(5).status(401));
    let e = client
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

#[tokio::test]
async fn selectel_v2_wrong_password_is_auth() {
    let mock = SelectelV2Mock::start(Seed::standard()).await;
    let client = client_with(&mock, "wrong-password", &context());
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    let e = client
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert_eq!(mock.log().count(None, "/domains/**"), 0);
}

// ---- Transport ---------------------------------------------------------------------------------

/// A short `Retry-After` on a read is waited out; a long one is `RateLimited` with the wait.
#[tokio::test]
async fn selectel_v2_rate_limit() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", RRSETS).rate_limited("1"));
    client
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap();
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 2);
    mock.faults()
        .push(Fault::on("GET", RRSETS).rate_limited("120"));
    let e = client
        .add_txt_value(&zone(), &name(), &txt("BBB"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), Some(Duration::from_secs(120)));
}

/// A 5xx on a read is retried; three in a row are `Transient`, which is retryable.
#[tokio::test]
async fn selectel_v2_server_errors_are_retried_then_transient() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("GET", RRSETS).status(500));
    client
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap();
    mock.faults()
        .push(Fault::on("GET", RRSETS).times(3).status(503));
    let e = client
        .add_txt_value(&zone(), &name(), &txt("BBB"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 5);
}

/// The API's documented refusals are `Rejected` with the status and the provider's message
/// (`selectel_v2_observed_refusals_are_classified` has the bodies the live API gave).
#[tokio::test]
async fn selectel_v2_refusals_are_rejected() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", RRSETS).respond(
        422,
        r#"{"error":"validation error","description":"ttl must be between 60 and 604800"}"#,
    ));
    let e = client
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap_err();
    match e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(status, Some(422));
            assert_eq!(
                detail.as_str(),
                "validation error: ttl must be between 60 and 604800"
            );
        }
        other => panic!("{other:?}"),
    }
    mock.faults()
        .push(Fault::on("GET", RRSETS).respond(418, r#"{"error":"teapot"}"#));
    let e = client
        .add_txt_value(&zone(), &name(), &txt("AAA"), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(e.to_string().contains("status 418: teapot"), "{e}");
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn selectel_v2_from_json_builds_the_client() {
    let mock = SelectelV2Mock::start(Seed::standard()).await;
    let ctx = context();
    let client = AnyProvider::from_json(
        ProviderId::SelectelV2,
        &settings_json(&mock),
        &SecretString::from(format!("{{\"password\": \"{PASSWORD}\", \"other\": 1}}")),
        &ctx,
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::SelectelV2);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found);
    assert_eq!(
        client
            .add_txt_value(&zone(), &name(), &txt("AAA"), None)
            .await
            .unwrap(),
        AddOutcome::Created
    );
}

/// Configuration errors are `Config`, name the key and never repeat a value.
#[test]
fn selectel_v2_config_errors_name_no_value() {
    let ctx = context();
    let canary = "cfg-canary-91d2";
    let base = || {
        serde_json::json!({
            "account_id": "123456",
            "project_id": "project-a",
            "username": "zw-test-user",
            "base_url": "http://127.0.0.1:1/domains/v2",
            "auth_url": "http://127.0.0.1:1/identity/v3",
        })
    };
    let with = |key: &str, value: serde_json::Value| {
        let mut settings = base();
        settings[key] = value;
        settings
    };
    let without = |key: &str| {
        let mut settings = base();
        settings.as_object_mut().unwrap().remove(key);
        settings
    };
    let password = serde_json::json!({"password": "pw"}).to_string();
    let cases = [
        (without("account_id"), password.clone(), "account_id"),
        (without("username"), password.clone(), "username"),
        (without("project_id"), password.clone(), "project_id"),
        (
            with(canary, serde_json::json!(canary)),
            password.clone(),
            "unknown keys",
        ),
        (
            with("account_id", serde_json::json!(format!("12{canary}"))),
            password.clone(),
            "account_id",
        ),
        (
            with("project_id", serde_json::json!(format!("{canary}/x"))),
            password.clone(),
            "project_id",
        ),
        (
            with("project_name", serde_json::json!(canary)),
            password.clone(),
            "project_name",
        ),
        (
            {
                let mut s = without("project_id");
                // A project name must not carry control characters.
                s["project_name"] = serde_json::json!(format!("{canary}\n"));
                s
            },
            password.clone(),
            "project_name",
        ),
        (with("ttl", serde_json::json!(4)), password.clone(), "ttl"),
        (
            with("user_domain_name", serde_json::json!("")),
            password.clone(),
            "user_domain_name",
        ),
        (
            with(
                "base_url",
                serde_json::json!(format!("https://u:{canary}@api.example.org")),
            ),
            password.clone(),
            "base_url",
        ),
        (
            with(
                "auth_url",
                serde_json::json!(format!("https://auth.example.org/?{canary}")),
            ),
            password.clone(),
            "auth_url",
        ),
        (
            base(),
            serde_json::json!({"password": 5, canary: canary}).to_string(),
            "password",
        ),
        (
            base(),
            serde_json::json!({"secret": canary}).to_string(),
            "password",
        ),
        (
            base(),
            serde_json::json!({"password": ""}).to_string(),
            "password",
        ),
    ];
    for (settings, credentials, key) in cases {
        let e = AnyProvider::from_json(
            ProviderId::SelectelV2,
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
/// round.
#[test]
fn selectel_v2_config_keys_match_metadata() {
    let meta = ProviderId::SelectelV2.meta();
    let mut config = SelectelV2Config::new("123456".into(), "user".into());
    config.project_id = Some("p".into());
    config.project_name = Some("n".into());
    config.user_domain_name = Some("d".into());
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
    assert_eq!(secret, ["password"]);
    for field in meta.fields.iter().filter(|f| f.required) {
        assert!(["account_id", "username", "password"].contains(&field.key));
    }
    // The defaults of the metadata are those of the settings type.
    let defaults =
        serde_json::to_value(SelectelV2Config::new(String::new(), String::new())).unwrap();
    for field in meta.fields.iter().filter(|f| f.default.is_some()) {
        let value = &defaults[field.key];
        let text = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        assert_eq!(Some(text.as_str()), field.default, "{}", field.key);
    }
}

// ---- Record level ------------------------------------------------------------------------------

/// Every writable type in the record-level list goes through set, get and list with canonical
/// equality, is written as its canonical text (the presentation form of the provider's
/// documentation), is `Unchanged` on a repeat without a write, and is deleted under an exact
/// expectation.
#[tokio::test]
async fn selectel_v2_record_round_trips() {
    let (mock, client) = setup().await;
    let long = "k".repeat(300);
    let long_txt = Txt::new(long.as_bytes()).unwrap().to_data().unwrap();
    let cases: Vec<(&str, RecordType, Vec<String>)> = vec![
        (
            REC,
            RecordType::A,
            vec!["192.0.2.1".into(), "192.0.2.2".into()],
        ),
        (
            REC,
            RecordType::AAAA,
            vec!["2001:db8::1".into(), "2001:db8::2:1".into()],
        ),
        (
            "alias.example.org",
            RecordType::ALIAS,
            vec!["target.example.net.".into()],
        ),
        (
            REC,
            RecordType::CAA,
            vec![
                "0 issue \"ca.example.net\"".into(),
                "128 iodef \"mailto:ops@example.org\"".into(),
            ],
        ),
        (
            "cname.example.org",
            RecordType::CNAME,
            vec!["target.example.net.".into()],
        ),
        (
            REC,
            RecordType::MX,
            vec!["10 mail.example.org.".into(), "20 mx2.example.net.".into()],
        ),
        (
            "sub.example.org",
            RecordType::NS,
            vec!["ns1.example.net.".into(), "ns2.example.net.".into()],
        ),
        (
            "_sip._tcp.example.org",
            RecordType::SRV,
            vec!["10 20 5060 sip.example.org.".into(), "0 0 0 .".into()],
        ),
        (
            REC,
            RecordType::SSHFP,
            vec![
                "1 1 7491973e5f8b39d5327cd4e08bc81b05f7710b49".into(),
                format!("4 2 {}", "ab".repeat(32)),
            ],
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
        let stored = mock.control().rrset(name, &rtype.to_string()).unwrap();
        assert_eq!(stored.ttl, 300, "{rtype}");
        let mut contents: Vec<&str> = stored.records.iter().map(|r| r.content.as_str()).collect();
        contents.sort_unstable();
        let mut expected = texts.clone();
        expected.sort_unstable();
        assert_eq!(contents, expected, "{rtype}: written as canonical text");
        let read = client
            .get_rrset(&zone(), &dn(name), *rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, wanted, "{rtype}");
        assert!(read.records().iter().all(RecordData::is_canonical));
        let before = writes(&mock);
        assert_eq!(
            client
                .set_rrset(&zone(), &wanted, Expect::Matches(&read))
                .await
                .unwrap(),
            SetOutcome::Unchanged,
            "{rtype}"
        );
        assert_eq!(writes(&mock), before, "{rtype}: an unchanged set wrote");
    }
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
    for (name, rtype, texts) in &cases {
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        let wanted = rrset(name, *rtype, Some(300), &texts);
        assert!(listing.rrsets.contains(&wanted), "{rtype} not listed");
        assert_eq!(
            client
                .delete_rrset(&zone(), &dn(name), *rtype, Expect::Matches(&wanted))
                .await
                .unwrap(),
            DeleteOutcome::Deleted,
            "{rtype}"
        );
        assert!(mock.control().rrset(name, &rtype.to_string()).is_none());
    }
    assert!(mock.control().rrsets().is_empty());
}

/// Values the API returns in another valid spelling read as canonical data and compare equal
/// to the canonical form; writing the same set back is `Unchanged` and leaves the provider's
/// text alone. (A name without the trailing dot and unquoted TXT text are outside the documented
/// form, not other spellings: `selectel_v2_values_outside_the_documented_form_are_non_canonical`.)
#[tokio::test]
async fn selectel_v2_reads_provider_spellings() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for (rtype, provider, canonical) in [
        ("AAAA", "2001:0DB8:0000::0001", "2001:db8::1"),
        ("MX", "10 MAIL.Example.org.", "10 mail.example.org."),
        ("CNAME", "Target.Example.net.", "target.example.net."),
        ("TXT", "\"a\" \"b\"", "\"ab\""),
        (
            "CAA",
            "0 ISSUE ca.example.net",
            "0 issue \"ca.example.net\"",
        ),
        ("SSHFP", "1 1 ABCD", "1 1 abcd"),
    ] {
        let name = format!("{}.example.org", rtype.to_lowercase());
        control.insert_rrset("example.org", &name, rtype, 600, &[provider]);
        let rtype: RecordType = rtype.parse().unwrap();
        let read = client
            .get_rrset(&zone(), &dn(&name), rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            read,
            rrset(&name, rtype, Some(600), &[canonical]),
            "{rtype}"
        );
        let before = writes(&mock);
        assert_eq!(
            client
                .set_rrset(
                    &zone(),
                    &rrset(&name, rtype, None, &[canonical]),
                    Expect::Any
                )
                .await
                .unwrap(),
            SetOutcome::Unchanged
        );
        assert_eq!(writes(&mock), before);
        assert_eq!(
            control.contents(&name, &rtype.to_string()),
            [(provider.to_owned(), false)]
        );
    }
}

/// The documented content has names "with a dot at the end" and TXT "wrapped in `\"`", and
/// the API refuses to store anything else (observed 2026-12-06:
/// `selectel_v2_mock_answers_as_the_api_was_observed_to`), so what other text would mean in a
/// listing is not known. Seeded through the mock's control interface, a name without the dot
/// (relative or absolute?) and unquoted TXT (one string or several?) are read as non-canonical
/// data: never equal to the absolute name or the quoted value, so a `set_rrset` of those
/// replaces them (one write) instead of answering `Unchanged`; get and list read alike.
#[tokio::test]
async fn selectel_v2_values_outside_the_documented_form_are_non_canonical() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for (rtype, provider, wanted) in [
        ("CNAME", "mail.example.org", "mail.example.org."),
        ("MX", "10 mx.example.net", "10 mx.example.net."),
        ("SRV", "0 5 443 host", "0 5 443 host."),
        ("NS", "@", "example.org."),
        ("TXT", "plain words", "\"plain words\""),
        ("TXT", "token", "\"token\""),
    ] {
        let name = format!("m{}.example.org", rtype.to_lowercase());
        control.insert_rrset("example.org", &name, rtype, 600, &[provider]);
        let rtype: RecordType = rtype.parse().unwrap();
        let read = client
            .get_rrset(&zone(), &dn(&name), rtype)
            .await
            .unwrap()
            .unwrap();
        assert!(!read.records()[0].is_canonical(), "{rtype} {provider}");
        assert_eq!(read.records()[0].as_str(), provider);
        let listing = client.list_rrsets(&zone()).await.unwrap();
        assert!(listing.rrsets.contains(&read), "{rtype} {provider}");
        // A storage round trip keeps the value non-canonical, so writing the stored set back
        // changes nothing.
        let round_tripped: RrSet =
            serde_json::from_str(&serde_json::to_string(&read).unwrap()).unwrap();
        assert_eq!(round_tripped, read, "{rtype} {provider}");
        let before = writes(&mock);
        assert_eq!(
            client
                .set_rrset(&zone(), &round_tripped, Expect::Matches(&round_tripped))
                .await
                .unwrap(),
            SetOutcome::Unchanged,
            "{rtype} {provider}"
        );
        assert_eq!(writes(&mock), before, "{rtype} {provider}");
        assert_eq!(
            client
                .set_rrset(&zone(), &rrset(&name, rtype, None, &[wanted]), Expect::Any)
                .await
                .unwrap(),
            SetOutcome::Replaced,
            "{rtype} {provider}"
        );
        assert_eq!(writes(&mock), before + 1, "{rtype} {provider}");
        assert_eq!(
            control.contents(&name, &rtype.to_string()),
            [(wanted.to_owned(), false)]
        );
        control.delete_rrset(&name, &rtype.to_string());
    }
}

/// The web resource of the managed-rrset tests.
const RESOURCE: &str = "00000000-0000-4000-8000-0000000000aa";

/// An rrset a web resource manages (`managed_by`) is deleted like any other, by `delete_rrset`
/// and by the removal of its last TXT value. The delete is sent once and carries the managing
/// resource in `X-Managed-By` as read, as an update does; an rrset without one gets no header.
/// A delete that would leave disabled records is an update, which keeps the managing resource.
#[tokio::test]
async fn selectel_v2_managed_rrset_is_deleted() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset("example.org", REC, "A", 600, &["192.0.2.1"]);
    control.set_managed_by(REC, "A", Some(RESOURCE));
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(control.rrset(REC, "A").is_none());
    let deletes = mock.log().matching(Some("DELETE"), RRSET);
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].header("x-managed-by"), Some(RESOURCE));
    assert!(deletes[0].body.is_empty());
    assert_eq!(writes(&mock), 1);

    // The last TXT value of a managed rrset: the rrset is deleted.
    control.insert_rrset("example.org", NAME, "TXT", 600, &["\"ours\""]);
    control.set_managed_by(NAME, "TXT", Some(RESOURCE));
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.rrset(NAME, "TXT").is_none());
    let deletes = mock.log().matching(Some("DELETE"), RRSET);
    assert_eq!(deletes.len(), 2);
    assert_eq!(deletes[1].header("x-managed-by"), Some(RESOURCE));
    assert_eq!(writes(&mock), 2);

    // An rrset no web resource manages: the delete carries no header.
    control.insert_rrset("example.org", REC, "A", 600, &["192.0.2.1"]);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    let deletes = mock.log().matching(Some("DELETE"), RRSET);
    assert_eq!(deletes.len(), 3);
    assert_eq!(deletes[2].header("x-managed-by"), None);

    // A managed rrset with a disabled record: the delete writes the disabled record back, and
    // that update keeps the managing resource.
    control.insert_rrset("example.org", REC, "A", 600, &["192.0.2.1", "192.0.2.2"]);
    control.set_disabled(REC, "A", "192.0.2.2", true);
    control.set_managed_by(REC, "A", Some(RESOURCE));
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    let stored = control.rrset(REC, "A").unwrap();
    assert_eq!(stored.managed_by.as_deref(), Some(RESOURCE));
    assert_eq!(control.contents(REC, "A"), [("192.0.2.2".to_owned(), true)]);
    let patch = mock.log().matching(Some("PATCH"), RRSET).pop().unwrap();
    assert_eq!(patch.header("x-managed-by"), Some(RESOURCE));
}

/// An update of a managed rrset still keeps the managing resource, at the record level and at
/// the TXT level, and an rrset created after a managed one was deleted carries no trace of it.
#[tokio::test]
async fn selectel_v2_managed_rrset_update_keeps_the_mark() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset("example.org", REC, "A", 600, &["192.0.2.1"]);
    control.set_managed_by(REC, "A", Some(RESOURCE));
    assert_eq!(
        client
            .set_rrset(
                &zone(),
                &rrset(REC, RecordType::A, None, &["192.0.2.2"]),
                Expect::Any
            )
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        control.rrset(REC, "A").unwrap().managed_by.as_deref(),
        Some(RESOURCE)
    );
    let patch = mock.log().matching(Some("PATCH"), RRSET).pop().unwrap();
    assert_eq!(patch.header("x-managed-by"), Some(RESOURCE));

    control.insert_rrset("example.org", NAME, "TXT", 600, &["\"foreign\""]);
    control.set_managed_by(NAME, "TXT", Some(RESOURCE));
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    let txt = control.rrset(NAME, "TXT").unwrap();
    assert_eq!(txt.managed_by.as_deref(), Some(RESOURCE));
    assert_eq!(control.txt_values(NAME), ["foreign"]);

    // Delete the managed TXT rrset, then create one at the same name: the create carries no
    // header and the new rrset is not managed.
    control.delete_rrset(NAME, "TXT");
    control.insert_rrset("example.org", NAME, "TXT", 600, &["\"ours\""]);
    control.set_managed_by(NAME, "TXT", Some(RESOURCE));
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(add(&client, "again").await.unwrap(), AddOutcome::Created);
    let post = mock.log().matching(Some("POST"), RRSETS).pop().unwrap();
    assert_eq!(post.header("x-managed-by"), None);
    assert!(!post.contains(RESOURCE));
    assert_eq!(control.rrset(NAME, "TXT").unwrap().managed_by, None);
}

/// The managing resource's identifier travels only in the `X-Managed-By` header of the rrset
/// it belongs to: never in a `tracing` event, never in an error the client builds, never in the
/// request of another rrset. A refused delete is the error its status maps to and is sent once,
/// never again without the header.
#[tokio::test(flavor = "current_thread")]
async fn selectel_v2_managed_rrset_mark_does_not_leak() {
    let (capture, _guard) = LogCapture::install();
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset("example.org", REC, "A", 600, &["192.0.2.1"]);
    control.set_managed_by(REC, "A", Some(RESOURCE));
    control.insert_rrset("example.org", "other.example.org", "A", 600, &["192.0.2.7"]);
    let mut texts = Vec::new();

    // A refused delete (documented 422): `Rejected`, one request, nothing sent again.
    mock.faults().push(Fault::on("DELETE", RRSET).status(422));
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            Error::Rejected {
                status: Some(422),
                ..
            }
        ),
        "{e:?}"
    );
    texts.push(format!("{e} | {e:?}"));
    let deletes = mock.log().matching(Some("DELETE"), RRSET);
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].header("x-managed-by"), Some(RESOURCE));
    assert!(control.rrset(REC, "A").is_some());

    // A transient failure: not repeated either.
    mock.faults().push(Fault::on("DELETE", RRSET).status(502));
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    texts.push(format!("{e} | {e:?}"));
    assert_eq!(mock.log().count(Some("DELETE"), RRSET), 2);

    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    // Writes to another rrset carry no header.
    client
        .set_rrset(
            &zone(),
            &rrset("other.example.org", RecordType::A, None, &["192.0.2.8"]),
            Expect::Any,
        )
        .await
        .unwrap();
    assert_eq!(
        client
            .delete_rrset(
                &zone(),
                &dn("other.example.org"),
                RecordType::A,
                Expect::Any
            )
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    let deletes = mock.log().matching(Some("DELETE"), RRSET);
    assert_eq!(deletes.len(), 4);
    assert_eq!(deletes[3].header("x-managed-by"), None);
    let patch = mock.log().matching(Some("PATCH"), RRSET).pop().unwrap();
    assert_eq!(patch.header("x-managed-by"), None);
    for request in mock.log().entries() {
        let carries = request.header("x-managed-by").is_some() || request.contains(RESOURCE);
        let managed_delete = request.method == Method::DELETE && request.path == deletes[0].path;
        assert!(
            !carries || managed_delete,
            "{} {}",
            request.method,
            request.path
        );
    }

    texts.push(capture.text());
    for text in &texts {
        assert!(!text.contains(RESOURCE), "{text}");
        assert!(!text.contains(&RESOURCE.to_uppercase()), "{text}");
    }
}

#[tokio::test]
async fn selectel_v2_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset("example.org", REC, "A", 600, &["192.0.2.1"]);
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
    assert_eq!(
        control.contents(REC, "A"),
        [("192.0.2.1".to_owned(), false)]
    );

    // The expectation holds: with the TTL, and without one.
    let current = rrset(REC, RecordType::A, Some(600), &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&current))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &missing, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
}

/// `Expect::Any` replaces the records; the TTL is kept unless one is requested; the comment,
/// the managing resource and a disabled record survive; a requested value held by a disabled
/// record enables it instead of adding a duplicate.
#[tokio::test]
async fn selectel_v2_set_replaces_and_keeps_what_the_model_does_not_carry() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(
        "example.org",
        REC,
        "A",
        600,
        &["192.0.2.1", "192.0.2.2", "192.0.2.3"],
    );
    control.set_disabled(REC, "A", "192.0.2.2", true);
    control.set_disabled(REC, "A", "192.0.2.3", true);
    control.set_comment(REC, "A", Some("set by hand"));
    control.set_managed_by(REC, "A", Some("00000000-0000-4000-8000-0000000000aa"));
    // Disabled records are not part of the rrset as read.
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(REC), RecordType::A)
            .await
            .unwrap(),
        Some(rrset(REC, RecordType::A, Some(600), &["192.0.2.1"]))
    );

    let wanted = rrset(REC, RecordType::A, None, &["192.0.2.2", "192.0.2.9"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let stored = control.rrset(REC, "A").unwrap();
    assert_eq!(stored.ttl, 600, "the TTL is kept");
    assert_eq!(stored.comment.as_deref(), Some("set by hand"));
    assert_eq!(
        stored.managed_by.as_deref(),
        Some("00000000-0000-4000-8000-0000000000aa")
    );
    assert_eq!(
        control.contents(REC, "A"),
        [
            ("192.0.2.2".to_owned(), false),
            ("192.0.2.3".to_owned(), true),
            ("192.0.2.9".to_owned(), false),
        ]
    );
    let patch = mock.log().matching(Some("PATCH"), RRSET).pop().unwrap();
    assert_eq!(patch.body_json().unwrap()["comment"], "set by hand");
    assert_eq!(
        patch.header("x-managed-by"),
        Some("00000000-0000-4000-8000-0000000000aa")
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
    assert_eq!(control.rrset(REC, "A").unwrap().ttl, 120);

    // A new rrset without a TTL gets the configured one.
    let fresh = rrset("fresh.example.org", RecordType::A, None, &["192.0.2.1"]);
    client
        .set_rrset(&zone(), &fresh, Expect::Any)
        .await
        .unwrap();
    assert_eq!(control.rrset("fresh.example.org", "A").unwrap().ttl, 60);
    let post = mock.log().matching(Some("POST"), RRSETS).pop().unwrap();
    assert_eq!(
        post.body_json().unwrap(),
        serde_json::json!({
            "name": "fresh.example.org.",
            "type": "A",
            "ttl": 60,
            "records": [{"content": "192.0.2.1", "disabled": false}]
        })
    );
}

/// `delete_rrset` with each expectation; a disabled record stays, so an rrset holding one is
/// written back with it alone instead of being deleted.
#[tokio::test]
async fn selectel_v2_delete_rrset_expectations() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let a = rrset(REC, RecordType::A, Some(300), &["192.0.2.1"]);
    client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap();
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Matches(&a))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    let before = writes(&mock);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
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

    control.insert_rrset("example.org", REC, "A", 600, &["192.0.2.1", "192.0.2.2"]);
    control.set_disabled(REC, "A", "192.0.2.2", true);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert_eq!(control.contents(REC, "A"), [("192.0.2.2".to_owned(), true)]);
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(REC), RecordType::A)
            .await
            .unwrap(),
        None
    );
    let before = writes(&mock);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
    assert_eq!(writes(&mock), before);
}

/// SOA is read-only and the apex NS set belongs to the provider: writes are refused before any
/// request; reading them works.
#[tokio::test]
async fn selectel_v2_protected_sets_send_nothing() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let soa_text = "a.ns.example.net. support.example.net. 2026111401 10800 3600 604800 60";
    control.insert_rrset("example.org", "example.org", "SOA", 3600, &[soa_text]);
    control.insert_rrset(
        "example.org",
        "example.org",
        "NS",
        3600,
        &["a.ns.example.net.", "b.ns.example.net."],
    );
    let soa = rrset("example.org", RecordType::SOA, None, &[soa_text]);
    let apex_ns = rrset("example.org", RecordType::NS, None, &["ns.example.com."]);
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

    assert_eq!(
        client
            .get_rrset(&zone(), &zone(), RecordType::SOA)
            .await
            .unwrap(),
        Some(rrset(
            "example.org",
            RecordType::SOA,
            Some(3600),
            &[soa_text]
        ))
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &zone(), RecordType::NS)
            .await
            .unwrap()
            .unwrap()
            .records()
            .len(),
        2
    );
    // A delegation below the apex is ordinary data.
    let delegation = rrset(
        "sub.example.org",
        RecordType::NS,
        None,
        &["ns.example.com."],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &delegation, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Created
    );
}

/// The TTL range of the API, inclusive, is checked before any request: 5, the bound the live
/// API states and was seen to keep (2026-12-08), to 604800.
#[tokio::test]
async fn selectel_v2_record_ttl_bounds() {
    let (mock, client) = setup().await;
    for ttl in [4, 604_801] {
        let set = rrset(REC, RecordType::A, Some(ttl), &["192.0.2.1"]);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{ttl}: {e:?}");
    }
    assert!(mock.log().is_empty());
    for ttl in [5, 59, 60, 604_800] {
        let set = rrset(REC, RecordType::A, Some(ttl), &["192.0.2.1"]);
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
        assert_eq!(mock.control().rrset(REC, "A").unwrap().ttl, ttl);
    }
}

/// An rrset holds at most 100 records: a larger request is refused before any request, and a
/// write that would exceed the limit with the disabled records kept is refused after the read.
#[tokio::test]
async fn selectel_v2_record_level_record_limit() {
    let (mock, client) = setup().await;
    let texts: Vec<String> = (0..101)
        .map(|i| format!("10.0.{}.{}", i / 250, i % 250))
        .collect();
    let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &refs),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty());
    let control = mock.control();
    control.insert_rrset("example.org", REC, "A", 600, &["192.0.2.1"]);
    control.set_disabled(REC, "A", "192.0.2.1", true);
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &refs[..100]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), 0);
    client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &refs[..99]),
            Expect::Any,
        )
        .await
        .unwrap();
    assert_eq!(control.contents(REC, "A").len(), 100);
}

/// A value whose spelling at the API is not known is not sent: a name with a label that needs
/// an escape, and an HTTPS or SVCB value outside the forms the client writes. One the rrset
/// already holds is written back exactly as the API returned it. Non-canonical data can be
/// written back, never introduced.
#[tokio::test]
async fn selectel_v2_escapes_and_non_canonical_data() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for (rtype, text) in [
        (RecordType::CNAME, "a\\032b.example.net."),
        (RecordType::MX, "10 a\\.b.example.net."),
        (RecordType::HTTPS, "1 a\\.b.example.net. alpn=\"h2\""),
        (RecordType::HTTPS, "1 . alpn=\"h_2\""),
        (RecordType::HTTPS, "1 . alpn=\"a\\\\,b\""),
        (RecordType::SVCB, "1 svc.example.net. key667=\"x_y\""),
        (RecordType::SVCB, "1 svc.example.net. key667=\"\\000\""),
        (RecordType::SVCB, "0 alias.example.net. port=443"),
    ] {
        let set = rrset(REC, rtype, None, &[text]);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{rtype} {text}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);

    // Held by the provider (seeded: the API was not seen to list this spelling): kept verbatim
    // while a value the client writes joins it.
    let held = "1 . alpn=h_2";
    control.insert_rrset("example.org", REC, "HTTPS", 600, &[held]);
    let both = rrset(
        REC,
        RecordType::HTTPS,
        None,
        &["1 . alpn=\"h_2\"", "2 svc.example.net. port=8443"],
    );
    assert_eq!(
        client.set_rrset(&zone(), &both, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        control.contents(REC, "HTTPS"),
        [
            (held.to_owned(), false),
            ("2 svc.example.net. port=8443".to_owned(), false)
        ]
    );

    // Provider text the parser refuses (a label of 64 octets, which the mock lets through):
    // carried as non-canonical data, written back unchanged.
    let odd = format!("{}.example.net.", "x".repeat(64));
    control.insert_rrset("example.org", "odd.example.org", "NS", 600, &[odd.as_str()]);
    let listed = client
        .get_rrset(&zone(), &dn("odd.example.org"), RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    assert!(!listed.records()[0].is_canonical());
    assert_eq!(listed.records()[0].as_str(), odd);
    let mut members = listed.records().to_vec();
    members.push(rd(RecordType::NS, "ns1.example.net."));
    let extended = RrSet::new(dn("odd.example.org"), RecordType::NS, None, members).unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &extended, Expect::Matches(&listed))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        control.contents("odd.example.org", "NS"),
        [(odd.clone(), false), ("ns1.example.net.".to_owned(), false)]
    );
    // The only public way to build non-canonical data is to deserialize a stored set.
    let introduced: RrSet = serde_json::from_value(serde_json::json!({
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

/// The listing holds every rrset of every type the API has (DNAME among them), SOA and the
/// apex NS set included; content the parser refuses is non-canonical data; what the
/// model cannot hold (an unknown type name, an owner name that is not a valid name, two records
/// of a singleton type) is in `skipped`; an rrset whose records are all disabled is absent.
#[tokio::test(flavor = "current_thread")]
async fn selectel_v2_listing_reports_skipped_sets() {
    let (capture, _guard) = LogCapture::install();
    let (mock, client) = setup().await;
    let control = mock.control();
    let soa_text = "a.ns.example.net. support.example.net. 2026111401 10800 3600 604800 60";
    control.insert_rrset("example.org", "example.org", "SOA", 3600, &[soa_text]);
    control.insert_rrset(
        "example.org",
        "example.org",
        "NS",
        3600,
        &["a.ns.example.net."],
    );
    control.insert_rrset("example.org", REC, "A", 600, &["192.0.2.1", "192.0.2.2"]);
    control.set_disabled(REC, "A", "192.0.2.2", true);
    control.insert_rrset("example.org", REC, "TXT", 600, &["\"v=spf1 -all\""]);
    control.insert_rrset(
        "example.org",
        "d.example.org",
        "DNAME",
        600,
        &["target.example.net."],
    );
    control.insert_rrset(
        "example.org",
        "odd.example.org",
        "A",
        600,
        &["not-an-address"],
    );
    control.insert_rrset("example.org", "w.example.org", "WIZARD", 600, &["magic"]);
    let long_label = format!("{}.example.org", "x".repeat(64));
    control.insert_rrset("example.org", &long_label, "A", 600, &["192.0.2.1"]);
    control.insert_rrset(
        "example.org",
        "c.example.org",
        "CNAME",
        600,
        &["a.example.net.", "b.example.net."],
    );
    control.insert_rrset("example.org", "off.example.org", "A", 600, &["192.0.2.7"]);
    control.set_disabled("off.example.org", "A", "192.0.2.7", true);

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
            ("odd.example.org.".to_owned(), RecordType::A),
            ("rec.example.org.".to_owned(), RecordType::A),
            ("rec.example.org.".to_owned(), RecordType::TXT),
        ]
    );
    let rec_a = &listing.rrsets[4];
    assert_eq!(rec_a, &rrset(REC, RecordType::A, Some(600), &["192.0.2.1"]));
    assert!(
        listing.rrsets[0].records()[0].is_canonical(),
        "DNAME parses"
    );
    let odd = &listing.rrsets[3];
    assert!(!odd.records()[0].is_canonical());
    assert_eq!(odd.records()[0].as_str(), "not-an-address");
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
    // One `WARN` event for the listing, with the number of skipped sets.
    let warnings: Vec<_> = capture
        .entries()
        .into_iter()
        .filter(|e| e.target == "zonewright::rrsets" && e.level == tracing::Level::WARN)
        .collect();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(warnings[0].field("skipped"), Some("3"));
    assert_eq!(warnings[0].field("provider"), Some("selectel_v2"));
    // One unfiltered listing, read once.
    let lists = mock.log().matching(Some("GET"), RRSETS);
    assert_eq!(lists.len(), 1);
    let query = lists[0].query.clone().unwrap_or_default();
    assert!(
        !query.contains("rrset_types") && !query.contains("name="),
        "{query}"
    );
}

/// The listing reads every page: more rrsets than one page holds are all returned.
#[tokio::test]
async fn selectel_v2_listing_reads_every_page() {
    let (mock, client) = setup().await;
    for i in 0..1001 {
        mock.control().insert_rrset(
            "example.org",
            &format!("h{i}.example.org"),
            "A",
            60,
            &["192.0.2.1"],
        );
    }
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets.len(), 1001);
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 2);
}

/// An rrset listing that stops short of its stated count is an error, never a shorter result;
/// a write after such a read sends nothing.
#[tokio::test]
async fn selectel_v2_truncated_rrset_listing_is_protocol() {
    let (mock, client) = setup().await;
    let page = r#"{"count":3,"next_offset":0,"result":[{"id":"00000000-0000-4000-8000-0000000000f1","zone_id":"00000000-0000-4000-8000-000000000001","name":"rec.example.org.","type":"A","ttl":60,"records":[{"content":"192.0.2.1","disabled":false}]}]}"#;
    mock.faults()
        .push(Fault::on("GET", RRSETS).respond(200, page));
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults()
        .push(Fault::on("GET", RRSETS).respond(200, page));
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.9"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults()
        .push(Fault::on("GET", RRSETS).respond(200, page));
    let e = client
        .get_rrset(&zone(), &dn(REC), RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// Rrsets at other names (a longer name the API's substring filter also returns, a name below)
/// and other types at the same name are never touched by a set or a delete.
#[tokio::test]
async fn selectel_v2_record_operations_leave_other_sets_alone() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let others = [
        ("xrec.example.org", "A"),
        ("a.rec.example.org", "A"),
        (REC, "TXT"),
        (REC, "MX"),
    ];
    for (name, rtype) in others {
        let content = match rtype {
            "TXT" => "\"foreign\"",
            "MX" => "10 mail.example.org.",
            _ => "198.51.100.1",
        };
        control.insert_rrset("example.org", name, rtype, 900, &[content]);
    }
    let before: Vec<_> = others
        .iter()
        .map(|(name, rtype)| control.rrset(name, rtype).unwrap())
        .collect();
    let a = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap();
    let b = rrset(REC, RecordType::A, Some(120), &["192.0.2.2"]);
    client.set_rrset(&zone(), &b, Expect::Any).await.unwrap();
    client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap();
    for ((name, rtype), before) in others.iter().zip(before) {
        let after = control.rrset(name, rtype).unwrap();
        assert_eq!(after.id, before.id, "{name} {rtype}");
        assert_eq!(after.records, before.records, "{name} {rtype}");
        assert_eq!(after.ttl, before.ttl, "{name} {rtype}");
    }
    assert!(control.rrset(REC, "A").is_none());
}

/// Two clients sharing a `Context` create the same rrset at once, the first write delayed: the
/// second reads after the first wrote and its `Absent` fails. Without the name lock both would
/// read "no rrset" and the second create would meet the first one's rrset.
#[tokio::test]
async fn selectel_v2_concurrent_sets_are_serialized() {
    let mock = SelectelV2Mock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, PASSWORD, &ctx);
    let b = client_with(&mock, PASSWORD, &ctx);
    mock.faults()
        .push(Fault::on("POST", RRSETS).delay(Duration::from_millis(300)));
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
    assert_eq!(mock.log().count(Some("POST"), RRSETS), 1);
    // A delete and a set at once: whichever runs second sees the first one's result.
    let (rd_, rs) = tokio::join!(
        a.delete_rrset(&zone, &rec, RecordType::A, Expect::Any),
        b.set_rrset(&zone, &second, Expect::Any),
    );
    rd_.unwrap();
    rs.unwrap();
    let left = mock.control().contents(REC, "A");
    assert!(
        left.is_empty() || left == [("192.0.2.2".to_owned(), false)],
        "{left:?}"
    );
}

/// A create refused because the rrset appeared after the read is a retryable `Conflict`, and
/// nothing is overwritten (the mock's 409 is the answer observed at the live API on 2026-12-06;
/// the client decides by a new read).
#[tokio::test]
async fn selectel_v2_record_create_race_is_conflict() {
    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    mock.faults()
        .push(Fault::on("POST", RRSETS).pass().run(move || {
            hook.insert_rrset("example.org", REC, "A", 900, &["198.51.100.1"]);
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
    assert!(e.is_retryable());
    assert_eq!(
        mock.control().contents(REC, "A"),
        [("198.51.100.1".to_owned(), false)]
    );
    // The repeat reads the new state: with `Absent` it fails, with `Any` it replaces.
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

// ---- TXT strings kept and the SOA (design sections 2.6 and 3.10) ------------------------------

/// A TXT rrset of the kept reading at `name` with these strings, one record per list.
fn kept_set(name: &str, records: &[&[&[u8]]]) -> RrSet {
    RrSet::new_txt_kept(
        dn(name),
        None,
        records
            .iter()
            .map(|strings| CharacterStrings::new(strings.iter().copied()).unwrap()),
    )
    .unwrap()
}

/// A kept TXT rrset is written string by string (quoted strings separated by one space, the
/// form the API lists and serves as written), read back equal in the kept reading and in a kept
/// listing, `Unchanged` on a repeat without a write, and replaced when only its cuts change;
/// the joined reading of the same records is their joined value.
#[tokio::test]
async fn selectel_v2_kept_txt_round_trip() {
    let (mock, client) = setup().await;
    let long = [b'k'; 255];
    let wanted = kept_set(REC, &[&[b"v=a", b"b c"], &[&long, b"tail"], &[b"in\"ner"]]);
    assert_eq!(wanted.txt_boundaries(), TxtBoundaries::Kept);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let mut contents: Vec<String> = mock
        .control()
        .contents(REC, "TXT")
        .into_iter()
        .map(|(content, _)| content)
        .collect();
    contents.sort();
    let mut expected = vec![
        "\"v=a\" \"b c\"".to_owned(),
        format!("\"{}\" \"tail\"", "k".repeat(255)),
        "\"in\\\"ner\"".to_owned(),
    ];
    expected.sort();
    assert_eq!(contents, expected);
    let read = client
        .get_rrset_with(&zone(), &dn(REC), RecordType::TXT, TxtBoundaries::Kept)
        .await
        .unwrap()
        .unwrap();
    assert!(read.same_records(&wanted), "{read:?}");
    assert_eq!(read.txt_boundaries(), TxtBoundaries::Kept);
    let listing = client
        .list_rrsets_with(&zone(), TxtBoundaries::Kept)
        .await
        .unwrap();
    let listed = listing
        .rrsets
        .iter()
        .find(|set| set.name() == &dn(REC) && set.rtype() == RecordType::TXT)
        .unwrap();
    assert!(listed.same_records(&wanted), "{listed:?}");
    assert_eq!(listed.txt_boundaries(), TxtBoundaries::Kept);

    let before = writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), before);

    // The joined reading joins the strings.
    let joined = client
        .get_rrset(&zone(), &dn(REC), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(joined.txt_boundaries(), TxtBoundaries::Joined);
    assert!(
        joined
            .records()
            .contains(&Txt::new("v=ab c").unwrap().to_data().unwrap()),
        "{joined:?}"
    );

    // Only the cuts change: a write.
    let recut = kept_set(REC, &[&[b"v=ab", b" c"], &[&long, b"tail"], &[b"in\"ner"]]);
    assert_eq!(
        client
            .set_rrset(&zone(), &recut, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(writes(&mock), before + 1);
    assert!(
        mock.control()
            .contents(REC, "TXT")
            .iter()
            .any(|(content, _)| content == "\"v=ab\" \" c\""),
        "{:?}",
        mock.control().contents(REC, "TXT")
    );
    // A delete under a kept expectation.
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::TXT, Expect::Matches(&recut))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(mock.control().rrset(REC, "TXT").is_none());
}

/// Kept forms not seen at the API, every form with an empty string beside others but `"" "x"` and
/// `"a" "" "b"` (decision 149 (7)), are refused after the read and before any write; a record of
/// such a form another writer stored reads as non-canonical data, as listed, and is kept when the
/// set is written.
#[tokio::test]
async fn selectel_v2_kept_txt_refuses_unseen_forms() {
    let (mock, client) = setup().await;
    let forms: [&[&[u8]]; 6] = [
        &[b"x", b""],
        &[b"a", b"", b"", b"b"],
        &[b"", b""],
        &[b"", b"a", b"b"],
        &[b"a", b"", b"b", b"", b"c"],
        &[b"a", b"b", b"", b"c"],
    ];
    for strings in forms {
        let set = kept_set(REC, &[strings]);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{strings:?}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);
    // Another writer's `"x" ""`: read, and written back as it was next to a new record.
    mock.control().insert_rrset(
        "example.org",
        "kept-last.example.org",
        "TXT",
        60,
        &["\"x\" \"\""],
    );
    let last = client
        .get_rrset_with(
            &zone(),
            &dn("kept-last.example.org"),
            RecordType::TXT,
            TxtBoundaries::Kept,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(last.records().iter().all(|r| !r.is_canonical()), "{last:?}");
    let wider = RrSet::new(
        dn("kept-last.example.org"),
        RecordType::TXT,
        last.ttl(),
        last.records()
            .iter()
            .cloned()
            .chain([Txt::new("y").unwrap().to_data().unwrap()]),
    )
    .unwrap()
    .with_txt_boundaries(TxtBoundaries::Kept)
    .unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &wider, Expect::Matches(&last))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let mut contents: Vec<String> = mock
        .control()
        .contents("kept-last.example.org", "TXT")
        .into_iter()
        .map(|(content, _)| content)
        .collect();
    contents.sort();
    assert_eq!(contents, ["\"x\" \"\"", "\"y\""]);
    // Stored by another writer: read, and written back as it was. Selectel listed this content
    // byte for byte and served it as the strings `a`, ``, `b` (observed on 2026-12-09).
    mock.control()
        .insert_rrset("example.org", REC, "TXT", 60, &["\"a\" \"\" \"b\""]);
    let read = client
        .get_rrset_with(&zone(), &dn(REC), RecordType::TXT, TxtBoundaries::Kept)
        .await
        .unwrap()
        .unwrap();
    assert!(
        read.same_records(&kept_set(REC, &[&[b"a", b"", b"b"]])),
        "{read:?}"
    );
    let wider = kept_set(REC, &[&[b"a", b"", b"b"], &[b"c", b"d"]]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wider, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let mut contents: Vec<String> = mock
        .control()
        .contents(REC, "TXT")
        .into_iter()
        .map(|(content, _)| content)
        .collect();
    contents.sort();
    assert_eq!(contents, ["\"a\" \"\" \"b\"", "\"c\" \"d\""]);
    // A kept expectation of the joined set is refused before any request.
    let before = mock.log().len();
    let joined = rrset(REC, RecordType::TXT, None, &["\"ab\""]);
    let e = client
        .set_rrset(&zone(), &joined, Expect::Matches(&read))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(mock.log().len(), before);
}

/// The kept forms the probe of 2026-12-09 saw taken, listed byte for byte and served as written
/// are written as sent: an empty string between two others and before another, one string of
/// 255 octets alone, 255 + 255 + 1 octets, and a string that ends in a space. They read back
/// string for string, in a kept listing too, and a repeat is `Unchanged` without a write.
#[tokio::test]
async fn selectel_v2_kept_txt_writes_the_forms_seen() {
    let (mock, client) = setup().await;
    let (a255, b255) = ([b'a'; 255], [b'b'; 255]);
    let wanted = kept_set(
        REC,
        &[
            &[b"a", b"", b"b"],
            &[b"", b"x"],
            &[&a255],
            &[&a255, &b255, b"x"],
            &[b"a ", b"b"],
        ],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let mut contents: Vec<String> = mock
        .control()
        .contents(REC, "TXT")
        .into_iter()
        .map(|(content, _)| content)
        .collect();
    contents.sort();
    let mut expected = vec![
        "\"a\" \"\" \"b\"".to_owned(),
        "\"\" \"x\"".to_owned(),
        format!("\"{}\"", "a".repeat(255)),
        format!("\"{}\" \"{}\" \"x\"", "a".repeat(255), "b".repeat(255)),
        "\"a \" \"b\"".to_owned(),
    ];
    expected.sort();
    assert_eq!(contents, expected);
    let read = client
        .get_rrset_with(&zone(), &dn(REC), RecordType::TXT, TxtBoundaries::Kept)
        .await
        .unwrap()
        .unwrap();
    assert!(read.same_records(&wanted), "{read:?}");
    let listing = client
        .list_rrsets_with(&zone(), TxtBoundaries::Kept)
        .await
        .unwrap();
    assert!(
        listing
            .rrsets
            .iter()
            .any(|set| set.name() == &dn(REC) && set.same_records(&wanted)),
        "{listing:?}"
    );
    let before = writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), before);
}

/// What other writers store reads in the kept reading as the name servers were seen to serve
/// it: several strings as they are, one string over 255 octets as its cuts of 255, escapes
/// decoded; unquoted content as non-canonical data. A joined write next to a kept record of
/// another writer keeps that record's cuts.
#[tokio::test]
async fn selectel_v2_kept_read_of_foreign_forms() {
    let (mock, client) = setup().await;
    let long = "x".repeat(300);
    mock.control().insert_rrset(
        "example.org",
        REC,
        "TXT",
        60,
        &[
            "\"a\" \"b\"",
            &format!("\"{long}\""),
            "\"caf\\195\\169\" \"\\\"q\\\"\"",
            "\"\"",
        ],
    );
    let read = client
        .get_rrset_with(&zone(), &dn(REC), RecordType::TXT, TxtBoundaries::Kept)
        .await
        .unwrap()
        .unwrap();
    let expected = kept_set(
        REC,
        &[
            &[b"a", b"b"],
            &[&[b'x'; 255], &[b'x'; 45]],
            &[b"caf\xc3\xa9", b"\"q\""],
            &[b""],
        ],
    );
    assert!(read.same_records(&expected), "{read:?}");
    // The joined reading of the same records.
    let joined = client
        .get_rrset(&zone(), &dn(REC), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    for value in ["ab", &long, "caf\u{e9}\"q\"", ""] {
        assert!(
            joined
                .records()
                .contains(&Txt::new(value.as_bytes()).unwrap().to_data().unwrap()),
            "{value}: {joined:?}"
        );
    }
    // A joined write keeps the other writer's records as they are.
    let more = RrSet::new(
        dn(REC),
        RecordType::TXT,
        None,
        joined
            .records()
            .iter()
            .cloned()
            .chain([Txt::new("new").unwrap().to_data().unwrap()]),
    )
    .unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &more, Expect::Matches(&joined))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let contents: Vec<String> = mock
        .control()
        .contents(REC, "TXT")
        .into_iter()
        .map(|(content, _)| content)
        .collect();
    for kept in ["\"a\" \"b\"", &format!("\"{long}\""), "\"new\""] {
        assert!(contents.iter().any(|c| c == kept), "{kept}: {contents:?}");
    }
    // Unquoted content, which the API refuses to store, is non-canonical in either reading.
    mock.control()
        .insert_rrset("example.org", "raw.example.org", "TXT", 60, &["unquoted"]);
    let raw = client
        .get_rrset_with(
            &zone(),
            &dn("raw.example.org"),
            RecordType::TXT,
            TxtBoundaries::Kept,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(!raw.records()[0].is_canonical(), "{raw:?}");
}

/// The kept reading tells `"a" "b"` from `"ab"`, and a change of the cuts alone is a write
/// (`common::kept`).
#[tokio::test]
async fn selectel_v2_kept_txt_tells_cuts_apart() {
    let (_mock, client) = setup().await;
    common::kept::tells_cuts_apart(&client, &zone(), "kept-cuts").await;
}

/// A joined write, a TTL change and the TXT value operations next to a record of several
/// strings keep its strings (`common::kept`).
#[tokio::test]
async fn selectel_v2_kept_txt_joined_writes_keep_cuts() {
    let (_mock, client) = setup().await;
    common::kept::joined_writes_keep_cuts(&client, &zone(), "kept-joined").await;
}

/// `get_soa` reports the fields of the SOA record the listing holds and its TTL; `update_soa`
/// is `Unsupported` before any request; a zone without an SOA rrset is `Protocol`.
#[tokio::test]
async fn selectel_v2_get_soa() {
    let (mock, client) = setup().await;
    // The SOA in the form the API stated on 2026-12-08, with the names replaced.
    let soa_text = "a.ns.example.net. support.example.net. 2026121337 10800 3600 604800 60";
    let e = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.control()
        .insert_rrset("example.org", "example.org", "SOA", 3600, &[soa_text]);
    let fields = client.get_soa(&zone()).await.unwrap();
    assert_eq!(
        fields,
        SoaFields::of(
            &Soa::from_data(&rd(RecordType::SOA, soa_text)).unwrap(),
            Some(RrsetTtl::from_secs(3600).unwrap())
        )
    );
    assert_eq!(writes(&mock), 0);
    mock.log().clear();
    let update = SoaFields {
        minimum: Some(300),
        ..SoaFields::default()
    };
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
    mock.control().delete_rrset("example.org", "SOA");
    mock.control()
        .insert_rrset("example.org", "example.org", "SOA", 3600, &["not an soa"]);
    let e = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

// ---- What the live API was observed to do (2026-12-06) -----------------------------------------

/// TXT values whose canonical text needs an escape or is longer than one string: a quote, a
/// backslash, a space, text outside ASCII, bytes that are not text, 300 octets.
fn escaped_values() -> Vec<(Txt, String)> {
    let long = "z".repeat(300);
    vec![
        (txt("say \"hi\""), r#""say \"hi\"""#.to_owned()),
        (txt("back\\slash"), r#""back\\slash""#.to_owned()),
        (txt("two words"), r#""two words""#.to_owned()),
        (txt("café"), r#""caf\195\169""#.to_owned()),
        (
            txt("юникод"),
            r#""\209\142\208\189\208\184\208\186\208\190\208\180""#.to_owned(),
        ),
        (
            Txt::new(vec![0x00, 0x7f, 0xff]).unwrap(),
            r#""\000\127\255""#.to_owned(),
        ),
        (
            txt(&long),
            format!("\"{}\" \"{}\"", "z".repeat(255), "z".repeat(45)),
        ),
    ]
}

/// The regression test of the finding "OPER-1": a TXT value whose canonical text needs a
/// backslash escape (a `"`, a `\`, a byte outside printable ASCII) could not be written at
/// either level. The live API accepts canonical text with `\"`, `\\` and `\DDD` and serves the
/// bytes it denotes (observed 2026-12-06), so both levels write such a value as its canonical
/// text, read it back equal, and agree with each other about it.
#[tokio::test]
async fn selectel_v2_txt_values_that_need_an_escape_round_trip() {
    let (_, client) = setup().await;
    assert!(!client.capabilities().txt_plain_only);
    for (value, content) in escaped_values() {
        let data = value.to_data().unwrap();
        assert_eq!(data.as_str(), content);
        let set = RrSet::new(name(), RecordType::TXT, None, [data.clone()]).unwrap();

        // Value operation, then record level.
        let (mock, client) = setup().await;
        assert_eq!(
            client
                .add_txt_value(&zone(), &name(), &value, None)
                .await
                .unwrap(),
            AddOutcome::Created,
            "{content}"
        );
        assert_eq!(
            mock.control().contents(NAME, "TXT"),
            [(content.clone(), false)]
        );
        let read = client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.records(), std::slice::from_ref(&data), "{content}");
        assert_eq!(
            client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged,
            "{content}"
        );
        assert_eq!(
            client
                .add_txt_value(&zone(), &name(), &value, None)
                .await
                .unwrap(),
            AddOutcome::AlreadyPresent,
            "{content}"
        );
        assert_eq!(writes(&mock), 1, "{content}");
        // A second value joins it; the first is written back as it was listed.
        assert_eq!(add(&client, "plain").await.unwrap(), AddOutcome::Appended);
        assert_eq!(
            mock.control().contents(NAME, "TXT"),
            [(content.clone(), false), ("\"plain\"".to_owned(), false)]
        );
        assert_eq!(
            client
                .remove_txt_value(&zone(), &name(), &value)
                .await
                .unwrap(),
            RemoveOutcome::Removed,
            "{content}"
        );
        assert_eq!(mock.control().txt_values(NAME), ["plain"]);

        // Record level, then value operation.
        let (mock, client) = setup().await;
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{content}"
        );
        assert_eq!(
            mock.control().contents(NAME, "TXT"),
            [(content.clone(), false)]
        );
        let listing = client.list_rrsets(&zone()).await.unwrap();
        assert!(listing.rrsets.iter().any(|r| r.same_records(&set)));
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Matches(&set))
                .await
                .unwrap(),
            SetOutcome::Unchanged,
            "{content}"
        );
        assert_eq!(
            client
                .add_txt_value(&zone(), &name(), &value, None)
                .await
                .unwrap(),
            AddOutcome::AlreadyPresent,
            "{content}"
        );
        assert_eq!(writes(&mock), 1, "{content}");
        assert_eq!(
            client
                .remove_txt_value(&zone(), &name(), &value)
                .await
                .unwrap(),
            RemoveOutcome::RrsetDeleted,
            "{content}"
        );
        assert!(mock.control().rrset(NAME, "TXT").is_none(), "{content}");
    }
}

/// Several escaped values in one rrset, replaced under an expectation and deleted.
#[tokio::test]
async fn selectel_v2_escaped_txt_values_share_an_rrset() {
    let (mock, client) = setup().await;
    let values = escaped_values();
    let all = RrSet::new(
        dn(REC),
        RecordType::TXT,
        None,
        values.iter().map(|(value, _)| value.to_data().unwrap()),
    )
    .unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &all, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let mut stored: Vec<String> = mock
        .control()
        .contents(REC, "TXT")
        .into_iter()
        .map(|(content, _)| content)
        .collect();
    stored.sort_unstable();
    let mut expected: Vec<String> = values.iter().map(|(_, content)| content.clone()).collect();
    expected.sort_unstable();
    assert_eq!(stored, expected);
    let read = client
        .get_rrset(&zone(), &dn(REC), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert!(read.same_records(&all), "{read:?}");
    let fewer = RrSet::new(
        dn(REC),
        RecordType::TXT,
        None,
        values
            .iter()
            .skip(2)
            .map(|(value, _)| value.to_data().unwrap()),
    )
    .unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &fewer, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::TXT, Expect::Matches(&fewer))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
}

/// Content another writer stored in a spelling the API accepts and lists back as written
/// (observed 2026-12-06) but the client does not write: raw UTF-8 inside the quotes, and one
/// quoted string of 300 octets. Both read as the value the client would write with `\DDD`
/// escapes and split into strings of 255 and 45 octets: `set_rrset` of that value is
/// `Unchanged` without a write, the TXT value operations find it, and a value added next to it
/// leaves its text as it was.
#[tokio::test]
async fn selectel_v2_foreign_txt_spellings_equal_the_canonical_value() {
    let long = "a".repeat(300);
    let cases = [
        ("\"юникод\"".to_owned(), txt("юникод")),
        (format!("\"{long}\""), txt(&long)),
        ("\"caf\\195\\169\"".to_owned(), txt("café")),
        ("\"in\\\"ner\"".to_owned(), txt("in\"ner")),
    ];
    for (foreign, value) in cases {
        let (mock, client) = setup().await;
        let control = mock.control();
        control.insert_rrset("example.org", NAME, "TXT", 60, &[foreign.as_str()]);
        let data = value.to_data().unwrap();
        let read = client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.records(), std::slice::from_ref(&data), "{foreign}");
        let listing = client.list_rrsets(&zone()).await.unwrap();
        assert!(listing.rrsets.contains(&read), "{foreign}");
        let set = RrSet::new(name(), RecordType::TXT, None, [data.clone()]).unwrap();
        assert_eq!(
            client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged,
            "{foreign}"
        );
        assert_eq!(
            client
                .add_txt_value(&zone(), &name(), &value, None)
                .await
                .unwrap(),
            AddOutcome::AlreadyPresent,
            "{foreign}"
        );
        assert_eq!(writes(&mock), 0, "{foreign}");
        assert_eq!(add(&client, "plain").await.unwrap(), AddOutcome::Appended);
        assert_eq!(
            control.contents(NAME, "TXT"),
            [(foreign.clone(), false), ("\"plain\"".to_owned(), false)]
        );
        assert_eq!(
            client
                .remove_txt_value(&zone(), &name(), &value)
                .await
                .unwrap(),
            RemoveOutcome::Removed,
            "{foreign}"
        );
        assert_eq!(control.txt_values(NAME), ["plain"]);
    }
}

/// DNAME, HTTPS and SVCB are written in the spelling the live API accepted (observed
/// 2026-12-06): names with the trailing dot, parameters in key order, the `alpn` value
/// unquoted where canonical text quotes it, the `ech` value quoted where canonical text does
/// not. They read back as the canonical data that was set, a repeat is
/// `Unchanged` without a write, and they are listed and deleted like any other type.
#[tokio::test]
async fn selectel_v2_dname_https_and_svcb_round_trip() {
    let (mock, client) = setup().await;
    // Name, type, the canonical texts set, the contents the API must receive.
    let cases: &[(&str, RecordType, &[&str], &[&str])] = &[
        (
            "d.example.org",
            RecordType::DNAME,
            &["target.example.net."],
            &["target.example.net."],
        ),
        (
            "h.example.org",
            RecordType::HTTPS,
            &[
                "1 svc.example.net. alpn=\"h2,h3\" port=8443 ipv4hint=192.0.2.1",
                "2 . alpn=\"h2\"",
            ],
            &[
                "1 svc.example.net. alpn=h2,h3 port=8443 ipv4hint=192.0.2.1",
                "2 . alpn=h2",
            ],
        ),
        (
            "ha.example.org",
            RecordType::HTTPS,
            &["0 alias.example.net."],
            &["0 alias.example.net."],
        ),
        (
            "_dns.example.org",
            RecordType::SVCB,
            &["1 svc.example.net. port=443", "3 svc2.example.net."],
            &["1 svc.example.net. port=443", "3 svc2.example.net."],
        ),
        (
            "va.example.org",
            RecordType::SVCB,
            &["0 alias.example.net."],
            &["0 alias.example.net."],
        ),
        // Rows 1 to 5 were sent by the second probe and accepted; row 6 combines them with several
        // `mandatory` keys and two `ipv6hint` addresses, which were not sent (`records.rs`).
        (
            "h2.example.org",
            RecordType::HTTPS,
            &[
                "1 svc.example.net.",
                "2 . ipv6hint=2001:db8::1",
                "3 . ipv4hint=192.0.2.1,192.0.2.2",
                "4 . mandatory=alpn alpn=\"h2\"",
                "5 . alpn=\"http/1.1,h2\"",
                "6 . mandatory=alpn,port alpn=\"h2\" port=443 ipv6hint=2001:db8::1,2001:db8::2",
            ],
            &[
                "1 svc.example.net.",
                "2 . ipv6hint=2001:db8::1",
                "3 . ipv4hint=192.0.2.1,192.0.2.2",
                "4 . mandatory=alpn alpn=h2",
                "5 . alpn=http/1.1,h2",
                "6 . mandatory=alpn,port alpn=h2 port=443 ipv6hint=2001:db8::1,2001:db8::2",
            ],
        ),
        // The spelling the API stated in a refusal (`parsed as ...`), not seen accepted: the
        // mock accepts it, the live test `live_selectel_v2_assumptions` asks the API.
        (
            "h3.example.org",
            RecordType::HTTPS,
            &[
                "1 . alpn=\"h2\" no-default-alpn",
                "2 . ech=AEX+DQBBtgAgACAAAQABAAEAA3d3dwAA",
                "3 . key65000=\"abc\"",
                "4 . alpn=\"h3\" port=8443 ech=AEX+DQBBtgAgACAAAQABAAEAA3d3dwAA key65000=\"abc\"",
            ],
            &[
                "1 . alpn=h2 no-default-alpn",
                "2 . ech=\"AEX+DQBBtgAgACAAAQABAAEAA3d3dwAA\"",
                "3 . key65000=\"abc\"",
                "4 . alpn=h3 port=8443 ech=\"AEX+DQBBtgAgACAAAQABAAEAA3d3dwAA\" key65000=\"abc\"",
            ],
        ),
    ];
    for &(name, rtype, texts, contents) in cases {
        let wanted = rrset(name, rtype, Some(300), texts);
        assert_eq!(
            client
                .set_rrset(&zone(), &wanted, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{rtype} {name}"
        );
        let mut stored: Vec<String> = mock
            .control()
            .contents(name, &rtype.to_string())
            .into_iter()
            .map(|(content, _)| content)
            .collect();
        stored.sort_unstable();
        let mut expected = contents.to_vec();
        expected.sort_unstable();
        assert_eq!(stored, expected, "{rtype} {name}");
        let read = client
            .get_rrset(&zone(), &dn(name), rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, wanted, "{rtype} {name}");
        assert!(read.records().iter().all(RecordData::is_canonical));
        let before = writes(&mock);
        assert_eq!(
            client
                .set_rrset(&zone(), &wanted, Expect::Matches(&read))
                .await
                .unwrap(),
            SetOutcome::Unchanged,
            "{rtype} {name}"
        );
        assert_eq!(writes(&mock), before, "{rtype} {name}");
    }
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
    for &(name, rtype, texts, _) in cases {
        let wanted = rrset(name, rtype, Some(300), texts);
        assert!(listing.rrsets.contains(&wanted), "{rtype} {name}");
        assert_eq!(
            client
                .delete_rrset(&zone(), &dn(name), rtype, Expect::Matches(&wanted))
                .await
                .unwrap(),
            DeleteOutcome::Deleted,
            "{rtype} {name}"
        );
    }
    assert!(mock.control().rrsets().is_empty());
    let caps = client.capabilities();
    for rtype in [RecordType::DNAME, RecordType::HTTPS, RecordType::SVCB] {
        assert!(caps.can_read(rtype) && caps.can_write(rtype), "{rtype}");
    }
}

/// One answer of the mock to a request sent as plain HTTP.
struct Raw {
    status: u16,
    content_type: String,
    token: Option<String>,
    body: String,
}

impl Raw {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {}", self.body))
    }
}

/// Sends one HTTP/1.1 request to the mock, outside the client: for requests the client never
/// sends. `url` is absolute (`http://127.0.0.1:<port>/...`).
async fn raw(method: &str, url: &str, token: Option<&str>, body: Option<&str>) -> Raw {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let rest = url.strip_prefix("http://").unwrap();
    let (host, path) = rest.split_once('/').unwrap();
    let mut request = format!("{method} /{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    if let Some(token) = token {
        request.push_str(&format!("X-Auth-Token: {token}\r\n"));
    }
    if let Some(body) = body {
        request.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    request.push_str("\r\n");
    request.push_str(body.unwrap_or(""));
    let mut stream = tokio::net::TcpStream::connect(host).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.unwrap();
    let answer = String::from_utf8(answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    let header = |name: &str| {
        head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    };
    assert!(
        header("transfer-encoding").is_none(),
        "the helper reads no chunked body"
    );
    Raw {
        status: head.split(' ').nth(1).unwrap().parse().unwrap(),
        content_type: header("content-type").unwrap_or_default(),
        token: header("x-subject-token"),
        body: body.to_owned(),
    }
}

/// A token of the standard seed's user, obtained from the mock's identity service.
async fn raw_token(mock: &SelectelV2Mock) -> String {
    let body = serde_json::json!({"auth": {
        "identity": {"methods": ["password"], "password": {"user": {
            "name": "zw-test-user",
            "domain": {"name": "123456"},
            "password": PASSWORD
        }}},
        "scope": {"project": {"id": "project-a"}}
    }})
    .to_string();
    let url = format!("{}/auth/tokens", mock.auth_url());
    let answer = raw("POST", &url, None, Some(&body)).await;
    assert_eq!(answer.status, 201, "{}", answer.body);
    answer.token.unwrap()
}

/// The mock answers by default as the live API was observed to on 2026-12-06: the same
/// requests as the probe of that day (with `example.org` for the zone), the same statuses,
/// error codes and descriptions, and the same contents in the listing afterwards.
#[tokio::test]
async fn selectel_v2_mock_answers_as_the_api_was_observed_to() {
    let mock = SelectelV2Mock::start(Seed::standard()).await;
    let control = mock.control();
    let token = raw_token(&mock).await;
    let zone_id = control.zone_id("example.org");
    let rrsets = format!("{}/zones/{zone_id}/rrset", mock.base_url());
    let create = |name: &str, rtype: &str, contents: &[&str]| {
        let records: Vec<serde_json::Value> = contents
            .iter()
            .map(|content| serde_json::json!({"content": content, "disabled": false}))
            .collect();
        let body = serde_json::json!({
            "name": format!("{name}.p.example.org."),
            "type": rtype,
            "ttl": 60,
            "records": records
        })
        .to_string();
        let (rrsets, token) = (rrsets.clone(), token.clone());
        async move { raw("POST", &rrsets, Some(&token), Some(&body)).await }
    };
    let long = "a".repeat(300);
    let long_one = format!("\"{long}\"");
    let long_split = format!("\"{}\" \"{}\"", "a".repeat(255), "a".repeat(45));

    // Accepted: 200 with the rrset, the content as sent.
    let accepted: &[(&str, &str, &[&str])] = &[
        ("t-quoted", "TXT", &["\"hello\""]),
        ("t-two", "TXT", &["\"a\" \"b\""]),
        ("t-inner-quote", "TXT", &["\"in\\\"ner\""]),
        ("t-backslash", "TXT", &["\"back\\\\slash\""]),
        ("t-decimal", "TXT", &["\"caf\\195\\169\""]),
        ("t-utf8", "TXT", &["\"юникод\""]),
        ("t-semicolon", "TXT", &["\"v=DKIM1; k=rsa; p=abc\""]),
        ("t-long-one", "TXT", &[long_one.as_str()]),
        ("t-long-split", "TXT", &[long_split.as_str()]),
        ("t-values", "TXT", &["\"one\"", "\"two\""]),
        ("c-dot", "CNAME", &["target.example.net."]),
        ("m-dot", "MX", &["10 mx.example.net."]),
        ("s-dot", "SRV", &["10 20 5060 sip.example.net."]),
        ("d", "DNAME", &["target.example.net."]),
        (
            "h2",
            "HTTPS",
            &["1 svc.example.net. alpn=h2,h3 port=8443 ipv4hint=192.0.2.1"],
        ),
        ("v", "SVCB", &["1 svc.example.net. port=443"]),
        ("v0", "SVCB", &["0 alias.example.net."]),
        ("caa", "CAA", &["0 issue \"letsencrypt.org\""]),
    ];
    for &(name, rtype, contents) in accepted {
        let answer = create(name, rtype, contents).await;
        assert_eq!(answer.status, 200, "{name}: {}", answer.body);
        let json = answer.json();
        assert_eq!(json["type"], rtype, "{name}");
        assert_eq!(json["ttl"], 60, "{name}");
        let listed: Vec<&str> = json["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|record| record["content"].as_str().unwrap())
            .collect();
        assert_eq!(listed, contents, "{name}");
        let fqdn = format!("{name}.p.example.org");
        let stored: Vec<String> = control
            .contents(&fqdn, rtype)
            .into_iter()
            .map(|(content, _)| content)
            .collect();
        assert_eq!(stored, contents, "{name}: listed as written");
    }

    // Refused: the status, the code and the description observed; nothing written.
    let refused: &[(&str, &str, &[&str], u16, &str)] = &[
        (
            "t-bare",
            "TXT",
            &["hello"],
            422,
            "Not in expected format (parsed as '\"hello\"')",
        ),
        (
            "t-bare-space",
            "TXT",
            &["two words"],
            422,
            "Data field in DNS should start with quote (\") at position 0 of 'two words'",
        ),
        (
            "t-utf8-bare",
            "TXT",
            &["юникод"],
            422,
            "Data field in DNS should start with quote (\") at position 0 of 'юникод'",
        ),
        (
            "t-dup",
            "TXT",
            &["\"same\"", "\"same\""],
            422,
            "Duplicate record in RRset t-dup.p.example.org. IN TXT with content \"\"same\"\"",
        ),
        (
            "c-nodot",
            "CNAME",
            &["target.example.net"],
            422,
            "Not in expected format (parsed as 'target.example.net.')",
        ),
        (
            "c-rel",
            "CNAME",
            &["www"],
            422,
            "Not in expected format (parsed as 'www.')",
        ),
        (
            "m-nodot",
            "MX",
            &["10 mx.example.net"],
            422,
            "Not in expected format (parsed as '10 mx.example.net.')",
        ),
        (
            "h",
            "HTTPS",
            &["1 . alpn=\"h2\""],
            422,
            "Not in expected format (parsed as '1 . alpn=h2')",
        ),
        (
            "e-a",
            "A",
            &["not-an-address"],
            422,
            "while parsing IP address, expected digits at position 0 in 'not-an-address'",
        ),
        (
            "tl",
            "TLSA",
            &["3 1 1 0000000000000000000000000000000000000000000000000000000000000000"],
            400,
            "Input should be 'A', 'AAAA', 'ALIAS', 'CAA', 'CNAME', 'DNAME', 'HTTPS', 'MX', 'NS', \
             'SOA', 'SRV', 'SVCB', 'SSHFP' or 'TXT'",
        ),
    ];
    for &(name, rtype, contents, status, description) in refused {
        let answer = create(name, rtype, contents).await;
        assert_eq!(answer.status, status, "{name}: {}", answer.body);
        let json = answer.json();
        assert_eq!(json["error"], "bad_request", "{name}");
        assert_eq!(json["description"], description, "{name}");
        assert_eq!(
            json.get("location").and_then(|l| l.as_str()),
            (status == 400).then_some("body.type"),
            "{name}"
        );
        assert!(
            control
                .rrset(&format!("{name}.p.example.org"), rtype)
                .is_none(),
            "{name}"
        );
    }

    // A create of an rrset that exists.
    let answer = create("t-quoted", "TXT", &["\"again\""]).await;
    assert_eq!(answer.status, 409, "{}", answer.body);
    assert_eq!(
        answer.json(),
        serde_json::json!({
            "error": "this_rrset_is_already_exists",
            "description": "this rrset is already exists"
        })
    );
    assert_eq!(
        control.txt_values("t-quoted.p.example.org"),
        ["hello"],
        "the rrset that existed is untouched"
    );

    // An update and a delete of an rrset that does not exist; a listing of a zone that does not.
    let missing = "00000000-0000-4000-8000-00000000ffff";
    let not_found = serde_json::json!({
        "error": "rrset_not_found",
        "description": "rrset not found"
    });
    let update = r#"{"ttl":60,"records":[{"content":"\"x\"","disabled":false}]}"#;
    let url = format!("{rrsets}/{missing}");
    let answer = raw("PATCH", &url, Some(&token), Some(update)).await;
    assert_eq!((answer.status, answer.json()), (404, not_found.clone()));
    let answer = raw("DELETE", &url, Some(&token), None).await;
    assert_eq!((answer.status, answer.json()), (404, not_found));
    let url = format!("{}/zones/{missing}/rrset?limit=1&offset=0", mock.base_url());
    let answer = raw("GET", &url, Some(&token), None).await;
    assert_eq!(answer.status, 404);
    assert_eq!(
        answer.json(),
        serde_json::json!({"error": "zone_not_found", "description": "zone not found"})
    );

    // An invalid token: the HTML page of the front server.
    let url = format!("{}/zones?limit=1&offset=0", mock.base_url());
    let answer = raw("GET", &url, Some("not-a-token"), None).await;
    assert_eq!(answer.status, 401);
    assert!(
        answer.content_type.starts_with("text/html"),
        "{}",
        answer.content_type
    );
    assert_eq!(answer.body, zonewright_mock::selectel_v2::UNAUTHORIZED_PAGE);

    // An update with one long string, and one with equal contents (item 44).
    let values = control.rrset("t-values.p.example.org", "TXT").unwrap();
    let url = format!("{rrsets}/{}", values.id);
    let body = serde_json::json!({
        "ttl": 60,
        "records": [{"content": long_one, "disabled": false}]
    })
    .to_string();
    let answer = raw("PATCH", &url, Some(&token), Some(&body)).await;
    assert_eq!((answer.status, answer.body.as_str()), (204, ""));
    let body = r#"{"ttl":60,"records":[{"content":"\"same\"","disabled":false},{"content":"\"same\"","disabled":false}]}"#;
    let answer = raw("PATCH", &url, Some(&token), Some(body)).await;
    assert_eq!(answer.status, 422, "{}", answer.body);
    assert_eq!(
        answer.json(),
        serde_json::json!({
            "error": "bad_request",
            "description":
                "Duplicate record in RRset t-values.p.example.org. IN TXT with content \"\"same\"\""
        })
    );
    assert_eq!(
        control.contents("t-values.p.example.org", "TXT"),
        [(long_one.clone(), false)],
        "the refused update wrote nothing"
    );
}

/// Each refusal the live API gave on 2026-12-06, as the client classifies it: the error kind,
/// the HTTP status, and the text made of the API's code and description.
#[tokio::test]
async fn selectel_v2_observed_refusals_are_classified() {
    // Method and path of the fault, the status and body observed, the kind and the text.
    let unknown_type = "Input should be 'A', 'AAAA', 'ALIAS', 'CAA', 'CNAME', 'DNAME', 'HTTPS', \
                        'MX', 'NS', 'SOA', 'SRV', 'SVCB', 'SSHFP' or 'TXT'";
    let unknown_type_body = serde_json::json!({
        "error": "bad_request",
        "description": unknown_type,
        "location": "body.type"
    })
    .to_string();
    let cases: Vec<(&str, &str, u16, String, ErrorKind, String)> = vec![
        (
            "POST",
            RRSETS,
            422,
            r#"{"error":"bad_request","description":"Not in expected format (parsed as 'www.')"}"#
                .to_owned(),
            ErrorKind::Rejected,
            "bad_request: Not in expected format (parsed as 'www.')".to_owned(),
        ),
        (
            "POST",
            RRSETS,
            422,
            r#"{"error":"bad_request","description":"Duplicate record in RRset rec.example.org. IN A with content \"192.0.2.1\""}"#
                .to_owned(),
            ErrorKind::Rejected,
            "bad_request: Duplicate record in RRset rec.example.org. IN A with content \
             \"192.0.2.1\""
                .to_owned(),
        ),
        (
            "POST",
            RRSETS,
            400,
            unknown_type_body,
            ErrorKind::Rejected,
            format!("bad_request: {unknown_type}"),
        ),
        (
            "POST",
            RRSETS,
            409,
            r#"{"error":"this_rrset_is_already_exists","description":"this rrset is already exists"}"#
                .to_owned(),
            ErrorKind::Rejected,
            "this_rrset_is_already_exists: this rrset is already exists".to_owned(),
        ),
    ];
    let set = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    for (method, path, status, body, kind, text) in cases {
        let (mock, client) = setup().await;
        mock.faults()
            .push(Fault::on(method, path).respond(status, body.clone()));
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{body}: {e:?}");
        assert!(!e.maybe_applied(), "{body}");
        match &e {
            Error::Rejected {
                status: stated,
                detail,
                ..
            } => {
                assert_eq!(*stated, Some(status), "{body}");
                assert_eq!(detail.as_str(), text, "{body}");
            }
            other => panic!("{other:?}"),
        }
        // The refused create is followed by a read (no rrset there: the refusal stands).
        assert_eq!(mock.log().count(Some("POST"), RRSETS), 1, "{body}");
        assert!(mock.control().rrsets().is_empty(), "{body}");
    }

    // An update and a delete answered `404` `rrset_not_found`: the rrset changed after the
    // read, nothing was written, and the repeat starts with a new read.
    let not_found = r#"{"error":"rrset_not_found","description":"rrset not found"}"#;
    let (mock, client) = setup().await;
    mock.control()
        .insert_rrset("example.org", REC, "A", 600, &["192.0.2.9"]);
    mock.faults()
        .push(Fault::on("PATCH", RRSET).respond(404, not_found));
    let e = client
        .set_rrset(&zone(), &set, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    mock.faults()
        .push(Fault::on("DELETE", RRSET).respond(404, not_found));
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(
        e.kind(),
        ErrorKind::Conflict,
        "the rrset is still there: {e:?}"
    );

    // A listing answered `404` `zone_not_found` for a zone ID the client had cached: the zone
    // is looked up again; when it is gone, the answer is `ZoneNotFound`.
    let (mock, client) = setup().await;
    client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
    mock.faults()
        .push(Fault::on("GET", RRSETS).times(2).respond(
            404,
            r#"{"error":"zone_not_found","description":"zone not found"}"#,
        ));
    let e = client
        .get_rrset(&zone(), &dn(REC), RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");
}

/// A `401` of the DNS API is the HTML page of its front server (observed 2026-12-06). The
/// cached token is discarded and the request repeated once with a new one; a `401` for the new
/// token is `Auth`, whose text is the page's title and none of its markup. The next operation
/// obtains a token again.
#[tokio::test]
async fn selectel_v2_html_401_renews_the_token_then_is_auth() {
    let page = zonewright_mock::selectel_v2::UNAUTHORIZED_PAGE;
    let (mock, client) = setup().await;
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.control().tokens_issued(), 1);

    // Once: the token is renewed and the operation succeeds.
    mock.faults().push(
        Fault::on("GET", RRSETS)
            .header("content-type", "text/html")
            .respond(401, page),
    );
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    assert_eq!(mock.control().tokens_issued(), 2);

    // For the cached token and for the new one: `Auth`.
    mock.faults().push(
        Fault::on("GET", RRSETS)
            .times(2)
            .header("content-type", "text/html")
            .respond(401, page),
    );
    let before = writes(&mock);
    let e = add(&client, "CCC").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    match &e {
        Error::Auth { detail, .. } => assert_eq!(detail.as_str(), "401 Authorization Required"),
        other => panic!("{other:?}"),
    }
    let shown = format!("{e} {e:?}");
    assert!(!shown.contains('<') && !shown.contains("nginx"), "{shown}");
    assert_eq!(mock.control().tokens_issued(), 3);
    assert_eq!(writes(&mock), before);
    // The rejected token is not kept: the next operation asks for another.
    assert_eq!(add(&client, "CCC").await.unwrap(), AddOutcome::Appended);
    assert_eq!(mock.control().tokens_issued(), 4);

    // The mock's own 401 for a revoked token is the same page.
    mock.control().revoke_tokens();
    assert_eq!(add(&client, "DDD").await.unwrap(), AddOutcome::Appended);
    assert_eq!(mock.control().tokens_issued(), 5);
}

/// The API refuses two equal contents in one write (observed 2026-12-06). The client never
/// asks for one: a set it is given holds each value once, and a value another writer stored in
/// a different spelling is kept, not added again. Should a listing ever hold one content twice
/// (seeded here through the mock's control interface; the API was not seen to store that), a
/// write that keeps both is refused by the API and is `Rejected`, with nothing written.
#[tokio::test]
async fn selectel_v2_equal_contents_are_never_sent() {
    let (mock, client) = setup().await;
    let control = mock.control();
    // The same value in two spellings is one value: nothing is written, nothing is added.
    let long = "a".repeat(300);
    let single = format!("\"{long}\"");
    control.insert_rrset("example.org", NAME, "TXT", 60, &[single.as_str()]);
    assert_eq!(
        add(&client, &long).await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    let both = RrSet::new(
        name(),
        RecordType::TXT,
        None,
        [
            txt(&long).to_data().unwrap(),
            txt("other").to_data().unwrap(),
        ],
    )
    .unwrap();
    assert_eq!(
        client.set_rrset(&zone(), &both, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        control.contents(NAME, "TXT"),
        [(single.clone(), false), ("\"other\"".to_owned(), false)],
        "the foreign spelling is kept and the value is not written a second time"
    );

    let twice = "_twice.example.org";
    control.insert_rrset("example.org", twice, "TXT", 60, &["\"same\"", "\"same\""]);
    let before = writes(&mock);
    let e = client
        .add_txt_value(&zone(), &dn(twice), &txt("new"), None)
        .await
        .unwrap_err();
    match &e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(*status, Some(422));
            assert_eq!(
                detail.as_str(),
                "bad_request: Duplicate record in RRset _twice.example.org. IN TXT with content \
                 \"\"same\"\""
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(writes(&mock), before + 1);
    assert_eq!(
        control.contents(twice, "TXT"),
        [
            ("\"same\"".to_owned(), false),
            ("\"same\"".to_owned(), false)
        ]
    );
}

/// A listing in several pages whose pages do not agree is not returned. The live API was seen
/// to repeat an rrset at a page boundary and to leave another out, with the true `count` on
/// every page (observed 2026-12-06 with pages of 2; the mock reproduces it on request). The
/// client reads the whole listing again, three times in all, and then answers `Protocol`: it
/// never returns a listing with an rrset missing.
#[tokio::test]
async fn selectel_v2_pages_that_disagree_are_read_again_then_protocol() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for i in 0..1001 {
        control.insert_rrset(
            "example.org",
            &format!("h{i}.example.org"),
            "A",
            60,
            &["192.0.2.1"],
        );
    }
    // One listing with the defect: the second attempt is sound and complete.
    control.repeat_at_page_boundaries(1);
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets.len(), 1001);
    assert!(
        listing
            .rrsets
            .iter()
            .any(|set| set.name() == &dn("h1000.example.org")),
        "the rrset the first attempt left out"
    );
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 4);

    // Two attempts with the defect, the third sound.
    mock.log().clear();
    control.repeat_at_page_boundaries(2);
    assert_eq!(
        client.list_rrsets(&zone()).await.unwrap().rrsets.len(),
        1001
    );
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 6);

    // Every attempt with the defect: an error after three attempts, not a short listing.
    mock.log().clear();
    control.repeat_at_page_boundaries(u32::MAX);
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(!e.maybe_applied());
    assert!(e.to_string().contains("repeated or missed"), "{e}");
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 6);

    // A listing of one page is taken as it is: no second request, whatever the switch says.
    let (mock, client) = setup().await;
    mock.control().repeat_at_page_boundaries(u32::MAX);
    mock.control()
        .insert_rrset("example.org", REC, "A", 60, &["192.0.2.1"]);
    assert_eq!(client.list_rrsets(&zone()).await.unwrap().rrsets.len(), 1);
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 1);
}

/// The same check guards the two other listings the client pages: the rrsets under a name
/// filter, which the read before every write uses, and the zones. A read that cannot be
/// trusted is an error, and the write it was for sends nothing.
#[tokio::test]
async fn selectel_v2_filtered_listings_and_zones_get_the_page_check() {
    // The name filter matches substrings in the mock, so 1001 names that end in the name
    // asked for make the filtered listing two pages long.
    let (mock, client) = setup().await;
    let control = mock.control();
    for i in 0..1001 {
        control.insert_rrset(
            "example.org",
            &format!("n{i}.{REC}"),
            "A",
            60,
            &["192.0.2.1"],
        );
    }
    control.insert_rrset("example.org", REC, "A", 60, &["192.0.2.7"]);
    control.repeat_at_page_boundaries(1);
    let read = client
        .get_rrset(&zone(), &dn(REC), RecordType::A)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records(), [rd(RecordType::A, "192.0.2.7")]);
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 4);
    control.repeat_at_page_boundaries(u32::MAX);
    let set = rrset(REC, RecordType::A, None, &["192.0.2.8"]);
    let e = client
        .set_rrset(&zone(), &set, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(!e.maybe_applied());
    assert_eq!(writes(&mock), 0);
    assert_eq!(
        control.contents(REC, "A"),
        [("192.0.2.7".to_owned(), false)]
    );

    // Zones: the listing of all zones, and the lookup of one zone by name.
    let mut seed = Seed::standard();
    seed.zones.extend((0..1100).map(|i| SeedZone {
        name: format!("z{i}.example.org."),
        project_id: "project-a".into(),
    }));
    let (mock, client) = setup_with(seed).await;
    mock.control().repeat_at_page_boundaries(1);
    assert_eq!(client.list_zones().await.unwrap().len(), 1101);
    assert_eq!(mock.log().count(Some("GET"), ZONES), 4);
    mock.control().repeat_at_page_boundaries(u32::MAX);
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    // A fresh client has no zone identifier cached and must look the zone up.
    let client = client_with(&mock, PASSWORD, &context());
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
    mock.control().repeat_at_page_boundaries(0);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

/// CAA values are written as their canonical text, also with an escape inside the quotes: the
/// live API accepted `0 issue "ca.example.net; account=\"x\""`, listed it as sent and served it
/// (observed 2026-12-06).
#[tokio::test]
async fn selectel_v2_caa_values_that_need_an_escape_round_trip() {
    let (mock, client) = setup().await;
    let texts = [
        "0 issue \"ca.example.net; account=\\\"x\\\"\"",
        "0 issue \"ca.example.net; policy=ev\"",
        "128 issuewild \";\"",
        "0 iodef \"mailto:back\\\\slash@example.org\"",
    ];
    let wanted = rrset(REC, RecordType::CAA, None, &texts);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let mut stored: Vec<String> = mock
        .control()
        .contents(REC, "CAA")
        .into_iter()
        .map(|(content, _)| content)
        .collect();
    stored.sort_unstable();
    let mut expected = texts.to_vec();
    expected.sort_unstable();
    assert_eq!(stored, expected);
    let read = client
        .get_rrset(&zone(), &dn(REC), RecordType::CAA)
        .await
        .unwrap()
        .unwrap();
    assert!(read.same_records(&wanted), "{read:?}");
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), 1);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::CAA, Expect::Matches(&read))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
}

/// The API compares the text of contents, not their value: it accepted one rrset with the two
/// records `"ab"` and `"a" "b"` and serves both (observed 2026-12-06). Such an rrset reads as
/// the value once, at both levels and in the listing of the zone; a write that keeps the value
/// writes both records back as they were, and a removal or a replacement takes both.
#[tokio::test]
async fn selectel_v2_one_value_stored_in_two_spellings() {
    let spellings = ["\"ab\"", "\"a\" \"b\""];
    let value = rd(RecordType::TXT, "\"ab\"");
    let seeded = || async {
        let (mock, client) = setup().await;
        mock.control()
            .insert_rrset("example.org", NAME, "TXT", 60, &spellings);
        (mock, client)
    };

    let (mock, client) = seeded().await;
    let control = mock.control();
    let read = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records(), std::slice::from_ref(&value));
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
    assert_eq!(listing.rrsets, std::slice::from_ref(&read));
    // The value is there: nothing to write, for either level.
    assert_eq!(
        client
            .set_rrset(&zone(), &read, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(
        add(&client, "ab").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(writes(&mock), 0);
    // Another value joins: both records of the first are written back as read.
    assert_eq!(add(&client, "other").await.unwrap(), AddOutcome::Appended);
    assert_eq!(
        control.contents(NAME, "TXT"),
        [
            (spellings[0].to_owned(), false),
            (spellings[1].to_owned(), false),
            ("\"other\"".to_owned(), false)
        ]
    );
    // The removal of the value takes both records and leaves the other value.
    assert_eq!(remove(&client, "ab").await.unwrap(), RemoveOutcome::Removed);
    assert_eq!(control.txt_values(NAME), ["other"]);

    // Removed as the only value: the rrset goes.
    let (mock, client) = seeded().await;
    assert_eq!(
        remove(&client, "ab").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().rrset(NAME, "TXT").is_none());

    // Replaced at record level: both records go, under an expectation that names the value.
    let (mock, client) = seeded().await;
    let held = RrSet::new(name(), RecordType::TXT, None, [value.clone()]).unwrap();
    let other = RrSet::new(
        name(),
        RecordType::TXT,
        None,
        [rd(RecordType::TXT, "\"c\"")],
    )
    .unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &other, Expect::Matches(&held))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        mock.control().contents(NAME, "TXT"),
        [("\"c\"".to_owned(), false)]
    );

    // Deleted at record level.
    let (mock, client) = seeded().await;
    assert_eq!(
        client
            .delete_rrset(&zone(), &name(), RecordType::TXT, Expect::Matches(&held))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(mock.control().rrset(NAME, "TXT").is_none());
}

/// The live API takes TTLs below the documented minimum of 60 (59 by an update on 2026-12-06,
/// 5 to 58 by creates on 2026-12-08): such an rrset is read as stated, a write that asks for
/// no TTL keeps it, and the client writes one itself down to 5.
#[tokio::test]
async fn selectel_v2_a_ttl_below_the_documented_minimum_is_read_and_kept() {
    let (mock, client) = setup().await;
    mock.control()
        .insert_rrset("example.org", REC, "A", 59, &["192.0.2.1"]);
    let read = client
        .get_rrset(&zone(), &dn(REC), RecordType::A)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.ttl(), Some(RrsetTtl::from_secs(59).unwrap()));
    let wider = rrset(REC, RecordType::A, None, &["192.0.2.1", "192.0.2.2"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wider, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(mock.control().rrset(REC, "A").unwrap().ttl, 59);
    // Below 5, the bound the API states, nothing is sent.
    let low = rrset(REC, RecordType::A, Some(4), &["192.0.2.1"]);
    let e = client
        .set_rrset(&zone(), &low, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
}

/// The mock answers the requests of the second probe of 2026-12-06 as the live API did: the
/// bounds of `limit`, an offset past the end, the filter requests, the HTTPS forms, the TXT and
/// CAA edge forms, equal A records, an upper-case owner name, and the bounds of an update.
#[tokio::test]
async fn selectel_v2_mock_answers_as_the_second_probe_observed() {
    let mock = SelectelV2Mock::start(Seed::standard()).await;
    let control = mock.control();
    let token = raw_token(&mock).await;
    let zone_id = control.zone_id("example.org");
    let rrsets = format!("{}/zones/{zone_id}/rrset", mock.base_url());
    let create = |name: &str, rtype: &str, contents: &[&str]| {
        let records: Vec<serde_json::Value> = contents
            .iter()
            .map(|content| serde_json::json!({"content": content, "disabled": false}))
            .collect();
        let body = serde_json::json!({
            "name": format!("{name}.p.example.org."),
            "type": rtype,
            "ttl": 60,
            "records": records
        })
        .to_string();
        let (rrsets, token) = (rrsets.clone(), token.clone());
        async move { raw("POST", &rrsets, Some(&token), Some(&body)).await }
    };
    let get = |query: &str| {
        let (url, token) = (format!("{rrsets}?{query}"), token.clone());
        async move { raw("GET", &url, Some(&token), None).await }
    };
    let bad = |description: &str, location: &str| {
        serde_json::json!({
            "error": "bad_request", "description": description, "location": location
        })
    };

    // Paging: five rrsets in pages of two, the bounds of `limit`, an offset past the end.
    for i in 1..=5 {
        let address = format!("192.0.2.{i}");
        let answer = create(&format!("p{i}"), "A", &[address.as_str()]).await;
        assert_eq!(answer.status, 200, "{}", answer.body);
    }
    let mut ids = Vec::new();
    for (offset, next, items) in [(0, 2, 2), (2, 4, 2), (4, 0, 1)] {
        let page = get(&format!("limit=2&offset={offset}")).await.json();
        assert_eq!(page["count"], 5, "offset {offset}");
        assert_eq!(page["next_offset"], next, "offset {offset}");
        let result = page["result"].as_array().unwrap();
        assert_eq!(result.len(), items, "offset {offset}");
        ids.extend(result.iter().map(|r| r["id"].as_str().unwrap().to_owned()));
    }
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(
        ids.len(),
        5,
        "a stable order unless the test asks otherwise"
    );
    // On request, the repeat and the gap the live API showed at a page boundary.
    control.repeat_at_page_boundaries(1);
    let first = get("limit=2&offset=0").await.json();
    let second = get("limit=2&offset=2").await.json();
    assert_eq!(first["result"][1]["id"], second["result"][0]["id"]);
    assert_eq!(
        (&first["count"], &second["count"]),
        (&serde_json::json!(5), &serde_json::json!(5))
    );
    let past = get("limit=2&offset=100000").await;
    assert_eq!(past.status, 200);
    assert_eq!(
        past.json(),
        serde_json::json!({"count": 5, "next_offset": 0, "result": []})
    );
    let answer = get("limit=1001&offset=0").await;
    assert_eq!(answer.status, 400);
    assert_eq!(
        answer.json(),
        bad("Input should be less than or equal to 1000", "query.limit")
    );
    let answer = get("limit=0&offset=0").await;
    assert_eq!(answer.status, 400);
    assert_eq!(
        answer.json(),
        bad("Input should be greater than or equal to 1", "query.limit")
    );

    // The filter requests.
    let page = get("name=p1.p.example.org.&rrset_types=A&limit=1000&offset=0")
        .await
        .json();
    assert_eq!(page["count"], 1);
    assert_eq!(page["result"][0]["name"], "p1.p.example.org.");
    let page = get("name=p1.p.example.org.&rrset_types=TXT&limit=1000&offset=0")
        .await
        .json();
    assert_eq!(
        page,
        serde_json::json!({"count": 0, "next_offset": 0, "result": []})
    );
    let page = get("name=p.p.example.org.&limit=1000&offset=0")
        .await
        .json();
    assert_eq!(page["count"], 0);

    // Accepted, listed as sent.
    let ech = "AEX+DQBBtgAgACAAAQABAAEAA3d3dwAA";
    let accepted: &[(&str, &str, &[&str])] = &[
        ("h-none", "HTTPS", &["1 svc.example.net."]),
        ("h-dot", "HTTPS", &["1 . alpn=h2"]),
        ("h-v6", "HTTPS", &["1 . ipv6hint=2001:db8::1"]),
        ("h-v4two", "HTTPS", &["1 . ipv4hint=192.0.2.1,192.0.2.2"]),
        ("h-mand", "HTTPS", &["1 . mandatory=alpn alpn=h2"]),
        ("h-http11", "HTTPS", &["1 . alpn=http/1.1,h2"]),
        ("h-alias", "HTTPS", &["0 alias.example.net."]),
        (
            "caa-esc",
            "CAA",
            &["0 issue \"ca.example.net; account=\\\"x\\\"\""],
        ),
        (
            "caa-semi",
            "CAA",
            &["0 issue \"ca.example.net; policy=ev\""],
        ),
        ("caa-wild", "CAA", &["128 issuewild \";\""]),
        ("t-empty", "TXT", &["\"\""]),
        ("t-sameval", "TXT", &["\"ab\"", "\"a\" \"b\""]),
        (
            "sshfp",
            "SSHFP",
            &["4 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
        ),
        ("alias", "ALIAS", &["target.example.net."]),
    ];
    for &(name, rtype, contents) in accepted {
        let answer = create(name, rtype, contents).await;
        assert_eq!(answer.status, 200, "{name}: {}", answer.body);
        let stored: Vec<String> = control
            .contents(&format!("{name}.p.example.org"), rtype)
            .into_iter()
            .map(|(content, _)| content)
            .collect();
        assert_eq!(stored, contents, "{name}");
    }
    let answer = create("UP-Case", "A", &["192.0.2.10"]).await;
    assert_eq!(answer.status, 200, "{}", answer.body);
    assert_eq!(answer.json()["name"], "up-case.p.example.org.");

    // Refused with 422 and the API's own spelling, or the duplicate text.
    let refused: &[(&str, &str, &[&str], String)] = &[
        (
            "h-nodef",
            "HTTPS",
            &["1 . no-default-alpn alpn=h2"],
            "Not in expected format (parsed as '1 . alpn=h2 no-default-alpn')".to_owned(),
        ),
        (
            "h-ech",
            "HTTPS",
            &["1 . ech=AEX+DQBBtgAgACAAAQABAAEAA3d3dwAA"],
            format!("Not in expected format (parsed as '1 . ech=\"{ech}\"')"),
        ),
        (
            "h-key",
            "HTTPS",
            &["1 . key65000=abc"],
            "Not in expected format (parsed as '1 . key65000=\"abc\"')".to_owned(),
        ),
        (
            "h-order",
            "HTTPS",
            &["1 . port=443 alpn=h2"],
            "Not in expected format (parsed as '1 . alpn=h2 port=443')".to_owned(),
        ),
        (
            "t-glued",
            "TXT",
            &["\"a\"\"b\""],
            "Not in expected format (parsed as '\"a\" \"b\"')".to_owned(),
        ),
        (
            "a-dup",
            "A",
            &["192.0.2.9", "192.0.2.9"],
            "Duplicate record in RRset a-dup.p.example.org. IN A with content \"192.0.2.9\""
                .to_owned(),
        ),
        (
            "ns-nodot",
            "NS",
            &["ns.example.net"],
            "Not in expected format (parsed as 'ns.example.net.')".to_owned(),
        ),
        (
            "srv-nodot",
            "SRV",
            &["10 20 5060 sip.example.net"],
            "Not in expected format (parsed as '10 20 5060 sip.example.net.')".to_owned(),
        ),
        (
            "dn-nodot",
            "DNAME",
            &["target.example.net"],
            "Not in expected format (parsed as 'target.example.net.')".to_owned(),
        ),
    ];
    for (name, rtype, contents, description) in refused {
        let answer = create(name, rtype, contents).await;
        assert_eq!(answer.status, 422, "{name}: {}", answer.body);
        assert_eq!(
            answer.json(),
            serde_json::json!({"error": "bad_request", "description": description}),
            "{name}"
        );
        assert!(
            control
                .rrset(&format!("{name}.p.example.org"), rtype)
                .is_none(),
            "{name}"
        );
    }

    // Updates: a write-back, a disabled record, TTL 59, TTL 604801, no records.
    let p1 = control.rrset("p1.p.example.org", "A").unwrap();
    let url = format!("{rrsets}/{}", p1.id);
    let patch = |body: &'static str| {
        let (url, token) = (url.clone(), token.clone());
        async move { raw("PATCH", &url, Some(&token), Some(body)).await }
    };
    for body in [
        r#"{"ttl":120,"records":[{"content":"192.0.2.1","disabled":false}]}"#,
        r#"{"ttl":120,"records":[{"content":"192.0.2.1","disabled":true}]}"#,
        r#"{"ttl":59,"records":[{"content":"192.0.2.1","disabled":false}]}"#,
    ] {
        let answer = patch(body).await;
        assert_eq!((answer.status, answer.body.as_str()), (204, ""), "{body}");
    }
    assert_eq!(control.rrset("p1.p.example.org", "A").unwrap().ttl, 59);
    let answer =
        patch(r#"{"ttl":604801,"records":[{"content":"192.0.2.1","disabled":false}]}"#).await;
    assert_eq!(answer.status, 400);
    assert_eq!(
        answer.json(),
        bad("Input should be less than or equal to 604800", "body.ttl")
    );
    let answer = patch(r#"{"ttl":120,"records":[]}"#).await;
    assert_eq!(answer.status, 400);
    assert_eq!(
        answer.json(),
        bad(
            "List should have at least 1 item after validation, not 0",
            "body.records"
        )
    );
    assert_eq!(control.rrset("p1.p.example.org", "A").unwrap().ttl, 59);
}
/// The bounds of `ttl` in a create, as the probe of plain requests of 2026-12-07 met them at the
/// live API: none is `Field required`, 0 and 1 are below the stated bound of 5, 604801 above
/// the largest; 59, 60 and 604800 are stored as sent.
#[tokio::test]
async fn selectel_v2_mock_answers_ttl_bounds_as_observed() {
    let mock = SelectelV2Mock::start(Seed::standard()).await;
    let control = mock.control();
    let token = raw_token(&mock).await;
    let zone_id = control.zone_id("example.org");
    let rrsets = format!("{}/zones/{zone_id}/rrset", mock.base_url());
    let bad = |description: &str| {
        serde_json::json!({
            "error": "bad_request", "description": description, "location": "body.ttl"
        })
    };
    for (label, ttl, refusal) in [
        ("ttl-none", None, Some("Field required")),
        (
            "ttl-0",
            Some(0),
            Some("Input should be greater than or equal to 5"),
        ),
        (
            "ttl-1",
            Some(1),
            Some("Input should be greater than or equal to 5"),
        ),
        ("ttl-59", Some(59), None),
        ("ttl-60", Some(60), None),
        ("ttl-604800", Some(604_800), None),
        (
            "ttl-604801",
            Some(604_801),
            Some("Input should be less than or equal to 604800"),
        ),
    ] {
        let mut body = serde_json::json!({
            "name": format!("{label}.p.example.org."),
            "type": "A",
            "records": [{"content": "192.0.2.60", "disabled": false}]
        });
        if let Some(ttl) = ttl {
            body["ttl"] = serde_json::json!(ttl);
        }
        let answer = raw("POST", &rrsets, Some(&token), Some(&body.to_string())).await;
        let stored = control.rrset(&format!("{label}.p.example.org"), "A");
        match refusal {
            Some(description) => {
                assert_eq!(answer.status, 400, "{label}: {}", answer.body);
                assert_eq!(answer.json(), bad(description), "{label}");
                assert!(stored.is_none(), "{label}");
            }
            None => {
                assert_eq!(answer.status, 200, "{label}: {}", answer.body);
                assert_eq!(stored.unwrap().ttl, ttl.unwrap(), "{label}");
            }
        }
    }
}

/// Names inside values keep the case another writer sent them in, as the live API was seen to
/// keep them on 2026-12-07; the client reads such values as the canonical data it writes itself
/// (names and hex in lower case), so a repeat with that data is `Unchanged` and sends no write.
#[tokio::test]
async fn selectel_v2_upper_case_in_values_reads_as_canonical_data() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let token = raw_token(&mock).await;
    let zone_id = control.zone_id("example.org");
    let rrsets = format!("{}/zones/{zone_id}/rrset", mock.base_url());
    let cases = [
        ("MX", "10 MX.Example.NET.", "10 mx.example.net."),
        ("CNAME", "Target.Example.NET.", "target.example.net."),
        (
            "SSHFP",
            "4 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
            "4 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ),
        ("AAAA", "2001:DB8:0:0:0:0:0:1", "2001:db8::1"),
    ];
    for (rtype, sent, canonical) in cases {
        let owner = format!("case-{}.example.org", rtype.to_lowercase());
        let body = serde_json::json!({
            "name": format!("{owner}."),
            "type": rtype,
            "ttl": 60,
            "records": [{"content": sent, "disabled": false}]
        });
        let answer = raw("POST", &rrsets, Some(&token), Some(&body.to_string())).await;
        assert_eq!(answer.status, 200, "{rtype}: {}", answer.body);
        let rtype: RecordType = rtype.parse().unwrap();
        let expected = rrset(&owner, rtype, Some(60), &[canonical]);
        let read = client
            .get_rrset(&zone(), &dn(&owner), rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, expected, "{rtype}");
        assert!(
            read.records().iter().all(RecordData::is_canonical),
            "{rtype}"
        );
        let before = writes(&mock);
        assert_eq!(
            client
                .set_rrset(&zone(), &expected, Expect::Any)
                .await
                .unwrap(),
            SetOutcome::Unchanged,
            "{rtype}"
        );
        assert_eq!(writes(&mock), before, "{rtype}");
    }
}

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------

/// The connection check, the listings and `get_soa`; writes nothing (`common::live::read_only`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_selectel_v2_read_only() {
    eprintln!(
        "live: read_only: the settings name the project by {}",
        live_project_form()
    );
    common::live::read_only(ProviderId::SelectelV2).await;
}

/// The steps of `live_selectel_v2_read_only` against the mock, `get_soa` among them: no write.
#[tokio::test]
async fn selectel_v2_read_only_holds_against_the_mock() {
    let (mock, client) = setup().await;
    // The SOA in the form the API stated on 2026-12-08, with the names replaced.
    mock.control().insert_rrset(
        "example.org",
        "example.org",
        "SOA",
        3600,
        &["a.ns.example.net. support.example.net. 2026121337 10800 3600 604800 60"],
    );
    common::live::read_only_at(&client, &zone(), || mock.log().len()).await;
    assert_eq!(writes(&mock), 0);
}

/// A zone the account does not hold, an AAAA and an NS set, the bounds of the TTL
/// (`common::live::probes`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_selectel_v2_probes() {
    common::live::probes(ProviderId::SelectelV2).await;
}

/// Method and status of every request attempt since `mark`, for the record of a live run.
fn live_sent(mark: usize) -> String {
    let sent: Vec<String> = common::live::log()
        .since(mark)
        .iter()
        .map(|s| match s.status {
            Some(status) => format!("{} {status}", s.method),
            None => format!("{} no answer", s.method),
        })
        .collect();
    format!("[{}]", sent.join(", "))
}

/// True when an attempt since `mark` was a write (anything but a `GET`).
fn live_wrote(mark: usize) -> bool {
    common::live::log()
        .since(mark)
        .iter()
        .any(|s| s.method != "GET")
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
            ProviderId::SelectelV2,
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

/// Two TXT values at a generated name `_zw-live-<random>` below the zone the maintainer names:
/// `add_txt_value` gives `Created`, `Appended` and `AlreadyPresent`, `remove_txt_value`
/// `Removed`, `NotPresent` and `RrsetDeleted`. After every write and every removal every
/// authoritative name server serves exactly the values the rrset holds, and nothing after the
/// last removal (`common::live::dns`).
///
/// Then two clients on separate contexts (so that the per-name lock does not serialize them) add
/// one value each at a second fresh name at once: both read "no rrset", and the second create
/// meets the first one's rrset. The client must never report both as created with a value lost,
/// and a refusal must be `Conflict`. The refused add is repeated, both values are served, then
/// removed, and the name servers serve nothing.
///
/// About 30 requests and 6 questions to the name servers. A question after a change can wait
/// for the TTL the rrset had (the client's `ttl`, 60 s by default): the run of 2026-12-07 took
/// 254 s.
/// Everything the test added is removed afterwards value by value, also when the body failed.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_selectel_v2_add_and_remove() {
    use common::live::Dns;
    const TEST: &str = "add_and_remove";

    let id = ProviderId::SelectelV2;
    let (client, zone) = common::live::client(id);
    // A second client with a context, and so with name locks, of its own.
    let (second, _) = common::live::client(id);
    let tag = format!("{:016x}", common::live::random_u64());
    let name = zone.prepend(&format!("_zw-live-{tag}")).unwrap();
    let probe = zone.prepend(&format!("_zw-live-{tag}-probe")).unwrap();
    common::live::announce(TEST, &[&name, &probe]);
    let values = [
        txt(&format!("zw-live-{tag}-a")),
        txt(&format!("zw-live-{tag}-b")),
    ];
    let probe_values = [
        txt(&format!("zw-live-{tag}-p")),
        txt(&format!("zw-live-{tag}-q")),
    ];

    let body = tokio::spawn({
        let (client, second, zone, name, probe, values, probe_values) = (
            client.clone(),
            second.clone(),
            zone.clone(),
            name.clone(),
            probe.clone(),
            values.clone(),
            probe_values.clone(),
        );
        async move {
            let data = |value: &Txt| value.to_data().unwrap();
            let served = |name: &DomainName, expected: Vec<RecordData>| {
                let (zone, name) = (zone.clone(), name.clone());
                async move {
                    common::live::dns(id, &zone, &name, RecordType::TXT, Dns::Exact(expected))
                        .await;
                }
            };
            let report = client.check([&zone]).await.unwrap();
            assert!(report.zones[0].found, "{report:?}");
            let [a, b] = &values;

            let added = live_add(TEST, &client, &zone, &name, a, AddOutcome::Created).await;
            eprintln!("live: {TEST}: add a: {added:?}");
            assert_eq!(added.unwrap(), AddOutcome::Created);
            served(&name, vec![data(a)]).await;
            let added = live_add(TEST, &client, &zone, &name, b, AddOutcome::Appended).await;
            eprintln!("live: {TEST}: add b: {added:?}");
            assert_eq!(added.unwrap(), AddOutcome::Appended);
            served(&name, vec![data(a), data(b)]).await;
            let mark = common::live::log().mark();
            common::live::stop_if_rate_refused(TEST);
            let added = client.add_txt_value(&zone, &name, b, None).await;
            eprintln!(
                "live: {TEST}: add b again: {added:?}, sent {}",
                live_sent(mark)
            );
            assert_eq!(added.unwrap(), AddOutcome::AlreadyPresent);
            assert!(!live_wrote(mark), "an add of a present value wrote");

            let removed = live_remove(TEST, &client, &zone, &name, a, RemoveOutcome::Removed).await;
            eprintln!("live: {TEST}: remove a: {removed:?}");
            assert_eq!(removed.unwrap(), RemoveOutcome::Removed);
            served(&name, vec![data(b)]).await;
            let mark = common::live::log().mark();
            common::live::stop_if_rate_refused(TEST);
            let removed = client.remove_txt_value(&zone, &name, a).await;
            eprintln!(
                "live: {TEST}: remove a again: {removed:?}, sent {}",
                live_sent(mark)
            );
            assert_eq!(removed.unwrap(), RemoveOutcome::NotPresent);
            assert!(!live_wrote(mark), "a removal of an absent value wrote");
            let removed =
                live_remove(TEST, &client, &zone, &name, b, RemoveOutcome::RrsetDeleted).await;
            eprintln!("live: {TEST}: remove b: {removed:?}");
            assert_eq!(removed.unwrap(), RemoveOutcome::RrsetDeleted);
            served(&name, Vec::new()).await;

            // Two clients of different contexts add at the same fresh name at once.
            let [p, q] = &probe_values;
            let mark = common::live::log().mark();
            let (first, other) = tokio::join!(
                client.add_txt_value(&zone, &probe, p, None),
                second.add_txt_value(&zone, &probe, q, None),
            );
            eprintln!(
                "live: {TEST}: two adds at once: {first:?} and {other:?}, sent {}",
                live_sent(mark)
            );
            assert!(
                !(matches!(first, Ok(AddOutcome::Created))
                    && matches!(other, Ok(AddOutcome::Created))),
                "both creates reported success: the API accepted a duplicate create"
            );
            for result in [&first, &other] {
                if let Err(e) = result {
                    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
                }
            }
            // Repeating the refused add converges; both values end up published.
            for (index, value) in probe_values.iter().enumerate() {
                let added =
                    live_add(TEST, &client, &zone, &probe, value, AddOutcome::Appended).await;
                eprintln!("live: {TEST}: add probe value {index} again: {added:?}");
                added.unwrap();
            }
            served(&probe, vec![data(p), data(q)]).await;
            let removed =
                live_remove(TEST, &client, &zone, &probe, p, RemoveOutcome::Removed).await;
            eprintln!("live: {TEST}: remove p: {removed:?}");
            assert_eq!(removed.unwrap(), RemoveOutcome::Removed);
            let removed =
                live_remove(TEST, &client, &zone, &probe, q, RemoveOutcome::RrsetDeleted).await;
            eprintln!("live: {TEST}: remove q: {removed:?}");
            assert_eq!(removed.unwrap(), RemoveOutcome::RrsetDeleted);
            served(&probe, Vec::new()).await;
        }
    });
    let outcome = common::live::body_ended(TEST, &[&name, &probe], body.await);

    // Cleanup: exactly the values this test added, with the value operations.
    let mut left = Vec::new();
    for (at, list) in [(&name, &values), (&probe, &probe_values)] {
        for value in list {
            if !common::live::cleanup_may_send(&mut left, &format!("{at} TXT")) {
                continue;
            }
            if let Err(e) = client.remove_txt_value(&zone, at, value).await {
                common::live::note(&e);
                left.push(format!("{at} TXT: {e}"));
            }
        }
    }
    common::live::report_cleanup(TEST, &left);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// A record-level round trip under a generated label
/// `<ZONEWRIGHT_LIVE_SELECTEL_V2_PREFIX>-<16 hex digits>` below the zone the maintainer names:
///
/// - `rr` A: two values with TTL 60, the smallest, so that the name servers' copy of a changed
///   set expires soon. Created with `Expect::Absent`, read back equal with its TTL, `Unchanged`
///   without a write when set again, in the listing; replaced under `Expect::Matches` by a set
///   that keeps one value and loses the other and gives no TTL (the set keeps its own); a stale
///   `Expect::Matches` is `PreconditionFailed`; then the TTL alone is changed to 120 and the
///   values stay as they were.
/// - `rr` TXT: a value with spaces and one of 300 octets.
/// - `cn` CNAME whose target is `rr`, inside the zone, written absolute with the dot (a spelling
///   without the dot would read as non-canonical data and fail the read-back).
///
/// After each create, replacement and change of the TTL every authoritative name server serves
/// exactly the set (`common::live::dns`). Each set is then deleted under `Expect::Matches`, a
/// read at once finds nothing, and no name server serves it.
///
/// About 40 requests and 10 questions to the name servers; the questions after the replacement
/// and after the deletes can wait for the TTL the set had (60 s, then 120 s): the run of
/// 2026-12-07 took 195 s. Everything is deleted afterwards by name and type, also when the body failed.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_selectel_v2_record_round_trip() {
    use common::live::Dns;
    const TEST: &str = "record_round_trip";

    let id = ProviderId::SelectelV2;
    let (client, zone) = common::live::client(id);
    let prefix = common::live::env("ZONEWRIGHT_LIVE_SELECTEL_V2_PREFIX");
    let tag = format!("{:016x}", common::live::random_u64());
    let base = zone.prepend(&format!("{prefix}-{tag}")).unwrap();
    assert_ne!(base, zone);
    let records = base.prepend("rr").unwrap();
    let cname_name = base.prepend("cn").unwrap();
    common::live::announce(TEST, &[&records, &cname_name]);
    let ttl = |secs: u32| Some(RrsetTtl::from_secs(secs).unwrap());
    let a_set = RrSet::new(
        records.clone(),
        RecordType::A,
        ttl(60),
        [
            rd(RecordType::A, "192.0.2.1"),
            rd(RecordType::A, "192.0.2.2"),
        ],
    )
    .unwrap();
    let txt_set = RrSet::new(
        records.clone(),
        RecordType::TXT,
        ttl(60),
        [
            txt(&format!("zw-live {tag} with spaces"))
                .to_data()
                .unwrap(),
            txt(&"z".repeat(300)).to_data().unwrap(),
        ],
    )
    .unwrap();
    let cname_set = RrSet::new(
        cname_name.clone(),
        RecordType::CNAME,
        ttl(60),
        [rd(RecordType::CNAME, &records.to_string())],
    )
    .unwrap();
    let created = [
        (records.clone(), RecordType::A),
        (records.clone(), RecordType::TXT),
        (cname_name.clone(), RecordType::CNAME),
    ];

    let body = tokio::spawn({
        let (client, zone, records, a_set, txt_set, cname_set) = (
            client.clone(),
            zone.clone(),
            records.clone(),
            a_set.clone(),
            txt_set.clone(),
            cname_set.clone(),
        );
        async move {
            let served = |set: &RrSet| {
                let (zone, name, rtype, records) = (
                    zone.clone(),
                    set.name().clone(),
                    set.rtype(),
                    set.records().to_vec(),
                );
                async move {
                    common::live::dns(id, &zone, &name, rtype, Dns::Exact(records)).await;
                }
            };
            let gone = |name: &DomainName, rtype: RecordType| {
                let (zone, name) = (zone.clone(), name.clone());
                async move {
                    common::live::dns(id, &zone, &name, rtype, Dns::Exact(Vec::new())).await;
                }
            };

            // Creates, each read back and served.
            for set in [&a_set, &txt_set, &cname_set] {
                let (name, rtype) = (set.name(), set.rtype());
                let outcome = live_set(
                    TEST,
                    &client,
                    &zone,
                    set,
                    Expect::Absent,
                    SetOutcome::Created,
                )
                .await;
                eprintln!("live: {TEST}: create {name} {rtype}: {outcome:?}");
                assert_eq!(outcome.unwrap(), SetOutcome::Created, "{name} {rtype}");
                let read = client.get_rrset(&zone, name, rtype).await.unwrap();
                eprintln!("live: {TEST}: read {name} {rtype}: {read:?}");
                let read = read.unwrap();
                assert!(read.same_records(set), "{read:?}");
                assert_eq!(read.ttl(), set.ttl(), "{name} {rtype}");
                assert!(
                    read.records().iter().all(RecordData::is_canonical),
                    "{read:?}"
                );
                let mark = common::live::log().mark();
                common::live::stop_if_rate_refused(TEST);
                let repeat = client.set_rrset(&zone, set, Expect::Any).await;
                eprintln!(
                    "live: {TEST}: repeat {name} {rtype}: {repeat:?}, sent {}",
                    live_sent(mark)
                );
                assert_eq!(repeat.unwrap(), SetOutcome::Unchanged, "{name} {rtype}");
                assert!(!live_wrote(mark), "a repeat of {name} {rtype} wrote");
                served(set).await;
            }
            let mark = common::live::log().mark();
            let listing = client.list_rrsets(&zone).await.unwrap();
            eprintln!(
                "live: {TEST}: the listing holds {} rrsets, skipped {:?}, sent {}",
                listing.rrsets.len(),
                listing.skipped,
                live_sent(mark)
            );
            for set in [&a_set, &txt_set, &cname_set] {
                assert!(
                    listing
                        .rrsets
                        .iter()
                        .any(|l| l.same_records(set) && l.ttl() == set.ttl()),
                    "{} {} is not in the listing as written",
                    set.name(),
                    set.rtype()
                );
            }

            // A replacement that keeps one value and loses the other, without a TTL.
            let replaced = RrSet::new(
                records.clone(),
                RecordType::A,
                None,
                [
                    rd(RecordType::A, "192.0.2.2"),
                    rd(RecordType::A, "192.0.2.3"),
                ],
            )
            .unwrap();
            let outcome = live_set(
                TEST,
                &client,
                &zone,
                &replaced,
                Expect::Matches(&a_set),
                SetOutcome::Replaced,
            )
            .await;
            eprintln!("live: {TEST}: replace {records} A: {outcome:?}");
            assert_eq!(outcome.unwrap(), SetOutcome::Replaced);
            let read = client
                .get_rrset(&zone, &records, RecordType::A)
                .await
                .unwrap()
                .unwrap();
            eprintln!("live: {TEST}: after the replacement {records} A reads {read:?}");
            assert!(read.same_records(&replaced), "{read:?}");
            assert_eq!(
                read.ttl(),
                a_set.ttl(),
                "the replacement did not keep the TTL"
            );
            common::live::stop_if_rate_refused(TEST);
            let e = client
                .set_rrset(&zone, &a_set, Expect::Matches(&a_set))
                .await
                .unwrap_err();
            eprintln!("live: {TEST}: a stale expectation: {:?}", e.kind());
            assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
            served(&replaced).await;

            // The TTL alone.
            let retuned = read.clone().with_ttl(ttl(120));
            let outcome = live_retune(TEST, &client, &zone, &retuned).await;
            eprintln!("live: {TEST}: TTL alone on {records} A: {outcome:?}");
            assert_eq!(outcome.unwrap(), SetOutcome::Replaced);
            let read = client
                .get_rrset(&zone, &records, RecordType::A)
                .await
                .unwrap()
                .unwrap();
            eprintln!("live: {TEST}: after the TTL change {records} A reads {read:?}");
            assert_eq!(read, retuned);
            served(&retuned).await;

            // Deletes, each read at once and then asked at the name servers.
            for set in [&retuned, &txt_set, &cname_set] {
                let (name, rtype) = (set.name(), set.rtype());
                let outcome =
                    live_delete(TEST, &client, &zone, name, rtype, Expect::Matches(set)).await;
                eprintln!("live: {TEST}: delete {name} {rtype}: {outcome:?}");
                assert_eq!(outcome.unwrap(), DeleteOutcome::Deleted, "{name} {rtype}");
                let read = client.get_rrset(&zone, name, rtype).await.unwrap();
                assert!(read.is_none(), "a read at once after the delete: {read:?}");
            }
            for set in [&retuned, &txt_set, &cname_set] {
                gone(set.name(), set.rtype()).await;
            }
        }
    });
    let outcome = common::live::body_ended(TEST, &[&records, &cname_name], body.await);

    // Cleanup: every name and type the test wrote at, all below its own random label.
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
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// A create or replacement of `set` whose unknown outcome is settled by a read
/// (`common::live::settle_set`); `applied` is the outcome of a write that was applied.
async fn live_set(
    test: &str,
    client: &AnyProvider,
    zone: &DomainName,
    set: &RrSet,
    expect: Expect<'_>,
    applied: SetOutcome,
) -> Result<SetOutcome, Error> {
    common::live::settle_set(test, "write", client, zone, set, applied, || {
        client.set_rrset(zone, set, expect)
    })
    .await
}

/// A change of the TTL alone to the TTL of `set`, settled by a read that compares the TTL as
/// well as the records: a check of the records alone would take a change that was not applied
/// for one that was.
async fn live_retune(
    test: &str,
    client: &AnyProvider,
    zone: &DomainName,
    set: &RrSet,
) -> Result<SetOutcome, Error> {
    let holds = |read: Option<&RrSet>| read == Some(set);
    common::live::settle(
        test,
        "TTL change",
        client,
        zone,
        set.name(),
        set.rtype(),
        holds,
        SetOutcome::Replaced,
        || client.set_rrset(zone, set, Expect::Any),
    )
    .await
}

/// A delete whose unknown outcome is settled by a read (`common::live::settle_delete`).
async fn live_delete(
    test: &str,
    client: &AnyProvider,
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    expect: Expect<'_>,
) -> Result<DeleteOutcome, Error> {
    common::live::settle_delete(
        test,
        "delete",
        client,
        zone,
        name,
        rtype,
        DeleteOutcome::Deleted,
        || client.delete_rrset(zone, name, rtype, expect),
    )
    .await
}

/// An add of a TXT value whose unknown outcome is settled by a read
/// (`common::live::settle_value`); `applied` is the outcome of an add that was applied.
async fn live_add(
    test: &str,
    client: &AnyProvider,
    zone: &DomainName,
    name: &DomainName,
    value: &Txt,
    applied: AddOutcome,
) -> Result<AddOutcome, Error> {
    common::live::settle_value(
        test,
        "add",
        client,
        zone,
        name,
        value,
        true,
        applied,
        || client.add_txt_value(zone, name, value, None),
    )
    .await
}

/// A removal of a TXT value whose unknown outcome is settled by a read
/// (`common::live::settle_value`); `applied` is the outcome of a removal that was applied.
async fn live_remove(
    test: &str,
    client: &AnyProvider,
    zone: &DomainName,
    name: &DomainName,
    value: &Txt,
    applied: RemoveOutcome,
) -> Result<RemoveOutcome, Error> {
    common::live::settle_value(
        test,
        "removal",
        client,
        zone,
        name,
        value,
        false,
        applied,
        || client.remove_txt_value(zone, name, value),
    )
    .await
}

/// Which of the two settings names the project, `project_id` or `project_name` (the latter
/// resolved through the identity service's token answer), for a log line that shows which path a
/// run exercised; never the value.
fn live_project_form() -> &'static str {
    let settings: serde_json::Value =
        serde_json::from_str(&common::live::env("ZONEWRIGHT_LIVE_SELECTEL_V2_SETTINGS"))
            .unwrap_or_default();
    match (
        settings.get("project_id").is_some_and(|v| !v.is_null()),
        settings.get("project_name").is_some_and(|v| !v.is_null()),
    ) {
        (true, false) => "project_id",
        (false, true) => "project_name (resolved through the token answer)",
        _ => "neither or both (the client refuses such settings)",
    }
}

/// The name below `base` made of `labels`, one or more, separated by dots.
fn live_owner(base: &DomainName, labels: &str) -> DomainName {
    labels
        .rsplit('.')
        .fold(base.clone(), |name, label| name.prepend(label).unwrap())
}

/// The TTL every set of `live_selectel_v2_assumptions` is written with: 60, the smallest.
const LIVE_TTL: u32 = 60;

/// The TTL the changes of the TTL alone ask for.
const LIVE_RAISED_TTL: u32 = 120;

/// The TXT values of the record-level TXT set and of the value operations of
/// `live_selectel_v2_assumptions`.
fn live_txt_values(tag: &str) -> Vec<Txt> {
    vec![
        txt(&format!("zw-live {tag} say \"hi\"")),
        txt(&format!("zw-live-{tag}-back\\slash")),
        txt(&format!("zw-live-{tag}-юникод-café")),
        txt(&format!("v=DKIM1; k=rsa; p={tag}")),
        txt(&"z".repeat(300)),
    ]
}

/// The sets `live_selectel_v2_assumptions` writes below `base` in `zone`: at least one of every
/// type the client writes, the TXT set at `txt`. Every set but the wildcard has TTL
/// [`LIVE_TTL`]; the wildcard has none, so it takes the client's `ttl` setting.
fn live_assumption_sets(zone: &DomainName, base: &DomainName, tag: &str) -> Vec<RrSet> {
    let owner = |labels: &str| live_owner(base, labels);
    let host = owner("host");
    let set = |name: DomainName, rtype: RecordType, texts: &[String]| {
        RrSet::new(
            name,
            rtype,
            Some(RrsetTtl::from_secs(LIVE_TTL).unwrap()),
            texts.iter().map(|t| rd(rtype, t)),
        )
        .unwrap()
    };
    let s = |text: &str| text.to_owned();
    vec![
        // The address of the name the targets inside the zone point at; written first.
        set(
            host.clone(),
            RecordType::A,
            &[s("192.0.2.1"), s("192.0.2.2")],
        ),
        RrSet::new(
            owner("*"),
            RecordType::A,
            None,
            [rd(RecordType::A, "192.0.2.20")],
        )
        .unwrap(),
        set(
            owner("v6"),
            RecordType::AAAA,
            &[s("2001:db8::10"), s("2001:db8::11")],
        ),
        // CAA at the label itself: an escaped quote, the flag 128.
        set(
            base.clone(),
            RecordType::CAA,
            &[
                s("0 issue \"ca.example.net; account=\\\"x\\\"\""),
                s("128 issuewild \";\""),
            ],
        ),
        set(
            owner("caa-tags"),
            RecordType::CAA,
            &[
                s("0 iodef \"mailto:security@example.net\""),
                s("128 issue \"ca.example.net\""),
            ],
        ),
        // A backslash and an octet outside ASCII inside a CAA value, as in TXT content.
        set(
            owner("caa-escapes"),
            RecordType::CAA,
            &[s(
                "0 issue \"ca.example.net; x=back\\\\slash-caf\\195\\169\"",
            )],
        ),
        set(
            owner("cname"),
            RecordType::CNAME,
            &[s("target.example.net.")],
        ),
        set(owner("cname-in"), RecordType::CNAME, &[host.to_string()]),
        set(owner("cname-apex"), RecordType::CNAME, &[zone.to_string()]),
        set(
            owner("dname"),
            RecordType::DNAME,
            &[s("target.example.net.")],
        ),
        set(owner("dname-in"), RecordType::DNAME, &[host.to_string()]),
        set(owner("dname-apex"), RecordType::DNAME, &[zone.to_string()]),
        set(
            owner("alias"),
            RecordType::ALIAS,
            &[s("target.example.net.")],
        ),
        set(owner("alias-in"), RecordType::ALIAS, &[host.to_string()]),
        set(owner("alias-apex"), RecordType::ALIAS, &[zone.to_string()]),
        set(
            owner("mx"),
            RecordType::MX,
            &[format!("10 {host}"), s("20 mx.example.net.")],
        ),
        set(owner("mx-apex"), RecordType::MX, &[format!("10 {zone}")]),
        set(
            owner("sub"),
            RecordType::NS,
            &[host.to_string(), s("ns.zw-live.example.net.")],
        ),
        set(owner("sub-apex"), RecordType::NS, &[zone.to_string()]),
        set(
            owner("_svc._tcp"),
            RecordType::SRV,
            &[
                format!("10 20 5060 {host}"),
                s("20 0 5061 sip.example.net."),
            ],
        ),
        set(
            owner("_apex._tcp"),
            RecordType::SRV,
            &[format!("10 20 5060 {zone}")],
        ),
        set(
            owner("sshfp"),
            RecordType::SSHFP,
            &[
                s("1 1 0123456789abcdef0123456789abcdef01234567"),
                s("4 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
            ],
        ),
        // HTTPS and SVCB in every form the client writes, one form per set where a refusal
        // should name it.
        set(
            owner("https"),
            RecordType::HTTPS,
            &[s(
                "1 svc.example.net. alpn=\"h2,h3\" port=8443 ipv4hint=192.0.2.1",
            )],
        ),
        set(
            owner("https-targets"),
            RecordType::HTTPS,
            &[format!("1 {host} alpn=\"h2\""), format!("2 {zone}")],
        ),
        set(
            owner("https-dot"),
            RecordType::HTTPS,
            &[s("1 . alpn=\"h2\"")],
        ),
        set(
            owner("https-more"),
            RecordType::HTTPS,
            &[
                s("1 . mandatory=alpn alpn=\"http/1.1,h2\" ipv4hint=192.0.2.1,192.0.2.2"),
                s("2 . ipv6hint=2001:db8::1,2001:db8::2"),
            ],
        ),
        set(
            owner("https-mandatory"),
            RecordType::HTTPS,
            &[s("1 . mandatory=alpn,port alpn=\"h2\" port=443")],
        ),
        set(
            owner("https-nodef"),
            RecordType::HTTPS,
            &[s("1 . alpn=\"h2\" no-default-alpn")],
        ),
        set(
            owner("https-ech"),
            RecordType::HTTPS,
            &[s("1 . ech=AEX+DQBBtgAgACAAAQABAAEAA3d3dwAA")],
        ),
        set(
            owner("https-key"),
            RecordType::HTTPS,
            &[s("1 . key65000=\"abc\""), s("2 . key65001=\"zw9Live\"")],
        ),
        // The forms the probe of 2026-12-08 showed the API to take.
        set(
            owner("https-hyphen"),
            RecordType::HTTPS,
            &[
                s("1 . alpn=\"h3-29,h2\""),
                s("2 . key65000=\"a-b\""),
                s("3 . key65001=\"a b\""),
            ],
        ),
        set(
            owner("https-mandatory-key"),
            RecordType::HTTPS,
            &[s("1 . mandatory=key65000 key65000=\"x\"")],
        ),
        set(
            owner("cname-escape"),
            RecordType::CNAME,
            &[s("a\\.b.example.net.")],
        ),
        RrSet::new(
            owner("ttl-low"),
            RecordType::A,
            Some(RrsetTtl::from_secs(5).unwrap()),
            [rd(RecordType::A, "192.0.2.25")],
        )
        .unwrap(),
        set(
            owner("svcb"),
            RecordType::SVCB,
            &[s("1 svc.example.net. port=443"), format!("2 {host}")],
        ),
        set(
            owner("svcb-alias"),
            RecordType::SVCB,
            &[s("0 alias.example.net.")],
        ),
        RrSet::new(
            owner("txt"),
            RecordType::TXT,
            Some(RrsetTtl::from_secs(LIVE_TTL).unwrap()),
            live_txt_values(tag).iter().map(|v| v.to_data().unwrap()),
        )
        .unwrap(),
        // The TXT forms no request had shown before: spaces at the ends, two in a row, `;`
        // alone.
        RrSet::new(
            owner("txt-edges"),
            RecordType::TXT,
            Some(RrsetTtl::from_secs(LIVE_TTL).unwrap()),
            [
                txt(&format!(" zw-live {tag} ends ")),
                txt(&format!("zw-live  {tag}  two-spaces")),
                txt(";"),
            ]
            .iter()
            .map(|v| v.to_data().unwrap()),
        )
        .unwrap(),
    ]
}

/// The writes `live_selectel_v2_assumptions` expects the client to refuse before any write
/// request, each with what it is and the kind of the error: a name outside the zone, a type the
/// API does not take, a TTL on either side of the range, and the values whose form at the API
/// no request has shown (design section 11.2, the client's `records.rs`).
fn live_refusals(base: &DomainName, tag: &str) -> Vec<(&'static str, RrSet, ErrorKind)> {
    let owner = |labels: &str| live_owner(base, labels);
    let one = |name: DomainName, rtype: RecordType, ttl: Option<u32>, text: &str| {
        RrSet::new(
            name,
            rtype,
            ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
            [rd(rtype, text)],
        )
        .unwrap()
    };
    vec![
        (
            "a name outside the zone",
            one(
                dn(&format!("zw-live-{tag}.example.net")),
                RecordType::A,
                None,
                "192.0.2.40",
            ),
            ErrorKind::NameOutsideZone,
        ),
        (
            "TLSA",
            one(
                owner("refused-tlsa"),
                RecordType::TLSA,
                None,
                "3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            ErrorKind::UnsupportedRecordType,
        ),
        (
            "TTL 4",
            one(
                owner("refused-ttl-low"),
                RecordType::A,
                Some(4),
                "192.0.2.41",
            ),
            ErrorKind::InvalidInput,
        ),
        (
            "TTL 604801",
            one(
                owner("refused-ttl-high"),
                RecordType::A,
                Some(604_801),
                "192.0.2.42",
            ),
            ErrorKind::InvalidInput,
        ),
        (
            "an alpn identifier with `_`",
            one(
                owner("refused-alpn"),
                RecordType::HTTPS,
                None,
                "1 . alpn=\"h_2\"",
            ),
            ErrorKind::InvalidInput,
        ),
        (
            "a keyNNNNN value with `_`",
            one(
                owner("refused-key"),
                RecordType::HTTPS,
                None,
                "1 . key65000=\"a_b\"",
            ),
            ErrorKind::InvalidInput,
        ),
        (
            "parameters in alias mode",
            one(
                owner("refused-alias-mode"),
                RecordType::SVCB,
                None,
                "0 alias.example.net. port=443",
            ),
            ErrorKind::InvalidInput,
        ),
        (
            "a target with an escape other than `\\.`",
            one(
                owner("refused-escape"),
                RecordType::CNAME,
                None,
                "a\\032b.example.net.",
            ),
            ErrorKind::InvalidInput,
        ),
    ]
}

/// The names and types of `refusals` that the cleanup of `live_selectel_v2_assumptions` deletes,
/// in case one was not refused: those below `base`. A type the client does not write (TLSA) is
/// left out: the client cannot have written it, and it refuses a delete of it too, which the run
/// of 2026-12-07 counted as a leftover where nothing had been written.
fn live_refusal_cleanup(
    base: &DomainName,
    refusals: &[(&'static str, RrSet, ErrorKind)],
) -> Vec<(DomainName, RecordType)> {
    refusals
        .iter()
        .filter(|(_, set, kind)| {
            *kind != ErrorKind::UnsupportedRecordType
                && set.name().as_str().ends_with(&format!(".{base}"))
        })
        .map(|(_, set, _)| (set.name().clone(), set.rtype()))
        .collect()
}

/// The replacements of `live_selectel_v2_assumptions`, one of every type the client writes,
/// each without a TTL so that the set keeps its own: an A and an AAAA set that keep one member
/// and lose another, a CNAME, DNAME, ALIAS and SVCB (alias mode) target, an MX priority only,
/// an SRV port only, an NS set with one name server changed, a CAA set with one value changed,
/// an HTTPS `alpn` list, an SSHFP set with one fingerprint changed, and the TXT set with one
/// value changed.
fn live_replacements(base: &DomainName, tag: &str) -> Vec<RrSet> {
    let owner = |labels: &str| live_owner(base, labels);
    let host = owner("host");
    let moved = |labels: &str, rtype: RecordType, texts: &[String]| {
        RrSet::new(
            owner(labels),
            rtype,
            None,
            texts.iter().map(|t| rd(rtype, t)),
        )
        .unwrap()
    };
    let mut values = live_txt_values(tag);
    if let Some(first) = values.first_mut() {
        *first = txt(&format!("zw-live {tag} said \"bye\""));
    }
    vec![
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
        moved("cname", RecordType::CNAME, &[host.to_string()]),
        moved(
            "dname",
            RecordType::DNAME,
            &["other.example.net.".to_owned()],
        ),
        moved("alias", RecordType::ALIAS, &[host.to_string()]),
        moved(
            "svcb-alias",
            RecordType::SVCB,
            &["0 other.example.net.".to_owned()],
        ),
        moved(
            "sub",
            RecordType::NS,
            &[host.to_string(), "ns2.zw-live.example.net.".to_owned()],
        ),
        moved(
            "caa-tags",
            RecordType::CAA,
            &[
                "0 iodef \"mailto:hostmaster@example.net\"".to_owned(),
                "128 issue \"ca.example.net\"".to_owned(),
            ],
        ),
        moved(
            "https-dot",
            RecordType::HTTPS,
            &["1 . alpn=\"h2,h3\"".to_owned()],
        ),
        moved(
            "sshfp",
            RecordType::SSHFP,
            &[
                "1 1 76543210fedcba9876543210fedcba9876543210".to_owned(),
                "4 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            ],
        ),
        moved(
            "mx",
            RecordType::MX,
            &[format!("30 {host}"), "20 mx.example.net.".to_owned()],
        ),
        moved(
            "_svc._tcp",
            RecordType::SRV,
            &[
                format!("10 20 5070 {host}"),
                "20 0 5061 sip.example.net.".to_owned(),
            ],
        ),
        RrSet::new(
            owner("txt"),
            RecordType::TXT,
            None,
            values.iter().map(|v| v.to_data().unwrap()),
        )
        .unwrap(),
    ]
}

/// The forms the probe of 2026-12-08 showed the live API to take and serve are written: an
/// `alpn` identifier with `-`, `keyNNNNN` values with `-` and a space, a `mandatory` list that
/// names a `keyNNNNN`, a CNAME target with an escaped dot, a TTL of 5; each reads back equal. An
/// owner name with an escaped label, which the API refuses, cannot be asked for: `DomainName`
/// does not take one.
#[tokio::test]
async fn selectel_v2_forms_observed_on_2026_12_08_are_written() {
    let (mock, client) = setup().await;
    for (name, rtype, ttl, text) in [
        (
            "h1.example.org",
            RecordType::HTTPS,
            None,
            "1 . alpn=\"h3-29,h2\"",
        ),
        (
            "h2.example.org",
            RecordType::HTTPS,
            None,
            "1 . key65000=\"a-b\"",
        ),
        (
            "h3.example.org",
            RecordType::HTTPS,
            None,
            "1 . key65000=\"a b\"",
        ),
        (
            "h4.example.org",
            RecordType::HTTPS,
            None,
            "1 . mandatory=key65000 key65000=\"x\"",
        ),
        (
            "c1.example.org",
            RecordType::CNAME,
            None,
            "a\\.b.example.net.",
        ),
        ("t1.example.org", RecordType::A, Some(5), "192.0.2.5"),
    ] {
        let set = rrset(name, rtype, ttl, &[text]);
        assert_eq!(
            client
                .set_rrset(&zone(), &set, Expect::Absent)
                .await
                .unwrap(),
            SetOutcome::Created,
            "{rtype} {text}"
        );
        let read = client
            .get_rrset(&zone(), &dn(name), rtype)
            .await
            .unwrap()
            .unwrap();
        assert!(read.same_records(&set), "{read:?}");
    }
    assert_eq!(
        mock.control().contents("h4.example.org", "HTTPS"),
        [("1 . mandatory=key65000 key65000=\"x\"".to_owned(), false)]
    );
    assert!(DomainName::parse("a\\.b.example.org").is_err());
}

/// The plan of `live_selectel_v2_assumptions`, run against the mock: every type the client
/// writes has a set, every set is below the label, the mock (which follows what the live API
/// was observed to accept) takes each and it reads back equal, and every refusal is made before
/// any write request.
#[tokio::test]
async fn selectel_v2_live_assumption_plan_holds_against_the_mock() {
    let (mock, client) = setup().await;
    let zone = zone();
    let tag = "0123456789abcdef";
    let base = zone.prepend(&format!("zw-live-{tag}")).unwrap();
    let capabilities = ProviderId::SelectelV2.meta().capabilities;
    let sets = live_assumption_sets(&zone, &base, tag);
    let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
        panic!("the client's record types are not a list");
    };
    for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
        assert!(
            sets.iter().any(|s| s.rtype() == *rtype),
            "no set of type {rtype}"
        );
    }
    for set in &sets {
        assert!(capabilities.can_write(set.rtype()), "{}", set.rtype());
        assert!(
            set.name() == &base || set.name().as_str().ends_with(&format!(".{base}")),
            "{} is not below the label",
            set.name()
        );
        assert_eq!(
            client.set_rrset(&zone, set, Expect::Absent).await.unwrap(),
            SetOutcome::Created,
            "{} {}",
            set.name(),
            set.rtype()
        );
        let read = client
            .get_rrset(&zone, set.name(), set.rtype())
            .await
            .unwrap()
            .unwrap();
        assert!(read.same_records(set), "{read:?}");
    }
    let replacements = live_replacements(&base, tag);
    for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
        assert!(
            replacements.iter().any(|s| s.rtype() == *rtype),
            "no replacement of type {rtype}"
        );
    }
    for set in replacements {
        assert_eq!(
            client.set_rrset(&zone, &set, Expect::Any).await.unwrap(),
            SetOutcome::Replaced,
            "{} {}",
            set.name(),
            set.rtype()
        );
    }
    let before = writes(&mock);
    for (what, set, kind) in live_refusals(&base, tag) {
        let e = client
            .set_rrset(&zone, &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{what}: {e:?}");
    }
    assert_eq!(writes(&mock), before, "a refusal wrote");
    // The cleanup of the refused names finds nothing and fails on none of them.
    let refusals = live_refusals(&base, tag);
    let cleanup = live_refusal_cleanup(&base, &refusals);
    assert!(!cleanup.is_empty());
    for (name, rtype) in cleanup {
        assert_eq!(
            client
                .delete_rrset(&zone, &name, rtype, Expect::Any)
                .await
                .unwrap(),
            DeleteOutcome::NotPresent,
            "{name} {rtype}"
        );
    }
}

/// Exercises what the client assumes and the provider's documentation does not show (design
/// section 13.4, the item "Live check of the selectel_v2 client", and the comments of
/// `src/providers/selectel_v2/` that say "not observed" or "not sent"), in the zone
/// `ZONEWRIGHT_LIVE_SELECTEL_V2_ZONE` under one generated label
/// `<ZONEWRIGHT_LIVE_SELECTEL_V2_PREFIX>-<16 hex digits>`; it writes nothing at the zone itself.
/// Every step prints what it met (`live: assumptions: ...`), a step that does not meet what the
/// client assumes is noted and the run goes on, and the test fails at its end with the list:
/// one run shows everything.
///
/// Every set is written with a TTL of 60, the smallest the client sends, so that the name
/// servers' copy of a changed or deleted set expires soon; the replacements come before the
/// changes of the TTL, which raise it to 120.
///
/// 1. The zone itself, read only: the SOA and the NS rrset as the client reads them, and the NS
///    rrset at the name servers. Nothing below the label is asked for at the name servers
///    before it exists.
/// 2. One rrset or more of every type the capabilities say the client writes (A, AAAA, ALIAS,
///    CAA, CNAME, DNAME, HTTPS, MX, NS, SRV, SSHFP, SVCB, TXT; `live_assumption_sets`), each
///    created with `Expect::Absent`, read back equal, canonical and with its TTL, and
///    `Unchanged` without a write when set again:
///    - names: the label itself, names below it, a wildcard, `_svc._tcp` below it;
///    - sets of two members for every type that takes several values;
///    - CNAME, DNAME, ALIAS, MX, NS, SRV, HTTPS and SVCB targets outside the zone, inside it and
///      (but SVCB) the zone itself;
///    - CAA with the tags `issue`, `issuewild` and `iodef`, the flags 0 and 128, an escaped
///      quote, and a backslash and an octet outside ASCII inside the value (not sent before);
///    - HTTPS in every form the client writes, among them `no-default-alpn`, `ech`, two
///      `keyNNNNN` values and a `mandatory` list of two keys;
///    - TXT values with a quote, a backslash, text outside ASCII, `;` and 300 octets in one set,
///      and in another the forms no request had shown: spaces at both ends, two spaces in a
///      row, `;` alone;
///    - the wildcard is written without a TTL and takes the client's `ttl` setting.
/// 3. `list_rrsets` holds every one of those sets under the same name and with the same TTL,
///    and nothing else under the label; what it skipped and the listing requests are printed.
/// 4. Every authoritative name server serves exactly each set (`common::live::dns`), the
///    wildcard asked by its own name. Not asked: the NS sets, delegations that a name server
///    answers with a referral, and the ALIAS sets, which have no type on the wire. For the
///    ALIAS to a name inside the zone, what the name servers answer for A is printed as an
///    observation.
/// 5. Replacements without a TTL, which keep the set's own (`live_replacements`), one of every
///    type the client writes: A and AAAA sets that keep one member and lose another, CNAME,
///    DNAME, ALIAS and SVCB targets, an MX priority only, an SRV port only, an NS set, a CAA
///    set and an SSHFP set with one member changed, an HTTPS `alpn` list, the TXT set with one
///    value changed. Each is read back and asked at the name servers (but NS and ALIAS, as in
///    step 4).
/// 6. A change of the TTL alone, to 120, on one set of every type: the values stay as they
///    were, and the name servers still serve them.
/// 7. The writes the client refuses before any write request (`live_refusals`): a name outside
///    the zone, TLSA, TTL 4 and 604801, HTTPS and SVCB values whose form at the API no request
///    has shown or that the API refuses (parameters in alias mode), and a CNAME target with an
///    escape other than `\.`. The forms the probe of 2026-12-08 showed accepted are written in
///    step 2 (`https-hyphen`, `https-mandatory-key`, `cname-escape`, `ttl-low` with TTL 5).
/// 8. TXT value operations: the values of the TXT set added one by one at a name of their own
///    (`Created`, `Appended`, `AlreadyPresent` on a repeat), two clients of different contexts
///    adding one more value at once, read back and served; removed one by one and served no
///    more. Then a value joins the TXT set the record level wrote and leaves it, and the other
///    values stay.
///    Then the TXT strings kept (section 6, item 12; `common::live::kept_txt`) at `txt-kept`
///    below the label: a set of the kept reading with a DNS-SD attribute list of two strings,
///    three one-octet strings, a string of 255 octets followed by another, the forms the probe of
///    2026-12-09 saw taken (`"a" "" "b"`, `"" "x"`, one string of 255 octets, 255 + 255 + 1
///    octets, `"a " "b"`), read back string
///    for string, `Unchanged` on a repeat, listed in the kept reading and served string for
///    string; its TTL changed in the joined reading with every record's strings kept; a change
///    of the cuts alone written, read back and served; deleted.
/// 9. Deletes: the TXT set by two clients of different contexts at once (the second may be
///    answered `404`, which the client confirms by a read), every other set by one with
///    `Expect::Matches`; a read at once afterwards finds nothing, and then no name server serves
///    any of them.
///
/// Not covered here: a listing of more than one page (`live_selectel_v2_paging`); a rate-limit
/// answer and a refused token (the probes of plain requests); a disabled record and an rrset a
/// web resource manages (the client never writes either; the probes of plain requests); a name
/// without the trailing dot inside a value in a listing (the API refuses to store one); the raw
/// text of the API's answers (bodies are never printed; the probes of plain requests show it).
///
/// 10. Last, an experiment that only prints and cannot fail the test, under a second generated
///     label of its own: the name servers are asked for an A set at `asked-first` before it
///     exists; then it and a wildcard next to it are created, and each is waited for at the
///     name servers for up to 300 s, with the time every server took printed
///     (`live: assumptions: experiment: ...`). It shows how long the servers keep a negative
///     answer.
///
/// About 450 requests and 75 questions to the name servers. A question about a set that was
/// changed or deleted can wait for the TTL the set had, 60 or 120 seconds, and the experiment
/// can add up to 600 s: the run of 2026-12-07 took 321 s, 61 s of it the experiment's wait
/// for the name first asked before it existed (20 minutes at most). Everything it created is deleted
/// afterwards by name and type, also when a step failed; it touches nothing else.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_selectel_v2_assumptions() {
    const TEST: &str = "assumptions";
    let id = ProviderId::SelectelV2;
    let (client, zone) = common::live::client(id);
    // A second client with a context, and so with name locks, of its own.
    let (other, _) = common::live::client(id);
    eprintln!(
        "live: {TEST}: the settings name the project by {}",
        live_project_form()
    );
    let prefix = common::live::env("ZONEWRIGHT_LIVE_SELECTEL_V2_PREFIX");
    let plan = Plan::new(
        &zone,
        &prefix,
        &format!("{:016x}", common::live::random_u64()),
        &format!("{:016x}", common::live::random_u64()),
    );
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

    // Cleanup: every name and type the test wrote at, all below its own random labels.
    let mut left = Vec::new();
    for (name, rtype) in &plan.created {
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

/// The paging of a listing through the client (`TESTING_PROVIDERS.md`, probe P5): 1001 A
/// rrsets, one more than the page size (`limit` 1000, the largest the API takes), are created
/// through the client under one generated label `<ZONEWRIGHT_LIVE_SELECTEL_V2_PREFIX>-<16 hex
/// digits>` (names `p0000` to `p1000` below it, TTL 60), four at a time; then `list_rrsets`
/// lists the zone with the request log on. Checked: the listing came in more than one request,
/// holds every created rrset exactly once and as written, and holds as many rrsets as the zone
/// had before plus 1001; the first and the last created rrset are asked at the name servers.
/// A listing whose pages do not agree after the client's three reads is `Error::Protocol` and
/// fails the test with the number of requests printed.
///
/// Every create is settled by a read when its outcome is unknown (`common::live::settle_set`);
/// the first create that still fails stops the creates, and its error (a rate refusal among
/// them) is printed. Everything is deleted afterwards by name and type, four at a time, also
/// when the body failed, and the zone's count is compared with the count before.
///
/// About 4000 requests (a read and a write per create and per delete) and two questions to the
/// name servers: about 10 minutes.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_selectel_v2_paging() {
    use common::live::Dns;
    const TEST: &str = "paging";
    /// One more than the page size.
    const COUNT: usize = 1001;
    /// Writes in flight at once.
    const PARALLEL: usize = 4;

    let id = ProviderId::SelectelV2;
    let (client, zone) = common::live::client(id);
    let prefix = common::live::env("ZONEWRIGHT_LIVE_SELECTEL_V2_PREFIX");
    let tag = format!("{:016x}", common::live::random_u64());
    let base = zone.prepend(&format!("{prefix}-{tag}")).unwrap();
    assert_ne!(base, zone);
    let sets: Vec<RrSet> = (0..COUNT)
        .map(|i| {
            RrSet::new(
                base.prepend(&format!("p{i:04}")).unwrap(),
                RecordType::A,
                Some(RrsetTtl::from_secs(LIVE_TTL).unwrap()),
                [rd(RecordType::A, &format!("192.0.2.{}", i % 250 + 1))],
            )
            .unwrap()
        })
        .collect();
    eprintln!(
        "live: {TEST}: writes A rrsets p0000 to p{:04} below {base}",
        COUNT - 1
    );
    common::live::announce(TEST, &[&base]);
    let before = client.list_rrsets(&zone).await.unwrap().rrsets.len();
    eprintln!("live: {TEST}: the zone holds {before} rrsets before");

    let body = tokio::spawn({
        let (client, zone, sets) = (client.clone(), zone.clone(), sets.clone());
        async move {
            let log = common::live::log();
            let start = std::time::Instant::now();
            let mut created = 0_usize;
            let mut failure: Option<String> = None;
            for chunk in sets.chunks(PARALLEL) {
                let mut tasks = tokio::task::JoinSet::new();
                for set in chunk {
                    let (client, zone, set) = (client.clone(), zone.clone(), set.clone());
                    tasks.spawn(async move {
                        live_set(
                            TEST,
                            &client,
                            &zone,
                            &set,
                            Expect::Absent,
                            SetOutcome::Created,
                        )
                        .await
                        .map_err(|e| format!("{} A: {:?}: {e}", set.name(), e.kind()))
                    });
                }
                while let Some(joined) = tasks.join_next().await {
                    match joined.unwrap() {
                        Ok(_) => created += 1,
                        Err(e) => {
                            failure.get_or_insert(e);
                        }
                    }
                }
                if failure.is_some() {
                    break;
                }
            }
            eprintln!(
                "live: {TEST}: {created} of {COUNT} rrsets created in {:?}",
                start.elapsed()
            );
            if let Some(e) = failure {
                panic!("a create failed, the creates stopped: {e}");
            }

            let mark = log.mark();
            let listing = client.list_rrsets(&zone).await;
            let requests = log.since(mark).len();
            eprintln!(
                "live: {TEST}: the listing: {:?}, {requests} requests: {}",
                listing
                    .as_ref()
                    .map(|l| (l.rrsets.len(), l.skipped.len()))
                    .map_err(ToString::to_string),
                live_sent(mark)
            );
            let listing = listing.unwrap();
            let mut seen = std::collections::HashMap::new();
            for listed in &listing.rrsets {
                *seen
                    .entry((listed.name().to_string(), listed.rtype().to_string()))
                    .or_insert(0_usize) += 1;
            }
            let twice: Vec<_> = seen.iter().filter(|(_, n)| **n > 1).collect();
            assert!(twice.is_empty(), "listed more than once: {twice:?}");
            let missing: Vec<String> = sets
                .iter()
                .filter(|set| !listing.rrsets.contains(set))
                .map(|set| set.name().to_string())
                .collect();
            assert!(missing.is_empty(), "not listed as written: {missing:?}");
            assert_eq!(listing.rrsets.len(), before + COUNT, "the listing's count");
            assert!(requests > 1, "the listing came in one request");
            for set in [sets.first(), sets.last()].into_iter().flatten() {
                common::live::dns(
                    id,
                    &zone,
                    set.name(),
                    RecordType::A,
                    Dns::Exact(set.records().to_vec()),
                )
                .await;
            }
        }
    });
    let outcome = common::live::body_ended(TEST, &[&base], body.await);

    // Cleanup: every name the test wrote at, by name and type, four at a time.
    let start = std::time::Instant::now();
    let mut left = Vec::new();
    for chunk in sets.chunks(PARALLEL) {
        let mut tasks = tokio::task::JoinSet::new();
        for set in chunk {
            let (client, zone, name) = (client.clone(), zone.clone(), set.name().clone());
            if !common::live::cleanup_may_send(&mut left, &format!("{name} A")) {
                continue;
            }
            tasks.spawn(async move {
                live_delete(TEST, &client, &zone, &name, RecordType::A, Expect::Any)
                    .await
                    .map_err(|e| {
                        common::live::note(&e);
                        format!("{name} A: {e}")
                    })
            });
        }
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => left.push(e),
                Err(e) => left.push(format!("a delete task failed: {e}")),
            }
        }
    }
    eprintln!("live: {TEST}: the deletes took {:?}", start.elapsed());
    let after = if common::live::cleanup_may_send(&mut left, "the listing after the deletes") {
        Some(client.list_rrsets(&zone).await)
    } else {
        None
    };
    match after {
        None => {}
        Some(Ok(listing)) => {
            eprintln!(
                "live: {TEST}: the zone holds {} rrsets after, {before} before",
                listing.rrsets.len()
            );
            if listing.rrsets.len() != before {
                left.push(format!(
                    "the zone holds {} rrsets after, {before} before",
                    listing.rrsets.len()
                ));
            }
        }
        Some(Err(e)) => {
            common::live::note(&e);
            left.push(format!("the listing after the deletes: {e}"));
        }
    }
    common::live::report_cleanup(TEST, &left);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// What `live_selectel_v2_assumptions` and its twin write and expect, under one label
/// `<prefix>-<tag>` (the experiment under `<prefix>-<experiment tag>`).
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    base: DomainName,
    tag: String,
    sets: Vec<RrSet>,
    replacements: Vec<RrSet>,
    refusals: Vec<(&'static str, RrSet, ErrorKind)>,
    values: Vec<Txt>,
    txt_name: DomainName,
    value_name: DomainName,
    alias_in: DomainName,
    experiment: [RrSet; 2],
    /// Every name and type a run may write at, for the cleanup.
    created: Vec<(DomainName, RecordType)>,
}

impl Plan {
    fn new(zone: &DomainName, prefix: &str, tag: &str, experiment_tag: &str) -> Plan {
        let base = zone.prepend(&format!("{prefix}-{tag}")).unwrap();
        assert_ne!(&base, zone);
        let sets = live_assumption_sets(zone, &base, tag);
        let refusals = live_refusals(&base, tag);
        let value_name = live_owner(&base, "txt-values");
        let experiment_base = zone.prepend(&format!("{prefix}-{experiment_tag}")).unwrap();
        assert_ne!(experiment_base, base);
        let experiment = [
            RrSet::new(
                experiment_base.prepend("asked-first").unwrap(),
                RecordType::A,
                Some(RrsetTtl::from_secs(LIVE_TTL).unwrap()),
                [rd(RecordType::A, "192.0.2.30")],
            )
            .unwrap(),
            RrSet::new(
                experiment_base.prepend("*").unwrap(),
                RecordType::A,
                Some(RrsetTtl::from_secs(LIVE_TTL).unwrap()),
                [rd(RecordType::A, "192.0.2.31")],
            )
            .unwrap(),
        ];
        let mut created: Vec<(DomainName, RecordType)> =
            sets.iter().map(|s| (s.name().clone(), s.rtype())).collect();
        created.extend(live_refusal_cleanup(&base, &refusals));
        created.push((value_name.clone(), RecordType::TXT));
        created.push((common::live::kept_txt_name(&base), RecordType::TXT));
        created.extend(experiment.iter().map(|s| (s.name().clone(), s.rtype())));
        Plan {
            zone: zone.clone(),
            replacements: live_replacements(&base, tag),
            values: live_txt_values(tag),
            txt_name: live_owner(&base, "txt"),
            alias_in: live_owner(&base, "alias-in"),
            tag: tag.to_owned(),
            base,
            sets,
            refusals,
            value_name,
            experiment,
            created,
        }
    }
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

    /// True when a request since `mark` was a write (anything but a `GET`).
    fn wrote(&self, mark: usize) -> bool {
        self.since(mark).iter().any(|(method, _)| method != "GET")
    }
}

/// [`live_served`] when the run asks the name servers; otherwise the question is printed as not
/// asked, and it holds.
// The output of a live run is its record.
#[allow(clippy::print_stderr)]
async fn served_if(
    dns: bool,
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    expected: Vec<RecordData>,
) -> bool {
    if dns {
        live_served(zone, name, rtype, expected).await
    } else {
        eprintln!("live: dns: not asked for {name} {rtype} (a run against the mock)");
        true
    }
}

/// [`live_observe`] when the run asks the name servers; otherwise the question is printed as
/// not asked.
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
        eprintln!("live: observe: not asked for {name} {rtype} (a run against the mock)");
    }
}

/// The items of `live_selectel_v2_assumptions` (see its documentation), run by it against the
/// live API and by `selectel_v2_assumptions_steps_hold_against_the_mock` against the mock:
/// `requests` is the record the items read the requests from, `dns` whether the name servers are
/// asked. Returns what did not hold.
// The output of a live run is its record.
#[allow(clippy::print_stderr)]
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
    let Plan {
        zone,
        base,
        tag,
        sets,
        replacements,
        refusals,
        values,
        txt_name,
        value_name,
        alias_in,
        experiment,
        ..
    } = plan;
    let capabilities = ProviderId::SelectelV2.meta().capabilities;
    let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
        panic!("the client's record types are not a list");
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
    // The name servers are not asked for delegations and for ALIAS (see the docs).
    let askable = |rtype: RecordType| rtype != RecordType::NS && rtype != RecordType::ALIAS;

    // 1. The zone itself, read only.
    let report = client.check([&zone]).await.unwrap();
    eprintln!(
        "live: {TEST}: check: credentials_verified={} found={}",
        report.credentials_verified, report.zones[0].found
    );
    assert!(
        report.credentials_verified && report.zones[0].found,
        "{report:?}"
    );
    let soa = client.get_rrset(&zone, &zone, RecordType::SOA).await;
    eprintln!("live: {TEST}: the zone's SOA reads as {soa:?}");
    note(soa.is_ok(), "the zone's SOA cannot be read".to_owned());
    let apex_ns = client.get_rrset(&zone, &zone, RecordType::NS).await;
    eprintln!("live: {TEST}: the zone's NS rrset reads as {apex_ns:?}");
    if let Ok(Some(apex_ns)) = &apex_ns {
        note(
            apex_ns.records().iter().all(RecordData::is_canonical),
            "the zone's NS rrset holds non-canonical data".to_owned(),
        );
        if !served_if(
            dns,
            &zone,
            &zone,
            RecordType::NS,
            apex_ns.records().to_vec(),
        )
        .await
        {
            dns_failures += 1;
            note(
                false,
                "the name servers do not serve the zone's NS rrset as the API lists it".to_owned(),
            );
        }
    } else {
        note(false, "the zone's NS rrset cannot be read".to_owned());
    }

    // 2. Every set: created, read back equal and canonical, unchanged on a repeat.
    let mut written: Vec<RrSet> = Vec::new();
    for set in &sets {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        let outcome = live_set(
            TEST,
            &client,
            &zone,
            set,
            Expect::Absent,
            SetOutcome::Created,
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
        match (set.ttl(), &read) {
            (Some(asked), Ok(Some(read))) => {
                note(
                    read.ttl() == Some(asked),
                    format!(
                        "{name} {rtype} written with TTL {asked:?} reads {:?}",
                        read.ttl()
                    ),
                );
            }
            (None, Ok(Some(read))) => eprintln!(
                "live: {TEST}: {name} {rtype} written without a TTL reads TTL {:?} \
                 (the client's `ttl` setting)",
                read.ttl()
            ),
            _ => {}
        }
        // What the listing and the name servers are held to: the set as read, with
        // its TTL.
        let Ok(Some(read)) = read else {
            continue;
        };
        written.push(read);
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

    // 3. The listing of the zone.
    let mark = requests.mark();
    let listing = client.list_rrsets(&zone).await;
    let listing_requests = requests.since(mark).len();
    eprintln!(
        "live: {TEST}: the listing: {:?}, {listing_requests} requests, sent {}",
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
            let below: Vec<&RrSet> = listing
                .rrsets
                .iter()
                .filter(|l| {
                    l.name() == &base || l.name().as_str().ends_with(&format!(".{}", base.as_str()))
                })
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
        let (name, rtype) = (set.name(), set.rtype());
        if !askable(rtype) {
            eprintln!(
                "live: dns: SKIPPED for {name} {rtype} ({})",
                if rtype == RecordType::NS {
                    "a delegation is answered with a referral"
                } else {
                    "ALIAS has no type on the wire"
                }
            );
            continue;
        }
        if dns_failures >= DNS_FAILURES {
            note(
                false,
                format!("{name} {rtype} was not asked at the name servers"),
            );
            continue;
        }
        if !served_if(dns, &zone, name, rtype, set.records().to_vec()).await {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve {name} {rtype} as written"),
            );
        }
    }
    // An observation: what the name servers answer for A at the ALIAS to a name in
    // the zone that has an A set.
    if let Some(host) = written
        .iter()
        .find(|w| w.name() == &live_owner(&base, "host") && w.rtype() == RecordType::A)
        && written
            .iter()
            .any(|w| w.name() == &alias_in && w.rtype() == RecordType::ALIAS)
    {
        eprintln!(
            "live: {TEST}: observation: A at {alias_in}, an ALIAS to {}",
            host.name()
        );
        observe_if(
            dns,
            &zone,
            &alias_in,
            RecordType::A,
            host.records().to_vec(),
            Duration::from_secs(30),
        )
        .await;
    }

    // 5. Replacements, all written, then each read back and asked at the name servers.
    // A replacement that held takes the place of its set in `written`.
    let mut replaced: Vec<RrSet> = Vec::new();
    for after in &replacements {
        let (name, rtype) = (after.name(), after.rtype());
        let Some(position) = written
            .iter()
            .position(|w| w.name() == name && w.rtype() == rtype)
        else {
            note(false, format!("{name} {rtype} was not there to replace"));
            continue;
        };
        let mark = requests.mark();
        let outcome = live_set(
            TEST,
            &client,
            &zone,
            after,
            Expect::Any,
            SetOutcome::Replaced,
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
                read.ttl() == secs(LIVE_TTL),
                format!(
                    "{name} {rtype} replaced without a TTL reads {:?}, the set had \
                     {LIVE_TTL}",
                    read.ttl()
                ),
            );
            if ok && let Some(slot) = written.get_mut(position) {
                *slot = read.clone();
                replaced.push(read.clone());
            }
        }
    }
    for set in replaced.iter().filter(|s| askable(s.rtype())) {
        let (name, rtype) = (set.name(), set.rtype());
        if dns_failures < DNS_FAILURES
            && !served_if(dns, &zone, name, rtype, set.records().to_vec()).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve {name} {rtype} as replaced"),
            );
        }
    }

    // 6. A change of the TTL alone, on one set of every type.
    let mut retuned_types = Vec::new();
    let mut retuned: Vec<RrSet> = Vec::new();
    for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
        let Some(position) = written.iter().position(|w| w.rtype() == *rtype) else {
            continue;
        };
        let Some(wanted) = written
            .get(position)
            .map(|w| w.clone().with_ttl(secs(LIVE_RAISED_TTL)))
        else {
            continue;
        };
        let name = wanted.name().clone();
        let mark = requests.mark();
        let outcome = live_retune(TEST, &client, &zone, &wanted).await;
        eprintln!(
            "live: {TEST}: TTL alone on {name} {rtype}: {outcome:?}, sent {}",
            requests.sent(mark)
        );
        let read = client.get_rrset(&zone, &name, *rtype).await;
        eprintln!("live: {TEST}: after the TTL change {name} {rtype} reads {read:?}");
        let ok = matches!(outcome, Ok(SetOutcome::Replaced))
            && matches!(&read, Ok(Some(read)) if read == &wanted);
        note(
            ok,
            format!("a TTL change of {name} {rtype} did not leave the set with the new TTL"),
        );
        if ok {
            retuned_types.push(*rtype);
            retuned.push(wanted.clone());
            if let Some(slot) = written.get_mut(position) {
                *slot = wanted;
            }
        }
    }
    for rtype in types.iter().filter(|t| capabilities.can_write(**t)) {
        note(
            retuned_types.contains(rtype),
            format!("no TTL change of a set of type {rtype} held"),
        );
    }
    for set in retuned.iter().filter(|s| askable(s.rtype())) {
        let (name, rtype) = (set.name(), set.rtype());
        if dns_failures < DNS_FAILURES
            && !served_if(dns, &zone, name, rtype, set.records().to_vec()).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve {name} {rtype} after the TTL change"),
            );
        }
    }

    // 7. What the client refuses before any write request.
    for (what, set, kind) in &refusals {
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(&zone, set, Expect::Any).await;
        eprintln!(
            "live: {TEST}: refusal of {what} ({} {}): {:?}, sent {}",
            set.name(),
            set.rtype(),
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        note(
            matches!(&outcome, Err(e) if e.kind() == *kind) && !requests.wrote(mark),
            format!("{what} was not refused with {kind:?} before a write: {outcome:?}"),
        );
    }

    // 8. The TXT value operations at a name of their own: added one by one, one more
    // by two clients at once, read back, served, removed one by one.
    {
        let mut added_all = true;
        for (index, value) in values.iter().enumerate() {
            let expected = if index == 0 {
                AddOutcome::Created
            } else {
                AddOutcome::Appended
            };
            let added = live_add(TEST, &client, &zone, &value_name, value, expected).await;
            eprintln!("live: {TEST}: add value {index} at {value_name}: {added:?}");
            added_all &= note(
                matches!(&added, Ok(outcome) if *outcome == expected),
                format!("add value {index} at {value_name}: {added:?}"),
            );
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            let again = client.add_txt_value(&zone, &value_name, value, None).await;
            note(
                matches!(again, Ok(AddOutcome::AlreadyPresent)) && !requests.wrote(mark),
                format!("add value {index} again at {value_name}: {again:?}"),
            );
        }
        let shared = txt(&format!("zw-live-{tag}-shared"));
        let mark = requests.mark();
        let (first, second) = tokio::join!(
            client.add_txt_value(&zone, &value_name, &shared, None),
            other.add_txt_value(&zone, &value_name, &shared, None),
        );
        eprintln!(
            "live: {TEST}: two clients add one value at once: {first:?} and \
             {second:?}, sent {}",
            requests.sent(mark)
        );
        let fine = |o: &Result<AddOutcome, Error>| match o {
            Ok(_) => true,
            Err(e) => e.kind() == ErrorKind::Conflict,
        };
        note(
            fine(&first) && fine(&second),
            format!("two adds of one value at once: {first:?} and {second:?}"),
        );
        if first.is_err() || second.is_err() {
            let added = live_add(
                TEST,
                &client,
                &zone,
                &value_name,
                &shared,
                AddOutcome::Appended,
            )
            .await;
            eprintln!("live: {TEST}: the shared value added again: {added:?}");
        }
        let mut data: Vec<RecordData> = values.iter().map(|v| v.to_data().unwrap()).collect();
        data.push(shared.to_data().unwrap());
        let read = client.get_rrset(&zone, &value_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: the values at {value_name} read {read:?}");
        note(
            matches!(&read, Ok(Some(read)) if read.records().len() == data.len()
                && data.iter().all(|d| read.contains(d))),
            format!("the values at {value_name} do not read back as added, once each"),
        );
        if added_all
            && dns_failures < DNS_FAILURES
            && !served_if(dns, &zone, &value_name, RecordType::TXT, data).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers do not serve the values at {value_name}"),
            );
        }
        let all: Vec<&Txt> = values.iter().chain([&shared]).collect();
        for (index, value) in all.iter().enumerate() {
            let expected = if index + 1 == all.len() {
                RemoveOutcome::RrsetDeleted
            } else {
                RemoveOutcome::Removed
            };
            let removed = live_remove(TEST, &client, &zone, &value_name, value, expected).await;
            eprintln!("live: {TEST}: remove value {index} at {value_name}: {removed:?}");
            note(
                !added_all || matches!(&removed, Ok(outcome) if *outcome == expected),
                format!("remove value {index} at {value_name}: {removed:?}"),
            );
        }
        let read = client.get_rrset(&zone, &value_name, RecordType::TXT).await;
        note(
            matches!(read, Ok(None)),
            format!("after the removals {value_name} TXT reads {read:?}"),
        );
        if dns_failures < DNS_FAILURES
            && !served_if(dns, &zone, &value_name, RecordType::TXT, Vec::new()).await
        {
            dns_failures += 1;
            note(
                false,
                format!("the name servers still serve {value_name} TXT"),
            );
        }
    }
    // A value operation on the set the record level wrote.
    if let Some(txt_set) = written
        .iter()
        .find(|w| w.name() == &txt_name && w.rtype() == RecordType::TXT)
        .cloned()
    {
        let joined = txt(&format!("zw-live-{tag}-joined"));
        let mark = requests.mark();
        let added = live_add(
            TEST,
            &client,
            &zone,
            &txt_name,
            &joined,
            AddOutcome::Appended,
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
        let mut with = txt_set.records().to_vec();
        with.push(joined.to_data().unwrap());
        note(
            matches!(&read, Ok(Some(read)) if read.records().len() == with.len()
                && with.iter().all(|r| read.contains(r))),
            "the TXT set does not hold its values and the added one".to_owned(),
        );
        if dns_failures < DNS_FAILURES
            && !served_if(dns, &zone, &txt_name, RecordType::TXT, with).await
        {
            dns_failures += 1;
            note(
                false,
                "the name servers do not serve the TXT set with the added value".to_owned(),
            );
        }
        let mark = requests.mark();
        let removed = live_remove(
            TEST,
            &client,
            &zone,
            &txt_name,
            &joined,
            RemoveOutcome::Removed,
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
            matches!(&read, Ok(Some(read)) if read == &txt_set),
            format!("after the removal the TXT set reads {read:?}"),
        );
    }

    // 8a. The TXT strings kept (`TESTING_PROVIDERS.md`, section 6, item 12), at a name of
    // their own, deleted by the step.
    for finding in common::live::kept_txt(
        TEST,
        &client,
        &zone,
        &common::live::kept_txt_name(&base),
        &common::live::kept_txt_forms(255)
            .into_iter()
            .chain([
                CharacterStrings::new(["a", "", "b"]).unwrap(),
                CharacterStrings::new(["", "x"]).unwrap(),
                CharacterStrings::new(["a".repeat(255)]).unwrap(),
                CharacterStrings::new(["a".repeat(255), "b".repeat(255), "x".to_owned()]).unwrap(),
                CharacterStrings::new(["a ", "b"]).unwrap(),
            ])
            .collect::<Vec<_>>(),
        (LIVE_TTL, LIVE_RAISED_TTL),
        dns,
        || requests.mark(),
        |mark| requests.wrote(mark),
    )
    .await
    {
        note(false, finding);
    }

    // 9. Deletes, and a read at once after each.
    for set in &written {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        if name == &txt_name && rtype == RecordType::TXT {
            // Two clients that do not share a lock: both read the rrset, both delete
            // it, and the slower one is answered that it is not there.
            let (a, b) = tokio::join!(
                client.delete_rrset(&zone, name, rtype, Expect::Any),
                other.delete_rrset(&zone, name, rtype, Expect::Any),
            );
            eprintln!(
                "live: {TEST}: two deletes of {name} {rtype} at once: {a:?} and {b:?}, \
                 sent {}",
                requests.sent(mark)
            );
            let done = |o: &Result<DeleteOutcome, Error>| {
                matches!(o, Ok(DeleteOutcome::Deleted | DeleteOutcome::NotPresent))
            };
            note(
                done(&a) && done(&b),
                format!("two deletes of {name} {rtype} at once: {a:?} and {b:?}"),
            );
        } else {
            // The values as they are now, whatever TTL the steps above left.
            let expected = set.clone().with_ttl(None);
            let outcome = live_delete(
                TEST,
                &client,
                &zone,
                name,
                rtype,
                Expect::Matches(&expected),
            )
            .await;
            eprintln!(
                "live: {TEST}: delete {name} {rtype}: {outcome:?}, sent {}",
                requests.sent(mark)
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
    for set in written.iter().filter(|s| askable(s.rtype())) {
        let (name, rtype) = (set.name(), set.rtype());
        if dns_failures >= DNS_FAILURES {
            note(
                false,
                format!("the absence of {name} {rtype} was not asked at the name servers"),
            );
            continue;
        }
        if !served_if(dns, &zone, name, rtype, Vec::new()).await {
            dns_failures += 1;
            note(
                false,
                format!("the name servers still serve {name} {rtype} after its delete"),
            );
        }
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
            let outcome = live_set(
                TEST,
                &client,
                &zone,
                set,
                Expect::Absent,
                SetOutcome::Created,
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
        eprintln!("live: {TEST}: experiment: {name} A, asked for before it existed");
        let wait = Duration::from_secs(300);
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
            let outcome =
                live_delete(TEST, &client, &zone, set.name(), set.rtype(), Expect::Any).await;
            note(
                matches!(outcome, Ok(DeleteOutcome::Deleted)),
                format!("experiment: delete {} A: {outcome:?}", set.name()),
            );
        }
    }
    failed
}

/// The twin of `live_selectel_v2_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2):
/// the same items against the mock, without the name servers. Every item holds, and after the
/// cleanup nothing is left under the labels.
#[tokio::test]
async fn selectel_v2_assumptions_steps_hold_against_the_mock() {
    let (mock, _) = setup().await;
    // The zone's own SOA and NS, as the live zone has them (the SOA in the form the API stated
    // on 2026-12-08).
    mock.control().insert_rrset(
        "example.org",
        "example.org",
        "SOA",
        3600,
        &["a.ns.example.net. support.example.net. 2026121337 10800 3600 604800 60"],
    );
    mock.control().insert_rrset(
        "example.org",
        "example.org",
        "NS",
        3600,
        &["a.ns.example.net.", "b.ns.example.net."],
    );
    let build = || {
        Arc::new(
            AnyProvider::from_json(
                ProviderId::SelectelV2,
                &settings_json(&mock),
                &SecretString::from(serde_json::json!({ "password": PASSWORD }).to_string()),
                &context(),
            )
            .unwrap(),
        )
    };
    let client = build();
    let plan = Plan::new(&zone(), "zwlive", "0123456789abcdef", "fedcba9876543210");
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
        client
            .delete_rrset(&zone(), name, *rtype, Expect::Any)
            .await
            .unwrap();
    }
    let labels = [
        plan.base.clone(),
        plan.experiment[0].name().parent().unwrap(),
    ];
    let left: Vec<String> = client
        .list_rrsets(&zone())
        .await
        .unwrap()
        .rrsets
        .iter()
        .filter(|set| labels.iter().any(|label| set.name().is_within(label)))
        .map(|set| format!("{} {}", set.name(), set.rtype()))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}
