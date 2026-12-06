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
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome,
    SkipReason, Txt,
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
            Some(zonewright::RrsetTtl::from_secs(30).unwrap()),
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

/// The API's `name` filter matches substrings: a longer name that contains ours is listed too
/// and must be left alone.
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
    // The listing filter is sent in the documented form: the name without the trailing dot.
    let read = mock.log().matching(Some("GET"), RRSETS).pop().unwrap();
    let query = read.query.unwrap();
    assert!(
        query.contains("name=_acme-challenge.example.org&"),
        "{query}"
    );
    assert!(query.contains("rrset_types=TXT"), "{query}");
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
        (with("ttl", serde_json::json!(30)), password.clone(), "ttl"),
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
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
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

/// The TTL range of the API, inclusive, is checked before any request.
#[tokio::test]
async fn selectel_v2_record_ttl_bounds() {
    let (mock, client) = setup().await;
    for ttl in [59, 604_801] {
        let set = rrset(REC, RecordType::A, Some(ttl), &["192.0.2.1"]);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{ttl}: {e:?}");
    }
    assert!(mock.log().is_empty());
    for ttl in [60, 604_800] {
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
        (RecordType::CNAME, "a\\.b.example.net."),
        (RecordType::MX, "10 a\\.b.example.net."),
        (RecordType::HTTPS, "1 a\\.b.example.net. alpn=\"h2\""),
        (RecordType::HTTPS, "1 . alpn=\"h-2\""),
        (RecordType::HTTPS, "1 . alpn=\"a\\\\,b\""),
        (RecordType::SVCB, "1 svc.example.net. key667=\"x y\""),
        (RecordType::SVCB, "1 svc.example.net. key667=\"\\000\""),
        (
            RecordType::SVCB,
            "1 svc.example.net. mandatory=key667 key667=\"x\"",
        ),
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
    let held = "1 . alpn=h-2";
    control.insert_rrset("example.org", REC, "HTTPS", 600, &[held]);
    let both = rrset(
        REC,
        RecordType::HTTPS,
        None,
        &["1 . alpn=\"h-2\"", "2 svc.example.net. port=8443"],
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
        // The forms of the second probe: accepted by the live API as written here.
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

/// The client writes TTLs in the documented range, 60 to 604800. The live API accepted an
/// update with TTL 59 (observed 2026-12-06), so an rrset can state less: it is read as stated,
/// and a write that asks for no TTL keeps it.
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
    // What the client is asked to write stays within the documented range.
    let low = rrset(REC, RecordType::A, Some(59), &["192.0.2.1"]);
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

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------

/// The connection check and the listings; writes nothing (`common::live::read_only`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_selectel_v2_read_only() {
    common::live::read_only(ProviderId::SelectelV2).await;
}

/// A zone the account does not hold, an AAAA and an NS set, the bounds of the TTL
/// (`common::live::probes`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_selectel_v2_probes() {
    common::live::probes(ProviderId::SelectelV2).await;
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

/// Adds and removes two values under a generated label in the zone the maintainer names, and
/// removes exactly what it added afterwards, also when the body failed. The record-level round
/// trip is `live_selectel_v2_record_round_trip`.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_selectel_v2_add_and_remove() {
    common::live::log();
    let settings = live_env("ZONEWRIGHT_LIVE_SELECTEL_V2_SETTINGS");
    let credentials = live_env("ZONEWRIGHT_LIVE_SELECTEL_V2_CREDENTIALS");
    let zone = dn(&live_env("ZONEWRIGHT_LIVE_SELECTEL_V2_ZONE"));
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = Arc::new(
        AnyProvider::from_json(
            ProviderId::SelectelV2,
            &settings,
            &SecretString::from(credentials),
            &ctx,
        )
        .unwrap(),
    );
    let tag = random_u64();
    let name = zone.prepend(&format!("_zw-live-{tag:016x}")).unwrap();
    common::live::announce("add_and_remove", &[&name]);
    let values = [
        txt(&format!("zw-live-{tag:016x}-a")),
        txt(&format!("zw-live-{tag:016x}-b")),
    ];

    let body = {
        let (client, zone, name, values) =
            (client.clone(), zone.clone(), name.clone(), values.clone());
        tokio::spawn(async move {
            let report = client.check([&zone]).await.unwrap();
            assert!(report.zones[0].found, "{report:?}");
            let [a, b] = &values;
            assert_eq!(
                client.add_txt_value(&zone, &name, a, None).await.unwrap(),
                AddOutcome::Created
            );
            assert_eq!(
                client.add_txt_value(&zone, &name, b, None).await.unwrap(),
                AddOutcome::Appended
            );
            assert_eq!(
                client.add_txt_value(&zone, &name, b, None).await.unwrap(),
                AddOutcome::AlreadyPresent
            );
            assert_eq!(
                client.remove_txt_value(&zone, &name, a).await.unwrap(),
                RemoveOutcome::Removed
            );
            assert_eq!(
                client.remove_txt_value(&zone, &name, a).await.unwrap(),
                RemoveOutcome::NotPresent
            );
            assert_eq!(
                client.remove_txt_value(&zone, &name, b).await.unwrap(),
                RemoveOutcome::RrsetDeleted
            );
        })
    };
    let mut outcome = body.await;

    // Probe: what the API answers to a create of an rrset that exists. Two clients on separate
    // contexts (so the name lock does not serialize them) add to a fresh name at once; both
    // read "no rrset", and the second create meets the first one's rrset. The client must
    // never report both as created with a value lost, and a refusal must be `Conflict`.
    let probe = zone.prepend(&format!("_zw-live-{tag:016x}-probe")).unwrap();
    let probe_values = [
        txt(&format!("zw-live-{tag:016x}-p")),
        txt(&format!("zw-live-{tag:016x}-q")),
    ];
    if outcome.is_ok() {
        let other_ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
        let settings = live_env("ZONEWRIGHT_LIVE_SELECTEL_V2_SETTINGS");
        let credentials = live_env("ZONEWRIGHT_LIVE_SELECTEL_V2_CREDENTIALS");
        let second = AnyProvider::from_json(
            ProviderId::SelectelV2,
            &settings,
            &SecretString::from(credentials),
            &other_ctx,
        )
        .unwrap();
        let (a, b) = tokio::join!(
            client.add_txt_value(&zone, &probe, &probe_values[0], None),
            second.add_txt_value(&zone, &probe, &probe_values[1], None),
        );
        eprintln!("duplicate-create probe: {a:?} / {b:?}");
        let probe_body = tokio::spawn({
            let (client, zone, probe, probe_values) = (
                client.clone(),
                zone.clone(),
                probe.clone(),
                probe_values.clone(),
            );
            async move {
                assert!(
                    !(matches!(a, Ok(AddOutcome::Created)) && matches!(b, Ok(AddOutcome::Created))),
                    "both creates reported success: the API accepted a duplicate create"
                );
                for result in [&a, &b] {
                    if let Err(e) = result {
                        assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
                    }
                }
                // Repeating the refused add converges; both values end up published.
                for value in &probe_values {
                    client
                        .add_txt_value(&zone, &probe, value, None)
                        .await
                        .unwrap();
                }
            }
        });
        outcome = probe_body.await;
    }

    // Cleanup: exactly the values this test added, with the value operations.
    let mut cleanup = Vec::new();
    for value in &values {
        if let Err(e) = client.remove_txt_value(&zone, &name, value).await {
            cleanup.push(format!("{e}"));
        }
    }
    for value in &probe_values {
        if let Err(e) = client.remove_txt_value(&zone, &probe, value).await {
            cleanup.push(format!("{e}"));
        }
    }
    if !cleanup.is_empty() {
        eprintln!("cleanup failed: {cleanup:?}");
    }
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}

/// A record-level round trip on names the test generates (`_zw-live-<random>-rr` and `-cn`
/// below the zone the maintainer names): A with a TTL, TXT with spaces and more than 255
/// characters, and a CNAME whose target lies in the zone, written absolute with the trailing dot
/// (the read-back shows how the API spells names inside values). Created with `Expect::Absent`,
/// read back, `Unchanged` when written again, listed, replaced under `Expect::Matches`; the
/// rrsets are deleted afterwards, also when the body failed, and only while they hold nothing
/// but what the test wrote.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_selectel_v2_record_round_trip() {
    common::live::log();
    let settings = live_env("ZONEWRIGHT_LIVE_SELECTEL_V2_SETTINGS");
    let credentials = live_env("ZONEWRIGHT_LIVE_SELECTEL_V2_CREDENTIALS");
    let zone = dn(&live_env("ZONEWRIGHT_LIVE_SELECTEL_V2_ZONE"));
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = Arc::new(
        AnyProvider::from_json(
            ProviderId::SelectelV2,
            &settings,
            &SecretString::from(credentials),
            &ctx,
        )
        .unwrap(),
    );
    let tag = random_u64();
    let outcome: Result<(), tokio::task::JoinError>;
    let cname_name = zone.prepend(&format!("_zw-live-{tag:016x}-cn")).unwrap();
    let cname_set = RrSet::new(
        cname_name.clone(),
        RecordType::CNAME,
        None,
        [RecordData::parse(
            RecordType::CNAME,
            &format!("_zw-live-{tag:016x}-rr.{}", zone.without_dot()),
        )
        .unwrap()],
    )
    .unwrap();
    // A round trip of A, TXT and CNAME rrsets on fresh names of the test's own. The
    // cleanup deletes exactly these rrsets, under an expectation that they hold only what the
    // test wrote, so nothing written by anyone else is removed.
    let records = zone.prepend(&format!("_zw-live-{tag:016x}-rr")).unwrap();
    common::live::announce("record_round_trip", &[&records, &cname_name]);
    let a_set = RrSet::new(
        records.clone(),
        RecordType::A,
        Some(RrsetTtl::from_secs(120).unwrap()),
        [
            rd(RecordType::A, "192.0.2.1"),
            rd(RecordType::A, "192.0.2.2"),
        ],
    )
    .unwrap();
    let txt_set = RrSet::new(
        records.clone(),
        RecordType::TXT,
        None,
        [
            Txt::new(format!("zw-live {tag:016x} with spaces"))
                .unwrap()
                .to_data()
                .unwrap(),
            Txt::new("z".repeat(300)).unwrap().to_data().unwrap(),
        ],
    )
    .unwrap();
    {
        let record_body = tokio::spawn({
            let (client, zone, records, a_set, txt_set) = (
                client.clone(),
                zone.clone(),
                records.clone(),
                a_set.clone(),
                txt_set.clone(),
            );
            let (cname_name, cname_set) = (cname_name.clone(), cname_set.clone());
            async move {
                assert_eq!(
                    client
                        .set_rrset(&zone, &a_set, Expect::Absent)
                        .await
                        .unwrap(),
                    SetOutcome::Created
                );
                assert_eq!(
                    client
                        .set_rrset(&zone, &txt_set, Expect::Absent)
                        .await
                        .unwrap(),
                    SetOutcome::Created
                );
                let read = client
                    .get_rrset(&zone, &records, RecordType::A)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(read, a_set);
                let read = client
                    .get_rrset(&zone, &records, RecordType::TXT)
                    .await
                    .unwrap()
                    .unwrap();
                assert!(read.same_records(&txt_set), "{read:?}");
                assert_eq!(
                    client.set_rrset(&zone, &a_set, Expect::Any).await.unwrap(),
                    SetOutcome::Unchanged
                );
                let listing = client.list_rrsets(&zone).await.unwrap();
                assert!(listing.rrsets.contains(&a_set));
                eprintln!("record-level probe: skipped {:?}", listing.skipped);
                let replaced = RrSet::new(
                    records.clone(),
                    RecordType::A,
                    None,
                    [rd(RecordType::A, "192.0.2.3")],
                )
                .unwrap();
                assert_eq!(
                    client
                        .set_rrset(&zone, &replaced, Expect::Matches(&a_set))
                        .await
                        .unwrap(),
                    SetOutcome::Replaced
                );
                let e = client
                    .set_rrset(&zone, &a_set, Expect::Matches(&a_set))
                    .await
                    .unwrap_err();
                assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
                // A name inside a value, written absolute with the dot: read back canonical
                // (a spelling without the dot would read as non-canonical data and fail here).
                assert_eq!(
                    client
                        .set_rrset(&zone, &cname_set, Expect::Absent)
                        .await
                        .unwrap(),
                    SetOutcome::Created
                );
                let read = client
                    .get_rrset(&zone, &cname_name, RecordType::CNAME)
                    .await
                    .unwrap()
                    .unwrap();
                eprintln!("record-level probe: CNAME read back as {read:?}");
                assert!(read.same_records(&cname_set), "{read:?}");
                assert_eq!(
                    client
                        .set_rrset(&zone, &cname_set, Expect::Any)
                        .await
                        .unwrap(),
                    SetOutcome::Unchanged
                );
            }
        });
        outcome = record_body.await;
    }

    let mut cleanup = Vec::new();
    // The record-level rrsets: deleted only while they hold nothing but what the test wrote.
    for rtype in [RecordType::A, RecordType::TXT] {
        match client.get_rrset(&zone, &records, rtype).await {
            Ok(Some(current)) => {
                let ours = [
                    a_set.records(),
                    txt_set.records(),
                    &[rd(RecordType::A, "192.0.2.3")],
                ];
                if current
                    .records()
                    .iter()
                    .all(|r| ours.iter().any(|set| set.contains(r)))
                {
                    if let Err(e) = client
                        .delete_rrset(&zone, &records, rtype, Expect::Matches(&current))
                        .await
                    {
                        cleanup.push(format!("{e}"));
                    }
                } else {
                    cleanup.push(format!("{rtype} at the test's name holds foreign records"));
                }
            }
            Ok(None) => {}
            Err(e) => cleanup.push(format!("{e}")),
        }
    }
    match client
        .get_rrset(&zone, &cname_name, RecordType::CNAME)
        .await
    {
        Ok(Some(current)) if current.same_records(&cname_set) => {
            if let Err(e) = client
                .delete_rrset(
                    &zone,
                    &cname_name,
                    RecordType::CNAME,
                    Expect::Matches(&current),
                )
                .await
            {
                cleanup.push(format!("{e}"));
            }
        }
        Ok(Some(_)) => cleanup.push("the CNAME at the test's name holds foreign data".into()),
        Ok(None) => {}
        Err(e) => cleanup.push(format!("{e}")),
    }
    if !cleanup.is_empty() {
        eprintln!("cleanup failed: {cleanup:?}");
    }
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}

/// What the client took from the live API on 2026-12-06, exercised through the client itself,
/// on names the test generates (`_zw-live-<random>-<what>` below the zone the maintainer
/// names):
///
/// - TXT values with a quote, a backslash, a space and text outside ASCII, and one of 300
///   octets, as one rrset through `set_rrset`, and one by one through `add_txt_value` and
///   `remove_txt_value`;
/// - DNAME, HTTPS and SVCB sets in the forms the client writes, each form in an rrset of its
///   own so that a refusal names it, and a CAA set with an escaped quote inside a value.
///
/// The run of 2026-12-06 passed with the sets up to `svcb-bare`. The sets after it were added
/// since: `https-more` and `caa` hold forms the API accepted in a plain request of that day,
/// and `https-nodef`, `https-ech` and `https-key` hold the three forms that are written on the
/// strength of the spelling the API stated in a refusal (`parsed as '1 . alpn=h2
/// no-default-alpn'`, `ech="..."`, `key65000="abc"`) and that no request has shown accepted.
///
/// Each set is read back equal, `Unchanged` when written again, and served by every
/// authoritative name server (`common::live::dns`). Everything is removed afterwards, also when
/// the body failed: the rrsets only while they hold exactly what the test wrote, the TXT values
/// one by one.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_selectel_v2_assumptions() {
    use common::live::Dns;

    let id = ProviderId::SelectelV2;
    let (client, zone) = common::live::client(id);
    let tag = random_u64();
    let label = |what: &str| {
        zone.prepend(&format!("_zw-live-{tag:016x}-{what}"))
            .unwrap()
    };
    let values = [
        txt(&format!("zw-live {tag:016x} say \"hi\"")),
        txt(&format!("zw-live-{tag:016x}-back\\slash")),
        txt(&format!("zw-live-{tag:016x}-юникод-café")),
        txt(&"z".repeat(300)),
    ];
    let data: Vec<RecordData> = values.iter().map(|v| v.to_data().unwrap()).collect();
    let value_name = label("val");
    let sets = [
        RrSet::new(label("txt"), RecordType::TXT, None, data.clone()).unwrap(),
        RrSet::new(
            label("dname"),
            RecordType::DNAME,
            None,
            [rd(RecordType::DNAME, "target.example.net.")],
        )
        .unwrap(),
        RrSet::new(
            label("https"),
            RecordType::HTTPS,
            None,
            [rd(
                RecordType::HTTPS,
                "1 svc.example.net. alpn=\"h2,h3\" port=8443 ipv4hint=192.0.2.1",
            )],
        )
        .unwrap(),
        RrSet::new(
            label("https-dot"),
            RecordType::HTTPS,
            None,
            [rd(RecordType::HTTPS, "1 . alpn=\"h2\"")],
        )
        .unwrap(),
        RrSet::new(
            label("svcb"),
            RecordType::SVCB,
            None,
            [rd(RecordType::SVCB, "1 svc.example.net. port=443")],
        )
        .unwrap(),
        RrSet::new(
            label("svcb-alias"),
            RecordType::SVCB,
            None,
            [rd(RecordType::SVCB, "0 alias.example.net.")],
        )
        .unwrap(),
        RrSet::new(
            label("svcb-bare"),
            RecordType::SVCB,
            None,
            [rd(RecordType::SVCB, "2 svc.example.net.")],
        )
        .unwrap(),
        RrSet::new(
            label("https-more"),
            RecordType::HTTPS,
            None,
            [
                rd(
                    RecordType::HTTPS,
                    "1 . mandatory=alpn alpn=\"http/1.1,h2\" ipv4hint=192.0.2.1,192.0.2.2",
                ),
                rd(RecordType::HTTPS, "2 . ipv6hint=2001:db8::1,2001:db8::2"),
            ],
        )
        .unwrap(),
        RrSet::new(
            label("caa"),
            RecordType::CAA,
            None,
            [
                rd(
                    RecordType::CAA,
                    "0 issue \"ca.example.net; account=\\\"x\\\"\"",
                ),
                rd(RecordType::CAA, "128 issuewild \";\""),
            ],
        )
        .unwrap(),
        RrSet::new(
            label("https-nodef"),
            RecordType::HTTPS,
            None,
            [rd(RecordType::HTTPS, "1 . alpn=\"h2\" no-default-alpn")],
        )
        .unwrap(),
        RrSet::new(
            label("https-ech"),
            RecordType::HTTPS,
            None,
            [rd(
                RecordType::HTTPS,
                "1 . ech=AEX+DQBBtgAgACAAAQABAAEAA3d3dwAA",
            )],
        )
        .unwrap(),
        RrSet::new(
            label("https-key"),
            RecordType::HTTPS,
            None,
            [rd(RecordType::HTTPS, "1 . key65000=\"abc\"")],
        )
        .unwrap(),
    ];
    let mut names: Vec<&DomainName> = sets.iter().map(RrSet::name).collect();
    names.push(&value_name);
    common::live::announce("assumptions", &names);

    let body = tokio::spawn({
        let (client, zone, sets, values, data, value_name) = (
            client.clone(),
            zone.clone(),
            sets.clone(),
            values.clone(),
            data.clone(),
            value_name.clone(),
        );
        async move {
            // Record level: each set created, read back equal, unchanged on a repeat, served.
            for set in &sets {
                let (name, rtype) = (set.name(), set.rtype());
                let created = client.set_rrset(&zone, set, Expect::Absent).await;
                eprintln!("live: assumptions: set {name} {rtype}: {created:?}");
                assert_eq!(created.unwrap(), SetOutcome::Created, "{name} {rtype}");
                let read = client.get_rrset(&zone, name, rtype).await.unwrap().unwrap();
                eprintln!("live: assumptions: read {name} {rtype}: {read:?}");
                assert!(read.same_records(set), "{name} {rtype}: {read:?}");
                assert_eq!(
                    client.set_rrset(&zone, set, Expect::Any).await.unwrap(),
                    SetOutcome::Unchanged,
                    "{name} {rtype}"
                );
                common::live::dns(id, &zone, name, rtype, Dns::Exact(set.records().to_vec())).await;
            }
            let listing = client.list_rrsets(&zone).await.unwrap();
            for set in &sets {
                assert!(
                    listing
                        .rrsets
                        .iter()
                        .any(|listed| listed.name() == set.name()
                            && listed.rtype() == set.rtype()
                            && listed.same_records(set)),
                    "{} {} is not in the listing",
                    set.name(),
                    set.rtype()
                );
            }
            for set in &sets {
                assert_eq!(
                    client
                        .delete_rrset(&zone, set.name(), set.rtype(), Expect::Matches(set))
                        .await
                        .unwrap(),
                    DeleteOutcome::Deleted,
                    "{} {}",
                    set.name(),
                    set.rtype()
                );
            }

            // TXT value operations with the same values.
            for (index, value) in values.iter().enumerate() {
                let added = client.add_txt_value(&zone, &value_name, value, None).await;
                eprintln!("live: assumptions: add value {index}: {added:?}");
                let expected = if index == 0 {
                    AddOutcome::Created
                } else {
                    AddOutcome::Appended
                };
                assert_eq!(added.unwrap(), expected, "value {index}");
                assert_eq!(
                    client
                        .add_txt_value(&zone, &value_name, value, None)
                        .await
                        .unwrap(),
                    AddOutcome::AlreadyPresent,
                    "value {index}"
                );
            }
            let read = client
                .get_rrset(&zone, &value_name, RecordType::TXT)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(read.records().len(), data.len(), "{read:?}");
            assert!(data.iter().all(|d| read.records().contains(d)), "{read:?}");
            common::live::dns(
                id,
                &zone,
                &value_name,
                RecordType::TXT,
                Dns::Exact(data.clone()),
            )
            .await;
            for (index, value) in values.iter().enumerate() {
                let expected = if index + 1 == values.len() {
                    RemoveOutcome::RrsetDeleted
                } else {
                    RemoveOutcome::Removed
                };
                assert_eq!(
                    client
                        .remove_txt_value(&zone, &value_name, value)
                        .await
                        .unwrap(),
                    expected,
                    "value {index}"
                );
            }
            common::live::dns(id, &zone, &value_name, RecordType::TXT, Dns::Exact(vec![])).await;
        }
    });
    let outcome = body.await;

    // Cleanup: the rrsets only while they hold exactly what the test wrote; the values of the
    // value operations one by one.
    let mut cleanup = Vec::new();
    for set in &sets {
        let (name, rtype) = (set.name(), set.rtype());
        match client.get_rrset(&zone, name, rtype).await {
            Ok(Some(current)) if current.same_records(set) => {
                if let Err(e) = client
                    .delete_rrset(&zone, name, rtype, Expect::Matches(&current))
                    .await
                {
                    cleanup.push(format!("{name} {rtype}: {e}"));
                }
            }
            Ok(Some(_)) => cleanup.push(format!("{name} {rtype} holds foreign records")),
            Ok(None) => {}
            Err(e) => cleanup.push(format!("{name} {rtype}: {e}")),
        }
    }
    for value in &values {
        if let Err(e) = client.remove_txt_value(&zone, &value_name, value).await {
            cleanup.push(format!("{value_name} TXT: {e}"));
        }
    }
    common::live::report_cleanup("assumptions", &cleanup);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
    assert!(cleanup.is_empty(), "cleanup failed: {cleanup:?}");
}
