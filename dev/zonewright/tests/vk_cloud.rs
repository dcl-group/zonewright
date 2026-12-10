//! Tests of the VK Cloud client (`vk_cloud`) against its mock.
#![cfg(feature = "vk_cloud")]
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
use zonewright::providers::vk_cloud::{VkCloud, VkCloudConfig, VkCloudCredentials};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome,
    SkipReason, SoaField, SoaFields, TargetName, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::axum;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::echo::{DEFAULT_ISSUED_TOKEN, EchoServer, Echoed, Render};
use zonewright_mock::vk_cloud::{PROJECT, Seed, SeedZone, VkCloudMock};

use common::echo::{CANARY_KEY, CANARY_PASSWORD, LogCapture, REDACTED, assert_clean, dialects};
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The password of the standard seed's user.
const PASSWORD: &str = "test-only-password";

/// The user of the standard seed.
const USER: &str = "dns@example.test";

/// The owner name most tests write to, and its name relative to the zone.
const NAME: &str = "_acme-challenge.example.org";
const REL: &str = "_acme-challenge";

/// The zone most tests use.
const ZONE: &str = "example.org";

/// Fault patterns of the mock's paths. `TXT` also matches the listing path (`*` matches an
/// empty segment), so it is only used with `DELETE`.
const ZONES: &str = "/public-dns/v2/dns/";
const TXTS: &str = "/public-dns/v2/dns/*/txt/";
const TXT: &str = "/public-dns/v2/dns/*/txt/*";
const TOKENS: &str = "/identity/v3/auth/tokens";

fn zone() -> DomainName {
    dn(ZONE)
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// Settings for the standard seed, pointed at `mock`.
fn settings(mock: &VkCloudMock) -> VkCloudConfig {
    let mut config = VkCloudConfig::new(PROJECT.into(), USER.into());
    config.dns_url = mock.dns_url();
    config.identity_url = mock.identity_url();
    config
}

fn credentials(password: &str) -> VkCloudCredentials {
    VkCloudCredentials::new(SecretString::from(password.to_owned()))
}

fn client_with(mock: &VkCloudMock, password: &str, ctx: &Context) -> VkCloud {
    VkCloud::new(settings(mock), credentials(password), ctx).unwrap()
}

async fn setup() -> (VkCloudMock, VkCloud) {
    setup_with(Seed::standard()).await
}

async fn setup_with(seed: Seed) -> (VkCloudMock, VkCloud) {
    let mock = VkCloudMock::start(seed).await;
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
fn writes(mock: &VkCloudMock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), TXTS) + log.count(Some("DELETE"), TXT)
}

/// The values at [`NAME`] as the mock holds them.
fn values(mock: &VkCloudMock) -> Vec<String> {
    mock.control().txt_values(ZONE, REL)
}

/// The settings JSON of `from_json` for the standard seed.
fn settings_json(mock: &VkCloudMock) -> String {
    serde_json::json!({
        "project_id": PROJECT,
        "username": USER,
        "dns_url": mock.dns_url(),
        "identity_url": mock.identity_url(),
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

assert_not_impl!(VkCloud: std::fmt::Display, serde::Serialize);
assert_not_impl!(VkCloudCredentials: std::fmt::Display, serde::Serialize);

/// The user name the client sends next to the password is registered for redaction, as other
/// clients register their login: an identity service that quotes it back (here an e-mail
/// address) does not put it into the error.
#[tokio::test]
async fn vk_cloud_user_name_never_reaches_an_error() {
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

/// What an echo round does for its write.
#[derive(Clone, Copy, Debug)]
enum Write {
    Add,
    Remove,
}

/// `check` and a write against an echo that quotes every request back, for every dialect: no
/// canary and no issued token in any error, `ZoneCheck::detail` or `Debug`, and the write's
/// error shows the redaction. Three kinds of pass per dialect: the API echoes reads (the issued
/// token in `X-Auth-Token`), the identity service echoes (the password in the token request),
/// and the listings answer normally so that the write itself reaches the echo: a create (no
/// record of ours) and a delete (the listing holds our value).
#[tokio::test]
async fn vk_cloud_secret_echo() {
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
            echo_round(&label, &client, Write::Add, &secrets).await;
            assert!(echo.api_requests() > 0, "{label}: the API was not reached");
            assert!(echo.token_requests() > 0, "{label}: no token was issued");

            let label = format!("{} {:?} {status} identity", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status).token_path("/no-token-endpoint"));
            let client = echo_client(&echo, &echo.url("/identity/v3"), &ctx);
            echo_round(&label, &client, Write::Add, &secrets).await;
            assert!(
                echo.log().count(Some("POST"), TOKENS) > 0,
                "{label}: the identity service was not reached"
            );
        }
        for status in [400, 403, 409, 500] {
            for write in [Write::Add, Write::Remove] {
                // A 5xx to a delete by identifier is repeated by the transport, with back-off:
                // it adds time and no coverage.
                if status == 500 && matches!(write, Write::Remove) {
                    continue;
                }
                let label = format!(
                    "{} {:?} {status} write {write:?}",
                    dialect.name, dialect.spelling
                );
                echo.reset(dialect.echo(status).render_under(
                    "/public-dns/v2/dns",
                    listings_then(dialect.render.clone(), matches!(write, Write::Remove)),
                ));
                let client = echo_client(&echo, &echo.token_url(), &ctx);
                echo_round(&label, &client, write, &secrets).await;
                let (method, path) = match write {
                    Write::Add => ("POST", TXTS),
                    Write::Remove => ("DELETE", TXT),
                };
                assert_eq!(
                    echo.log().count(Some(method), path),
                    1,
                    "{label}: the write did not reach the echo"
                );
            }
        }
    }
}

/// A renderer that answers the zone and TXT listings like the API (one zone; a foreign value,
/// and `v1` when `with_ours`) and every other request with `errors`.
fn listings_then(errors: Render, with_ours: bool) -> Render {
    Arc::new(move |e: &Echoed| {
        if e.method != Method::GET {
            return errors(e);
        }
        let body = if e.path.ends_with("/dns/") {
            serde_json::json!([{
                "uuid": "00000000-0000-4000-8000-000000000001",
                "tenant": PROJECT,
                "zone": ZONE,
                "status": "active"
            }])
        } else {
            let record = |id: &str, content: &str| {
                serde_json::json!({
                    "uuid": id,
                    "name": REL,
                    "dns": "/v2/dns/00000000-0000-4000-8000-000000000001",
                    "content": content,
                    "ttl": 60
                })
            };
            let mut records = vec![record("00000000-0000-4000-8000-000000000010", "foreign")];
            if with_ours {
                records.push(record("00000000-0000-4000-8000-000000000011", "v1"));
            }
            serde_json::Value::Array(records)
        };
        (StatusCode::OK, axum::Json(body)).into_response()
    })
}

fn echo_client(echo: &EchoServer, identity_url: &str, ctx: &Context) -> VkCloud {
    let mut config = VkCloudConfig::new(PROJECT.into(), USER.into());
    config.dns_url = echo.url("/public-dns/v2/dns");
    config.identity_url = identity_url.to_owned();
    VkCloud::new(config, credentials(CANARY_PASSWORD), ctx).unwrap()
}

async fn echo_round(label: &str, client: &VkCloud, write: Write, secrets: &[&str]) {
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
        assert_clean(label, text, secrets);
    }
}

/// A `TRACE` capture over a success, a renewed token, repeated 401s, a 500 and a wrong
/// password: the transport's events are there, and no canary and no issued token is.
#[tokio::test(flavor = "current_thread")]
async fn vk_cloud_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.users[0].password = CANARY_PASSWORD.into();
    let mock = VkCloudMock::start(seed).await;
    let client = client_with(&mock, CANARY_PASSWORD, &context());
    let mut texts = Vec::new();

    add(&client, "v1").await.unwrap();
    mock.control().revoke_tokens();
    add(&client, "v2").await.unwrap();

    mock.faults()
        .push(Fault::on("GET", TXTS).always().status(401));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?}"));
    mock.faults().clear();

    mock.faults().push(Fault::on("POST", TXTS).status(500));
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
    let tokens = mock.control().issued_tokens();
    assert!(tokens.len() >= 2);
    let mut secrets = vec![CANARY_PASSWORD, CANARY_KEY];
    secrets.extend(tokens.iter().map(String::as_str));
    for text in &texts {
        assert_clean("vk_cloud logs and errors", text, &secrets);
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request, token requests included: another
/// zone, a name that merely ends with the zone's text, the zone's text inside another name, and
/// a sibling zone.
#[tokio::test]
async fn vk_cloud_name_outside_zone_sends_nothing() {
    let (mock, client) = setup().await;
    let value = txt("v1");
    for (zone, name) in [
        ("example.org", "example.net"),
        ("example.org", "badexample.org"),
        ("example.org", "example.org.evil.net"),
        ("example.org", "acme.test.evil"),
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
    assert_eq!(mock.control().tokens_issued(), 0);
    assert!(mock.control().records().is_empty());
}

/// `Created`, `Appended` for a second value (the apex and the wildcard of one certificate share
/// a name), then `AlreadyPresent` without a write; one token for all of it.
#[tokio::test]
async fn vk_cloud_add_is_idempotent() {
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
    assert_eq!(mock.log().count(Some("POST"), TXTS), 2);
    assert_eq!(values(&mock), ["AAA", "BBB"]);
    assert_eq!(mock.control().records()[0].ttl, 60);
    assert_eq!(mock.control().tokens_issued(), 1, "the token is cached");
}

/// Removing an absent value next to foreign ones writes nothing; adding and removing our value
/// leaves the foreign records, their identifiers and TTLs as they were. A single foreign value
/// is never a reason to delete anything, and our value at another name is not ours here.
#[tokio::test]
async fn vk_cloud_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_txt(ZONE, REL, "foreign", 600);
    control.insert_txt(ZONE, REL, "\"quoted-foreign\"", 3600);
    // The same value under another name of the zone is someone else's.
    control.insert_txt(ZONE, "_acme-challenge.www", "AAA", 300);
    let original = control.records();

    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 0);

    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.records(), original);
    assert_eq!(mock.log().count(Some("DELETE"), TXT), 1);

    // A name holding a single foreign value: nothing is deleted.
    let other = dn("_acme-challenge.www.example.org");
    let before = writes(&mock);
    assert_eq!(
        client
            .remove_txt_value(&zone(), &other, &txt("ours"))
            .await
            .unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), before);
    assert_eq!(control.txt_values(ZONE, "_acme-challenge.www"), ["AAA"]);
}

/// Removing the last value deletes its record, by identifier, and reports the rrset gone.
#[tokio::test]
async fn vk_cloud_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    let id = mock.control().records()[0].uuid.clone();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().records().is_empty());
    let deletes = mock.log().matching(Some("DELETE"), TXT);
    assert_eq!(deletes.len(), 1);
    assert!(
        deletes[0].path.ends_with(&format!("/txt/{id}")),
        "{}",
        deletes[0].path
    );
}

/// A repeated removal is `NotPresent` and sends no delete.
#[tokio::test]
async fn vk_cloud_remove_is_idempotent() {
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
    for _ in 0..2 {
        assert_eq!(
            remove(&client, "BBB").await.unwrap(),
            RemoveOutcome::NotPresent
        );
    }
    assert_eq!(mock.log().count(Some("DELETE"), TXT), 2);
    assert!(mock.control().records().is_empty());
}

/// If the provider holds several records with our value, removal removes all of them.
#[tokio::test]
async fn vk_cloud_remove_deletes_every_record_with_the_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_txt(ZONE, REL, "dup", 60);
    control.insert_txt(ZONE, REL, "\"dup\"", 60);
    control.insert_txt(ZONE, REL, "keep", 60);
    assert_eq!(
        remove(&client, "dup").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(values(&mock), ["keep"]);
    assert_eq!(mock.log().count(Some("DELETE"), TXT), 2);
}

/// Two clients sharing a `Context` add to one name at once, the first write delayed: both values
/// end up in the rrset, one created and one appended. Without the name lock both would read "no
/// record" and both would report `Created`.
#[tokio::test]
async fn vk_cloud_concurrent_adds_are_serialized() {
    let mock = VkCloudMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, PASSWORD, &ctx);
    let b = client_with(&mock, PASSWORD, &ctx);
    mock.faults()
        .push(Fault::on("POST", TXTS).delay(Duration::from_millis(300)));
    let (zone, name, aaa, bbb) = (zone(), name(), txt("AAA"), txt("BBB"));
    let (ra, rb) = tokio::join!(
        a.add_txt_value(&zone, &name, &aaa, None),
        b.add_txt_value(&zone, &name, &bbb, None),
    );
    let mut outcomes = [ra.unwrap(), rb.unwrap()];
    outcomes.sort_by_key(|o| format!("{o:?}"));
    assert_eq!(outcomes, [AddOutcome::Appended, AddOutcome::Created]);
    let mut values = values(&mock);
    values.sort();
    assert_eq!(values, ["AAA", "BBB"]);
}

/// The zone is deleted and created again under a new identifier while the client has the old
/// one cached. A read with the stale identifier is answered 404, the zone is looked up again
/// and the read repeated: a removal never reports `NotPresent` for a value that is there. A
/// write that meets the stale identifier fails cleanly with a retryable error and drops it; the
/// next operation succeeds.
#[tokio::test]
async fn vk_cloud_stale_zone_id() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for value in ["v1", "v2"] {
        add(&client, value).await.unwrap();
    }
    let lookups = || mock.log().count(Some("GET"), ZONES);
    assert_eq!(lookups(), 1);

    control.recreate_zone(ZONE);
    assert_eq!(remove(&client, "v1").await.unwrap(), RemoveOutcome::Removed);
    assert_eq!(lookups(), 2);
    control.recreate_zone(ZONE);
    assert_eq!(add(&client, "v3").await.unwrap(), AddOutcome::Appended);
    assert_eq!(values(&mock), ["v2", "v3"]);

    // The zone is recreated between the read and the create.
    let hook = control.clone();
    mock.faults().push(Fault::on("POST", TXTS).run(move || {
        hook.recreate_zone(ZONE);
    }));
    let e = add(&client, "v4").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(add(&client, "v4").await.unwrap(), AddOutcome::Appended);
    assert_eq!(values(&mock), ["v2", "v3", "v4"]);
}

/// The writes of a TXT value operation go to the zone identifier its read was made under, not
/// to what the client's cache holds by the time of the write. While the read of an add and of
/// a remove is being answered (with a listing of the zone as it was), the zone is deleted and
/// created again and a `check` on the same client puts the new identifier into the cache. The
/// write then goes to the identifier that was read, is answered "not found" and reported as a
/// retryable conflict, and no write request names the new zone, which the operation never
/// read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vk_cloud_txt_writes_go_to_the_zone_the_read_used() {
    for write in [Write::Add, Write::Remove] {
        let (mock, client) = setup().await;
        let client = Arc::new(client);
        let control = mock.control().clone();
        control.insert_txt(ZONE, REL, "ours", 60);
        // The identifier is cached.
        client.check(&[zone()]).await.unwrap();
        let old = control.zone_id(ZONE);

        let listing = format!(
            r#"[{{"uuid":"00000000-0000-4000-8000-0000000000aa","name":"{REL}","content":"ours","ttl":60}}]"#
        );
        let (hook_client, hook_control) = (client.clone(), control.clone());
        mock.faults()
            .push(Fault::on("GET", TXTS).respond(200, listing).run(move || {
                // Runs in the mock before the read is answered. The worker thread is given up
                // for the duration, so the requests of `check` are served meanwhile.
                tokio::task::block_in_place(|| {
                    hook_control.recreate_zone(ZONE);
                    let zones = [zone()];
                    tokio::runtime::Handle::current()
                        .block_on(hook_client.check(&zones))
                        .unwrap();
                });
            }));
        let result = match write {
            Write::Add => add(&*client, "new").await.map(|_| ()),
            Write::Remove => remove(&*client, "ours").await.map(|_| ()),
        };
        let new = control.zone_id(ZONE);
        assert_ne!(old, new);

        let e = result.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Conflict, "{write:?}: {e:?}");
        assert!(e.is_retryable(), "{write:?}");
        let sent: Vec<String> = mock
            .log()
            .entries()
            .into_iter()
            .filter(|entry| entry.method == Method::POST || entry.method == Method::DELETE)
            .filter(|entry| entry.path.starts_with(ZONES))
            .map(|entry| entry.path)
            .collect();
        assert_eq!(sent.len(), 1, "{write:?}: {sent:?}");
        assert!(sent[0].contains(&old), "{write:?}: {sent:?}");
        assert!(!sent[0].contains(&new), "{write:?}: {sent:?}");
        // The zone created meanwhile is as it was.
        assert_eq!(values(&mock), ["ours"], "{write:?}");
        // The repeat reads the new zone and works on it.
        match write {
            Write::Add => assert_eq!(add(&*client, "new").await.unwrap(), AddOutcome::Appended),
            Write::Remove => assert_eq!(
                remove(&*client, "ours").await.unwrap(),
                RemoveOutcome::RrsetDeleted
            ),
        }
    }
}

/// Every operation is offered; the types the API does not document are not: CAA, TLSA, PTR, SOA
/// and a type known only by its code are `UnsupportedRecordType` for every record-level
/// operation, and nothing is sent.
#[tokio::test]
async fn vk_cloud_unsupported_operations_send_nothing() {
    let (mock, client) = setup().await;
    for (rtype, text) in [
        (RecordType::CAA, "0 issue \"ca.example.net\""),
        (RecordType::TLSA, "3 1 1 0a1b"),
        (RecordType::PTR, "host.example.net."),
        (
            RecordType::SOA,
            "ns1.example.org. admin.example.org. 1 7200 3600 1209600 300",
        ),
        (RecordType::from_code(65_280), "\\# 0"),
    ] {
        let set = rr(NAME, rtype, None, &[text]);
        let errors = [
            client.get_rrset(&zone(), &name(), rtype).await.unwrap_err(),
            client
                .set_rrset(&zone(), &set, Expect::Any)
                .await
                .unwrap_err(),
            client
                .delete_rrset(&zone(), &name(), rtype, Expect::Any)
                .await
                .unwrap_err(),
        ];
        for e in errors {
            assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{rtype}: {e:?}");
        }
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

/// Retry behavior: a create is sent once whatever happens (a 502, a 429 and a 401 are the
/// operation's error, and the repeat starts with a read; a rejected token on a create is
/// `Transient` and the repeat obtains a new one). A delete of one record by its identifier is
/// repeated by the transport after a 5xx, a rate limit and a rejected token (design section
/// 5.3).
#[tokio::test]
async fn vk_cloud_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let posts = || mock.log().count(Some("POST"), TXTS);
    let deletes = || mock.log().count(Some("DELETE"), TXT);
    for (i, (fault, kind)) in [
        (Fault::on("POST", TXTS).status(502), ErrorKind::Transient),
        (
            Fault::on("POST", TXTS).rate_limited("1"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("POST", TXTS).status(401), ErrorKind::Transient),
    ]
    .into_iter()
    .enumerate()
    {
        mock.faults().push(fault);
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(posts(), i + 1, "{e:?}");
        assert!(mock.control().records().is_empty());
    }
    assert_eq!(mock.control().tokens_issued(), 1);
    // A create that was not applied is applied by the operation's repeat, with a new token.
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(posts(), 4);
    assert_eq!(mock.control().tokens_issued(), 2);

    // A delete by identifier is idempotent: a 502, a rate limit and a 401 are repeated.
    mock.faults().push(Fault::on("DELETE", TXT).status(502));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(deletes(), 2);
    add(&client, "AAA").await.unwrap();
    mock.faults()
        .push(Fault::on("DELETE", TXT).rate_limited("1"));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(deletes(), 4);
    add(&client, "AAA").await.unwrap();
    mock.faults().push(Fault::on("DELETE", TXT).status(401));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(deletes(), 6);
    assert_eq!(mock.control().tokens_issued(), 3);
    assert!(mock.control().records().is_empty());
}

/// A delete answered 404 is a success only when a new read, under a freshly looked-up zone,
/// finds no record with the value: removed meanwhile by someone else, it is gone; with the zone
/// recreated (and the record in it) the value is still published, and the answer is a
/// retryable `Conflict`.
#[tokio::test]
async fn vk_cloud_delete_not_found_reads_again() {
    let (mock, client) = setup().await;
    let control = mock.control();
    add(&client, "AAA").await.unwrap();
    let hook = control.clone();
    mock.faults().push(Fault::on("DELETE", TXT).run(move || {
        hook.delete_txt_at(ZONE, REL);
    }));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.records().is_empty());

    add(&client, "AAA").await.unwrap();
    let hook = control.clone();
    mock.faults().push(Fault::on("DELETE", TXT).run(move || {
        hook.recreate_zone(ZONE);
    }));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(values(&mock), ["AAA"]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.records().is_empty());
}

// ---- TXT records -------------------------------------------------------------------------------

/// A create sends the documented body: the name relative to the zone, the value unquoted and
/// the configured TTL; the token goes in `X-Auth-Token`. The apex is written as `@`.
#[tokio::test]
async fn vk_cloud_add_creates_record() {
    let (mock, client) = setup().await;
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    let posts = mock.log().matching(Some("POST"), TXTS);
    assert_eq!(posts.len(), 1);
    assert_eq!(
        posts[0].body_json().unwrap(),
        serde_json::json!({"name": REL, "content": "AAA", "ttl": 60})
    );
    assert_eq!(
        posts[0].header("x-auth-token"),
        Some(mock.control().issued_tokens()[0].as_str())
    );
    assert!(posts[0].header("authorization").is_none());
    let zone_id = mock.control().zone_id(ZONE);
    assert_eq!(posts[0].path, format!("/public-dns/v2/dns/{zone_id}/txt/"));
    // The zone identifier was looked up once and cached.
    add(&client, "BBB").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), ZONES), 1);

    // The apex.
    client
        .add_txt_value(&zone(), &zone(), &txt("apex"), None)
        .await
        .unwrap();
    assert_eq!(mock.control().txt_values(ZONE, "@"), ["apex"]);
    assert_eq!(
        client
            .add_txt_value(&zone(), &zone(), &txt("apex"), None)
            .await
            .unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        client
            .remove_txt_value(&zone(), &zone(), &txt("apex"))
            .await
            .unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(values(&mock), ["AAA", "BBB"]);
}

/// TTL policy (design section 3.6): the caller's TTL or the configured one for a new rrset; a
/// record added to an existing rrset takes the smallest TTL of the set; the TTLs of other
/// records are never changed; a TTL outside the range is refused before any request.
#[tokio::test]
async fn vk_cloud_ttl_policy() {
    let (mock, client) = setup().await;
    let control = mock.control();
    client
        .add_txt_value(
            &zone(),
            &name(),
            &txt("AAA"),
            Some(RrsetTtl::from_secs(300).unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(control.records()[0].ttl, 300);
    client
        .add_txt_value(
            &zone(),
            &name(),
            &txt("BBB"),
            Some(RrsetTtl::from_secs(900).unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(control.records()[1].ttl, 300);
    control.insert_txt(ZONE, REL, "low", 120);
    add(&client, "CCC").await.unwrap();
    assert_eq!(control.records()[3].ttl, 120);
    assert_eq!(control.records()[0].ttl, 300, "the TTLs of others are kept");

    // The configured TTL for a new rrset.
    let mut config = settings(&mock);
    config.ttl = RrsetTtl::from_secs(3600).unwrap();
    let other = VkCloud::new(config, credentials(PASSWORD), &context()).unwrap();
    other
        .add_txt_value(
            &zone(),
            &dn("_acme-challenge.www.example.org"),
            &txt("x"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(control.records_at(ZONE, "_acme-challenge.www")[0].ttl, 3600);

    let before = mock.log().len();
    for secs in [30, 59] {
        let e = client
            .add_txt_value(
                &zone(),
                &name(),
                &txt("DDD"),
                Some(RrsetTtl::from_secs(secs).unwrap()),
            )
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{secs}: {e:?}");
    }
    assert_eq!(mock.log().len(), before);
}

/// The TXT listing holds every record of the zone: records with other names, a relative name
/// that only looks absolute, and our value under them are skipped; the case of a name does not
/// matter.
#[tokio::test]
async fn vk_cloud_exact_name_match_ignores_other_names() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_txt(ZONE, "x._acme-challenge", "AAA", 60);
    // Relative: `_acme-challenge.example.org.example.org.`.
    control.insert_txt(ZONE, NAME, "AAA", 60);
    control.insert_txt(ZONE, "_acme-challenge-x", "AAA", 60);
    control.insert_txt(ZONE, "_ACME-CHALLENGE", "foreign", 60);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Appended);
    assert_eq!(values(&mock), ["AAA"]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert!(values(&mock).is_empty());
    for other in ["x._acme-challenge", NAME, "_acme-challenge-x"] {
        assert_eq!(control.txt_values(ZONE, other), ["AAA"], "{other}");
    }
    assert_eq!(control.txt_values(ZONE, "_ACME-CHALLENGE"), ["foreign"]);
    // A name written absolute, with the trailing dot, is the same name.
    control.insert_txt(ZONE, "_acme-challenge.example.org.", "abs", 60);
    assert_eq!(
        add(&client, "abs").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
}

/// TXT dialect: values come back unquoted or quoted and are compared as data; ours is written
/// unquoted. Content the dialect cannot decode is a foreign value left alone. Values the
/// client's dialect cannot carry are refused before any request.
#[tokio::test]
async fn vk_cloud_txt_dialect() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_txt(ZONE, REL, "AAA", 60);
    control.insert_txt(ZONE, REL, "\"BBB\"", 60);
    control.insert_txt(ZONE, REL, "\"CC\" \"CC\"", 60);
    let undecodable = "\"a\" b \"";
    control.insert_txt(ZONE, REL, undecodable, 60);
    for value in ["AAA", "BBB", "CCCC"] {
        assert_eq!(
            add(&client, value).await.unwrap(),
            AddOutcome::AlreadyPresent,
            "{value}"
        );
    }
    assert_eq!(writes(&mock), 0);
    assert_eq!(
        remove(&client, "CCCC").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert!(values(&mock).contains(&undecodable.to_owned()));
    let before = mock.log().len();
    for bad in ["two words", "quo\"te", "back\\slash", "caf\u{e9}"] {
        let e = add(&client, bad).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{bad}: {e:?}");
    }
    assert_eq!(mock.log().len(), before);
}

/// A create refused because another writer created the same value between the read and the
/// create (the documented `409` covers duplicates) is a retryable `Conflict` after a new read;
/// the repeat reports the value present. A refusal with the value absent stays the refusal,
/// with the provider's message.
#[tokio::test]
async fn vk_cloud_duplicate_create_is_conflict() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let hook = control.clone();
    mock.faults().push(Fault::on("POST", TXTS).run(move || {
        hook.insert_txt(ZONE, REL, "AAA", 60);
    }));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(mock.log().count(Some("POST"), TXTS), 1);
    assert_eq!(values(&mock), ["AAA"]);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(mock.log().count(Some("POST"), TXTS), 1);

    for status in [400, 409] {
        mock.faults().push(Fault::on("POST", TXTS).respond(
            status,
            r#"{"error":{"code":400,"message":"invalid content"}}"#,
        ));
        let e = add(&client, "BBB").await.unwrap_err();
        match &e {
            Error::Rejected {
                status: s, detail, ..
            } => {
                assert_eq!(*s, Some(status));
                assert_eq!(detail.as_str(), "invalid content");
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(values(&mock), ["AAA"]);
}

/// Whether an empty listing is `404` or `200 []` is not documented. Both work; either one under
/// a cached zone identifier costs one zone lookup (it might be a stale identifier), under a
/// fresh one it is an empty listing.
#[tokio::test]
async fn vk_cloud_empty_listing_either_way() {
    for empty_is_404 in [true, false] {
        let mut seed = Seed::standard();
        seed.empty_is_404 = empty_is_404;
        let (mock, client) = setup_with(seed).await;
        let lookups = || mock.log().count(Some("GET"), ZONES);
        assert_eq!(
            remove(&client, "AAA").await.unwrap(),
            RemoveOutcome::NotPresent
        );
        assert_eq!(lookups(), 1);
        assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
        // Cached identifier, empty zone: one more lookup.
        assert_eq!(lookups(), 2, "empty_is_404 = {empty_is_404}");
        // Cached identifier, a record in the zone: no lookup.
        assert_eq!(
            remove(&client, "AAA").await.unwrap(),
            RemoveOutcome::RrsetDeleted
        );
        assert_eq!(lookups(), 2, "empty_is_404 = {empty_is_404}");
        assert_eq!(
            remove(&client, "AAA").await.unwrap(),
            RemoveOutcome::NotPresent
        );
        assert_eq!(lookups(), 3, "empty_is_404 = {empty_is_404}");
        // A project without zones: `200 []` is an empty list; a `404` cannot be told apart
        // from a wrong `dns_url` and is an error.
        let mut seed = Seed::standard();
        seed.empty_is_404 = empty_is_404;
        seed.zones.clear();
        let (_mock, empty) = setup_with(seed).await;
        if empty_is_404 {
            let e = empty.list_zones().await.unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
            let e = add(&empty, "AAA").await.unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
        } else {
            assert!(empty.list_zones().await.unwrap().is_empty());
            let e = add(&empty, "AAA").await.unwrap_err();
            assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");
        }
    }
}

/// A `dns_url` whose path is wrong gets `404` for the zone listing. That is an error in every
/// operation, never "no zones": `check` does not report the zone as missing, `list_zones` does
/// not return an empty list, and nothing is written.
#[tokio::test]
async fn vk_cloud_zone_listing_404_is_an_error() {
    let (mock, client) = setup().await;
    for _ in 0..3 {
        mock.faults().push(Fault::on("GET", ZONES).status(404));
    }
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// The zone is recreated under a new identifier while the client has the old one cached, and
/// the provider answers the old identifier's TXT listing with `200 []` (what it does is not
/// documented). The empty listing is confirmed by a fresh lookup: the value in the recreated
/// zone is found and removed, never reported `NotPresent`.
#[tokio::test]
async fn vk_cloud_empty_listing_under_cached_id_is_confirmed() {
    let mut seed = Seed::standard();
    seed.unknown_zone_lists_empty = true;
    let (mock, client) = setup_with(seed).await;
    let control = mock.control();
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    control.recreate_zone(ZONE);
    assert_eq!(values(&mock), ["AAA"], "the record moved with the zone");
    let lookups = mock.log().count(Some("GET"), ZONES);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(mock.log().count(Some("GET"), ZONES), lookups + 1);
    assert!(values(&mock).is_empty());
}

/// Two zones of the same name in the project, with different identifiers: the client does not
/// pick one. Operations are `Config` with nothing written, `check` reports the zone as not
/// usable with a reason, and `list_zones` lists the name once without caching an identifier.
#[tokio::test]
async fn vk_cloud_ambiguous_zone_name_is_refused() {
    let (mock, client) = setup().await;
    let control = mock.control();
    // An identifier cached before the second zone appears is dropped by `list_zones`.
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Created);
    let before = writes(&mock);
    control.insert_zone(ZONE, PROJECT);
    assert_eq!(client.list_zones().await.unwrap().len(), 1);
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
    let report = client.check(&[zone()]).await.unwrap();
    assert!(!report.zones[0].found);
    assert!(report.zones[0].detail.is_some());
    let zones = client.list_zones().await.unwrap();
    assert_eq!(zones.len(), 1);
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(
        e.kind(),
        ErrorKind::Config,
        "not cached by list_zones: {e:?}"
    );
    assert_eq!(writes(&mock), before);
}

/// A listing that is not complete or not in the documented form is an error, never a shorter
/// list, and nothing is written after it: an object instead of the array, a record without its
/// identifier, a body cut short.
#[tokio::test]
async fn vk_cloud_truncated_listing_fails() {
    let (mock, client) = setup().await;
    mock.control().insert_txt(ZONE, REL, "foreign", 60);
    let bodies = [
        r#"{"records":[]}"#.to_owned(),
        format!(r#"[{{"name":"{REL}","content":"foreign","ttl":60}}]"#),
        format!(r#"[{{"uuid":"00000000-0000-4000-8000-0000000000aa","name":"{REL}","ttl":60}}]"#),
        "null".to_owned(),
    ];
    for body in &bodies {
        for write in [Write::Add, Write::Remove] {
            mock.faults()
                .push(Fault::on("GET", TXTS).respond(200, body.clone()));
            let e = match write {
                Write::Add => add(&client, "AAA").await.unwrap_err(),
                Write::Remove => remove(&client, "foreign").await.unwrap_err(),
            };
            assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
            assert_eq!(writes(&mock), 0, "{body}");
        }
    }
    let records = format!(
        r#"[{{"uuid":"00000000-0000-4000-8000-0000000000aa","name":"{REL}","content":"foreign","ttl":60}}]"#
    );
    mock.faults()
        .push(
            Fault::on("GET", TXTS)
                .times(3)
                .truncated_body(200, records.len() + 100, records),
        );
    let e = remove(&client, "foreign").await.unwrap_err();
    assert!(
        matches!(e.kind(), ErrorKind::Transient | ErrorKind::Protocol),
        "{e:?}"
    );
    assert_eq!(writes(&mock), 0);
    // The same for the zone listing.
    mock.faults()
        .push(Fault::on("GET", ZONES).respond(200, r#"{"zones":[]}"#));
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

/// An identifier the API returns that cannot go into a URL path is `Protocol`, and nothing is
/// requested with it; so is our zone listed without an identifier.
#[tokio::test]
async fn vk_cloud_unsafe_identifiers_are_protocol() {
    let (mock, client) = setup().await;
    let record = format!(r#"[{{"uuid":"../../x","name":"{REL}","content":"AAA","ttl":60}}]"#);
    mock.faults()
        .push(Fault::on("GET", TXTS).respond(200, record));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(mock.log().count(Some("DELETE"), "/**"), 0);

    for zones in [
        r#"[{"uuid":"a/b","zone":"example.org"}]"#,
        r#"[{"zone":"example.org","status":"active"}]"#,
    ] {
        mock.faults()
            .push(Fault::on("GET", ZONES).respond(200, zones));
        let fresh = client_with(&mock, PASSWORD, &context());
        let e = add(&fresh, "A").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{zones}: {e:?}");
    }
    assert_eq!(writes(&mock), 0);
}

// ---- Zones -------------------------------------------------------------------------------------

/// A zone the project does not have is `ZoneNotFound`, before any write; so is a zone whose name
/// merely contains the asked one, and a zone of another project.
#[tokio::test]
async fn vk_cloud_zone_not_found() {
    let (mock, client) = setup().await;
    let other = dn("example.net");
    let e = client
        .add_txt_value(&other, &dn("x.example.net"), &txt("A"), None)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    let e = client
        .remove_txt_value(&other, &dn("x.example.net"), &txt("A"))
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    mock.control().insert_zone("badexample.org", PROJECT);
    mock.control().insert_zone("example.org.evil.net", PROJECT);
    let e = client
        .add_txt_value(&dn("xample.org"), &dn("x.xample.org"), &txt("A"), None)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    mock.control().insert_zone("example.net", "another-project");
    let e = client
        .add_txt_value(&other, &dn("x.example.net"), &txt("A"), None)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// The zone identifier is read whether the listing calls it `uuid` (lego) or `DnsUuid` (the
/// provider's OpenAPI).
#[tokio::test]
async fn vk_cloud_zone_identifier_under_either_name() {
    for key in ["uuid", "DnsUuid"] {
        let mut seed = Seed::standard();
        seed.zone_id_key = key;
        let (mock, client) = setup_with(seed).await;
        assert_eq!(
            add(&client, "AAA").await.unwrap(),
            AddOutcome::Created,
            "{key}"
        );
        assert_eq!(
            remove(&client, "AAA").await.unwrap(),
            RemoveOutcome::RrsetDeleted,
            "{key}"
        );
        let zones = client.list_zones().await.unwrap();
        assert_eq!(zones.len(), 1, "{key}");
        assert!(client.check(&[zone()]).await.unwrap().zones[0].found);
        assert!(mock.control().records().is_empty());
    }
}

/// `check` exchanges the credentials on every call, with or without zones, and looks every zone
/// up afresh, in one listing for all of them.
#[tokio::test]
async fn vk_cloud_check_reports_zones() {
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
    // One listing of the project's zones serves every zone of the call.
    assert_eq!(mock.log().count(Some("GET"), ZONES), 1);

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

    // A zone recreated since the last check is found under its new identifier. (A record in
    // the zone keeps its TXT listing non-empty, so that the add's read needs no lookup.)
    mock.control().insert_txt(ZONE, "other", "foreign", 60);
    mock.control().recreate_zone(ZONE);
    assert!(client.check(&[zone()]).await.unwrap().zones[0].found);
    assert_eq!(mock.log().count(Some("GET"), ZONES), 2);
    let lookups = mock.log().count(Some("GET"), ZONES);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        mock.log().count(Some("GET"), ZONES),
        lookups,
        "check cached it"
    );

    // A token scoped to a project the user does not have is refused.
    let mut config = settings(&mock);
    config.project_id = "foreign-project".into();
    let other = VkCloud::new(config, credentials(PASSWORD), &context()).unwrap();
    let e = other.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
}

/// Every zone of the project, sorted and unique, from one listing; the identifiers are cached.
#[tokio::test]
async fn vk_cloud_list_zones() {
    let mut seed = Seed::standard();
    for i in 0..5 {
        seed.zones.push(SeedZone {
            name: format!("zone{i}.example.net"),
            project_id: PROJECT.into(),
        });
    }
    seed.zones.push(SeedZone {
        name: "other.example".into(),
        project_id: "another-project".into(),
    });
    let (mock, client) = setup_with(seed).await;
    // A record keeps the zone's TXT listing non-empty, so that a read under the cached
    // identifier needs no lookup.
    mock.control().insert_txt(ZONE, "other", "foreign", 60);
    let zones: Vec<DomainName> = client
        .list_zones()
        .await
        .unwrap()
        .into_iter()
        .map(|z| z.name)
        .collect();
    assert_eq!(zones.len(), 6, "{zones:?}");
    assert!(zones.contains(&zone()));
    assert!(!zones.contains(&dn("other.example")));
    assert!(zones.windows(2).all(|w| w[0] < w[1]), "sorted");
    assert_eq!(mock.log().count(Some("GET"), ZONES), 1);
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        mock.log().count(Some("GET"), ZONES),
        1,
        "the zone was cached"
    );

    let wrong = client_with(&mock, "wrong", &context());
    assert_eq!(
        wrong.list_zones().await.unwrap_err().kind(),
        ErrorKind::Auth
    );
}

// ---- Authentication ----------------------------------------------------------------------------

/// The Keystone request: the password method, the user in the configured domain (`users` by
/// default), the project scope by ID; the API gets the token in `X-Auth-Token`.
#[tokio::test]
async fn vk_cloud_keystone_request_shape() {
    let (mock, client) = setup().await;
    client.check(&[zone()]).await.unwrap();
    let token_request = mock.log().matching(Some("POST"), TOKENS).pop().unwrap();
    assert_eq!(
        token_request.body_json().unwrap(),
        serde_json::json!({"auth": {
            "identity": {"methods": ["password"], "password": {"user": {
                "name": USER,
                "domain": {"name": "users"},
                "password": PASSWORD
            }}},
            "scope": {"project": {"id": PROJECT}}
        }})
    );
    let api_request = mock.log().matching(Some("GET"), ZONES).pop().unwrap();
    assert_eq!(
        api_request.header("x-auth-token"),
        Some(mock.control().issued_tokens()[0].as_str())
    );
    assert!(api_request.header("authorization").is_none());

    let mut config = settings(&mock);
    config.user_domain = "other-domain".into();
    let other = VkCloud::new(config, credentials(PASSWORD), &context()).unwrap();
    let e = other.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    let token_request = mock.log().matching(Some("POST"), TOKENS).pop().unwrap();
    assert_eq!(
        token_request.body_json().unwrap()["auth"]["identity"]["password"]["user"]["domain"],
        serde_json::json!({"name": "other-domain"})
    );
}

/// Concurrent operations of one client share one token request.
#[tokio::test]
async fn vk_cloud_token_single_flight() {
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

/// A token whose stated expiry is already reached, which is what a host clock that runs ahead
/// makes of any token, is not fetched again for every request: it is kept for the floor of the
/// token cache (design section 5.7), and the requests of two operations share it.
#[tokio::test]
async fn vk_cloud_token_stated_expired_is_not_fetched_for_every_request() {
    let (mock, client) = setup().await;
    mock.control().set_token_ttl(0);
    add(&client, "A1").await.unwrap();
    add(&client, "A2").await.unwrap();
    assert!(mock.log().count(None, "/public-dns/**") >= 4);
    assert_eq!(mock.control().tokens_issued(), 1);
}

/// A revoked token is answered 401; the client obtains a new one and repeats the read.
#[tokio::test]
async fn vk_cloud_rejected_token_is_renewed() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    mock.control().revoke_tokens();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(mock.control().tokens_issued(), 2);
}

/// A 401 for a freshly obtained token is `Auth`, and nothing is written.
#[tokio::test]
async fn vk_cloud_repeated_401_is_auth() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", ZONES).times(5).status(401));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// Wrong credentials are `Auth` for every operation, no DNS request is made without a token,
/// and the password appears in no error.
#[tokio::test]
async fn vk_cloud_wrong_password_is_auth() {
    let mock = VkCloudMock::start(Seed::standard()).await;
    let canary = "wrong-canary-6";
    let client = client_with(&mock, canary, &context());
    let results = [
        client.check(&[zone()]).await.map(drop),
        client.list_zones().await.map(drop),
        add(&client, "AAA").await.map(drop),
        remove(&client, "AAA").await.map(drop),
    ];
    for result in results {
        let e = result.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
        assert!(!format!("{e} {e:?} {client:?}").contains(canary));
    }
    assert_eq!(mock.log().count(None, "/public-dns/**"), 0);
}

// ---- Transport ---------------------------------------------------------------------------------

/// A short `Retry-After` on a read is waited out; a long one is `RateLimited` with the wait.
#[tokio::test]
async fn vk_cloud_rate_limit() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", ZONES).rate_limited("1"));
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), ZONES), 2);
    mock.faults()
        .push(Fault::on("GET", TXTS).rate_limited("120"));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(e.retry_after(), Some(Duration::from_secs(120)));
}

/// A 5xx on a read is retried; three in a row are `Transient`, which is retryable.
#[tokio::test]
async fn vk_cloud_server_errors_are_retried_then_transient() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    mock.faults().push(Fault::on("GET", TXTS).status(500));
    add(&client, "BBB").await.unwrap();
    mock.faults()
        .push(Fault::on("GET", TXTS).times(3).status(503));
    let e = add(&client, "CCC").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(mock.log().count(Some("GET"), TXTS), 6);
}

/// 403 is `Forbidden` without a write; a documented refusal is `Rejected` with the status and
/// the provider's message; an undocumented status is `Protocol`; a redirect is not followed.
#[tokio::test]
async fn vk_cloud_status_mapping() {
    let (mock, client) = setup().await;
    let body = r#"{"error":{"code":403,"message":"no access"}}"#;
    mock.faults()
        .push(Fault::on("GET", TXTS).respond(403, body));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    assert!(e.to_string().contains("no access"), "{e}");
    mock.faults().push(
        Fault::on("GET", ZONES).respond(400, r#"{"error":{"code":400,"message":"bad filter"}}"#),
    );
    let fresh = client_with(&mock, PASSWORD, &context());
    let e = add(&fresh, "AAA").await.unwrap_err();
    match e {
        Error::Rejected { status, detail, .. } => {
            assert_eq!(status, Some(400));
            assert_eq!(detail.as_str(), "bad filter");
        }
        other => panic!("{other:?}"),
    }
    mock.faults()
        .push(Fault::on("GET", TXTS).respond(418, r#"{"message":"teapot"}"#));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(e.to_string().contains("status 418: teapot"), "{e}");
    mock.faults()
        .push(Fault::on("GET", TXTS).redirect(302, "http://127.0.0.1:9/elsewhere"));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    // A create answered 503 is not repeated.
    mock.faults().push(Fault::on("POST", TXTS).status(503));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(mock.log().count(Some("POST"), TXTS), 1);
    assert!(mock.control().records().is_empty());
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn vk_cloud_from_json_builds_the_client() {
    let mock = VkCloudMock::start(Seed::standard()).await;
    let ctx = context();
    let client = AnyProvider::from_json(
        ProviderId::VkCloud,
        &settings_json(&mock),
        &SecretString::from(format!("{{\"password\": \"{PASSWORD}\", \"other\": 1}}")),
        &ctx,
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::VkCloud);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    // An object with the required keys only is the defaults: the public API, refused by the
    // test context.
    let e = AnyProvider::from_json(
        ProviderId::VkCloud,
        &serde_json::json!({"project_id": PROJECT, "username": USER}).to_string(),
        &SecretString::from(format!("{{\"password\": \"{PASSWORD}\"}}")),
        &ctx,
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config);
}

/// The smallest valid configuration builds a client without any request (the sample the
/// conformance tests use).
#[test]
fn vk_cloud_sample_configuration_builds() {
    let settings = r#"{"project_id":"b5b7ffd4ef0547e5b222f44555df0000","username":"dns@example.test","identity_url":"http://127.0.0.1:9/identity/v3","dns_url":"http://127.0.0.1:9/public-dns/v2/dns"}"#;
    let credentials = r#"{"password":"test-only-password"}"#;
    let client = AnyProvider::from_json(
        ProviderId::VkCloud,
        settings,
        &SecretString::from(credentials.to_owned()),
        &context(),
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::VkCloud);
}

/// Configuration errors are `Config`, name the key and never repeat a value.
#[test]
fn vk_cloud_config_errors_name_no_value() {
    let ctx = context();
    let canary = "cfg-canary-91d2";
    let base = || {
        serde_json::json!({
            "project_id": PROJECT,
            "username": USER,
            "dns_url": "http://127.0.0.1:1/public-dns/v2/dns",
            "identity_url": "http://127.0.0.1:1/identity/v3",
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
        (without("project_id"), password.clone(), "project_id"),
        (without("username"), password.clone(), "username"),
        (
            with(canary, serde_json::json!(canary)),
            password.clone(),
            "unknown keys",
        ),
        (
            with("project_id", serde_json::json!(format!("{canary}/x"))),
            password.clone(),
            "project_id",
        ),
        (
            with("project_id", serde_json::json!("")),
            password.clone(),
            "project_id",
        ),
        (
            with("username", serde_json::json!("")),
            password.clone(),
            "username",
        ),
        (
            with("user_domain", serde_json::json!("")),
            password.clone(),
            "user_domain",
        ),
        (with("ttl", serde_json::json!(30)), password.clone(), "ttl"),
        (
            with("ttl", serde_json::json!(86_401)),
            password.clone(),
            "ttl",
        ),
        (
            with(
                "dns_url",
                serde_json::json!(format!("https://u:{canary}@api.example.org")),
            ),
            password.clone(),
            "dns_url",
        ),
        (
            with(
                "identity_url",
                serde_json::json!(format!("https://auth.example.org/?{canary}")),
            ),
            password.clone(),
            "identity_url",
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
            ProviderId::VkCloud,
            &settings.to_string(),
            &SecretString::from(credentials),
            &ctx,
        )
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config, "{key}: {e:?}");
        let text = format!("{e} | {e:?}");
        if key != "unknown keys" {
            assert!(text.contains(key), "{key}: {text}");
        }
        assert!(!text.contains(canary), "{key}: {text}");
    }
    // The bounds of the TTL are accepted.
    for ttl in [60, 86_400] {
        AnyProvider::from_json(
            ProviderId::VkCloud,
            &with("ttl", serde_json::json!(ttl)).to_string(),
            &SecretString::from(password.clone()),
            &ctx,
        )
        .unwrap_or_else(|e| panic!("ttl {ttl}: {e:?}"));
    }
}

/// Every key of the metadata is a key of the settings or of the credentials, and the other way
/// round; the defaults of the metadata are those of the settings type.
#[test]
fn vk_cloud_config_keys_match_metadata() {
    let meta = ProviderId::VkCloud.meta();
    let defaults = serde_json::to_value(VkCloudConfig::new(String::new(), String::new())).unwrap();
    let mut settings_keys: Vec<&str> = defaults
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
        assert!(["project_id", "username", "password"].contains(&field.key));
    }
    for field in meta.fields.iter().filter(|f| f.default.is_some()) {
        let value = &defaults[field.key];
        let text = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        assert_eq!(Some(text.as_str()), field.default, "{}", field.key);
    }
}

/// The capabilities say what the client does: every operation, the seven documented types, none
/// read-only, one record per value, a TTL per record within the documented range.
#[test]
fn vk_cloud_capabilities_match_the_client() {
    use zonewright::{Operation, Preconditions, TtlSupport, ValueGuarantee};
    let caps = &ProviderId::VkCloud.meta().capabilities;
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
        RecordType::MX,
        RecordType::NS,
        RecordType::SRV,
        RecordType::TXT,
    ] {
        assert!(caps.can_read(rtype) && caps.can_write(rtype), "{rtype}");
    }
    for rtype in [RecordType::SOA, RecordType::CAA, RecordType::TLSA] {
        assert!(!caps.can_read(rtype), "{rtype}");
    }
    assert!(caps.read_only_types.is_empty());
    assert_eq!(caps.txt_values, ValueGuarantee::PerValue);
    assert_eq!(caps.preconditions, Preconditions::ReadThenWrite);
    assert!(caps.txt_plain_only);
    assert!(!caps.atomic_rrset_write);
    assert!(matches!(
        caps.ttl,
        TtlSupport::PerRecord {
            min: 60,
            max: 2_147_483_647
        }
    ));
}

// ---- Record level (design sections 3.4, 3.6 and 12.3) ------------------------------------------

/// Fault patterns of the record paths of every type. `*` matches an empty segment, so the
/// member pattern is only used with `DELETE`.
const COLLECTIONS: &str = "/public-dns/v2/dns/*/*/";
const MEMBERS: &str = "/public-dns/v2/dns/*/*/*";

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

fn ttl(secs: u32) -> Option<RrsetTtl> {
    Some(RrsetTtl::from_secs(secs).unwrap())
}

/// Number of record write requests of any type: creates and deletes.
fn record_writes(mock: &VkCloudMock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), COLLECTIONS)
        + log.count(Some("DELETE"), MEMBERS)
        + log.count(Some("PUT"), MEMBERS)
}

/// The values of the records of type `kind` at the relative name `rel`, as the mock stores them
/// (the type's value fields joined by spaces), sorted.
fn stored(mock: &VkCloudMock, kind: &str, rel: &str) -> Vec<String> {
    let keys: &[&str] = match kind {
        "a" => &["ipv4"],
        "aaaa" => &["ipv6"],
        "mx" => &["priority", "content"],
        "srv" => &["priority", "weight", "port", "host"],
        _ => &["content"],
    };
    let mut values: Vec<String> = mock
        .control()
        .records_of(ZONE, kind, rel)
        .iter()
        .map(|r| {
            keys.iter()
                .map(|k| r.field(k).unwrap_or_default())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    values.sort();
    values
}

/// Every supported type through set, get and list with canonical equality: the apex, an IDN
/// name, a wildcard, a delegation, an SRV name, multi-value sets and a TXT value of a full
/// character-string; then the fields the API stores, and a repeat that changes nothing.
#[tokio::test]
async fn vk_cloud_record_round_trips() {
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
        rr(
            "*.example.org",
            RecordType::AAAA,
            None,
            &["2001:db8::1", "2001:db8::2"],
        ),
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
        rr("example.org", RecordType::TXT, None, &[&long, "\"v=1\""]),
        rr(
            "_acme-challenge.example.org",
            RecordType::TXT,
            Some(2_147_483_647),
            &["\"abc-DEF_123\""],
        ),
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
        // A set without a TTL gets the configured default.
        let expected = set.clone().with_ttl(set.ttl().or(ttl(60)));
        let got = client
            .get_rrset(&zone(), set.name(), set.rtype())
            .await
            .unwrap();
        assert_eq!(got.as_ref(), Some(&expected), "{label}");
        assert!(got.unwrap().records().iter().all(RecordData::is_canonical));
        let before = record_writes(&mock);
        assert_eq!(
            client.set_rrset(&zone(), set, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged,
            "{label}"
        );
        assert_eq!(record_writes(&mock), before, "{label}");
    }
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.skipped.is_empty(), "{:?}", listing.skipped);
    assert_eq!(listing.rrsets.len(), sets.len());
    for set in &sets {
        let expected = set.clone().with_ttl(set.ttl().or(ttl(60)));
        assert!(listing.rrsets.contains(&expected), "{expected:?}");
    }

    // The names and fields the API stores.
    assert_eq!(stored(&mock, "a", "@"), ["192.0.2.1", "192.0.2.2"]);
    assert_eq!(stored(&mock, "a", "xn--bcher-kva"), ["192.0.2.3"]);
    assert_eq!(stored(&mock, "aaaa", "*"), ["2001:db8::1", "2001:db8::2"]);
    assert_eq!(stored(&mock, "cname", "www"), ["target.example.net"]);
    assert_eq!(
        stored(&mock, "ns", "sub"),
        ["ns1.example.net", "ns2.example.net"]
    );
    assert_eq!(
        stored(&mock, "mx", "@"),
        ["10 mail.example.org", "20 backup.example.net"]
    );
    assert_eq!(
        stored(&mock, "srv", "_sip._tcp"),
        ["1 5 5060 sip.example.org", "2 0 5061 sip2.example.org"]
    );
    assert_eq!(
        stored(&mock, "txt", "@"),
        ["v=1".to_owned(), "x".repeat(255)]
    );
    let ttls: Vec<u64> = mock
        .control()
        .records_of(ZONE, "ns", "sub")
        .iter()
        .map(|r| r.ttl)
        .collect();
    assert_eq!(ttls, [3600, 3600]);

    // A host name stated with its trailing dot by another writer reads as the same value.
    mock.control().insert_record(
        ZONE,
        "mx",
        "other",
        serde_json::json!({"content": "Mail.Example.org.", "priority": 10}),
        600,
    );
    let other = rr(
        "other.example.org",
        RecordType::MX,
        None,
        &["10 mail.example.org."],
    );
    assert_eq!(
        client
            .get_rrset(&zone(), &dn("other.example.org"), RecordType::MX)
            .await
            .unwrap(),
        Some(other.clone().with_ttl(ttl(600)))
    );
    let before = record_writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &other, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(record_writes(&mock), before);
}

/// `Expect::Absent` on an existing set and `Expect::Matches` on a different or missing one are
/// `PreconditionFailed` and write nothing; an expectation that holds lets the write through.
#[tokio::test]
async fn vk_cloud_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record(
        ZONE,
        "a",
        "www",
        serde_json::json!({"ipv4": "192.0.2.1"}),
        600,
    );
    let original = control.all_records();
    let www = "www.example.org";
    let wanted = rr(www, RecordType::A, None, &["192.0.2.7"]);
    let other = rr(www, RecordType::A, None, &["192.0.2.2"]);
    let more = rr(www, RecordType::A, None, &["192.0.2.1", "192.0.2.2"]);
    let with_ttl = rr(www, RecordType::A, Some(300), &["192.0.2.1"]);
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
    assert_eq!(record_writes(&mock), 0);
    assert_eq!(control.all_records(), original);

    // The expectation holds, with the TTL and without one.
    let current = rr(www, RecordType::A, Some(600), &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&current))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, "a", "www"), ["192.0.2.7"]);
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
async fn vk_cloud_set_any_replaces_and_delete_converges() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record(
        ZONE,
        "a",
        "www",
        serde_json::json!({"ipv4": "192.0.2.1"}),
        600,
    );
    control.insert_record(
        ZONE,
        "a",
        "www",
        serde_json::json!({"ipv4": "192.0.2.2"}),
        600,
    );
    let kept = control.records_of(ZONE, "a", "www")[1].clone();
    let replaced = rr(www, RecordType::A, None, &["192.0.2.2", "192.0.2.3"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &replaced, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, "a", "www"), ["192.0.2.2", "192.0.2.3"]);
    let log = mock.log();
    assert_eq!(log.count(Some("POST"), COLLECTIONS), 1);
    assert_eq!(log.count(Some("DELETE"), MEMBERS), 1);
    // The record that stays is the same record, with its TTL; the new one joins with it.
    let records = control.records_of(ZONE, "a", "www");
    assert!(records.contains(&kept));
    assert!(records.iter().all(|r| r.ttl == 600));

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
    assert!(control.records_of(ZONE, "a", "www").is_empty());
    let before = record_writes(&mock);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
    assert_eq!(record_writes(&mock), before);
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(www), RecordType::A)
            .await
            .unwrap(),
        None
    );
}

/// Refusals before any request: SOA is not a type of this API, the apex NS set is not writable,
/// a TTL below 60 and an expectation about another name or type are `InvalidInput`, a name
/// outside the zone is `NameOutsideZone`. The bounds themselves are accepted.
#[tokio::test]
async fn vk_cloud_record_refusals_send_nothing() {
    let (mock, client) = setup().await;
    let soa = rr(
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

    let apex_ns = rr("example.org", RecordType::NS, None, &["ns1.example.net."]);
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

    for secs in [0, 59] {
        let set = rr("www.example.org", RecordType::A, Some(secs), &["192.0.2.1"]);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{secs}: {e:?}");
    }
    let a = rr("www.example.org", RecordType::A, None, &["192.0.2.1"]);
    let txt = rr("www.example.org", RecordType::TXT, None, &["\"v\""]);
    let e = client
        .set_rrset(&zone(), &a, Expect::Matches(&txt))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    let e = client
        .delete_rrset(
            &zone(),
            &dn("www.example.org"),
            RecordType::A,
            Expect::Absent,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");

    for (zone, owner) in [
        ("example.org", "example.net"),
        ("example.org", "badexample.org"),
        ("a.example.org", "b.example.org"),
    ] {
        let set = rr(owner, RecordType::A, None, &["192.0.2.1"]);
        let e = client
            .set_rrset(&dn(zone), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NameOutsideZone, "{e:?}");
        let e = client
            .delete_rrset(&dn(zone), &dn(owner), RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NameOutsideZone, "{e:?}");
        let e = client
            .get_rrset(&dn(zone), &dn(owner), RecordType::A)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NameOutsideZone, "{e:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
    assert_eq!(mock.control().tokens_issued(), 0);

    // The bounds are accepted and stored.
    for (owner, secs) in [("lo", 60), ("hi", 2_147_483_647)] {
        let set = rr(
            &format!("{owner}.example.org"),
            RecordType::A,
            Some(secs),
            &["192.0.2.1"],
        );
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
        assert_eq!(
            mock.control().records_of(ZONE, "a", owner)[0].ttl,
            u64::from(secs)
        );
    }
}

/// An SRV owner name is stated as service and protocol labels relative to the zone; a name that
/// does not start with them is refused after the read and nothing is written. Labels to the right
/// of them are sent as they are.
#[tokio::test]
async fn vk_cloud_srv_names_start_with_service_and_protocol() {
    let (mock, client) = setup().await;
    for owner in [
        "example.org",
        "sip.example.org",
        "_sip.example.org",
        "_sip.tcp.example.org",
    ] {
        let set = rr(owner, RecordType::SRV, None, &["1 1 5060 sip.example.org."]);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{owner}: {e:?}");
    }
    assert_eq!(record_writes(&mock), 0);
    let deep = rr(
        "_sip._udp.sub.example.org",
        RecordType::SRV,
        None,
        &["1 1 5060 sip.example.org."],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &deep, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    assert_eq!(
        stored(&mock, "srv", "_sip._udp.sub"),
        ["1 1 5060 sip.example.org"]
    );
}

/// Values whose encoding at this API no source establishes are refused after the read and
/// nothing is written; the same value already at the provider is kept as it is.
#[tokio::test]
async fn vk_cloud_values_without_an_encoding_are_refused() {
    let (mock, client) = setup().await;
    for set in [
        rr("www.example.org", RecordType::TXT, None, &["\"two words\""]),
        rr("www.example.org", RecordType::TXT, None, &["\"a\\\"b\""]),
        rr("www.example.org", RecordType::MX, None, &["0 ."]),
        rr("_s._tcp.example.org", RecordType::SRV, None, &["0 0 0 ."]),
        rr(
            "www.example.org",
            RecordType::CNAME,
            None,
            &["a\\.b.example.net."],
        ),
    ] {
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
    }
    assert_eq!(record_writes(&mock), 0);

    // An SPF value with spaces written by someone else: listed, kept, and a value joins it.
    mock.control()
        .insert_txt(ZONE, "www", "v=spf1 mx -all", 300);
    let read = client
        .get_rrset(&zone(), &dn("www.example.org"), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records()[0].as_str(), "\"v=spf1 mx -all\"");
    let mut members = read.records().to_vec();
    members.push(rdata(RecordType::TXT, "\"plain\""));
    let both = RrSet::new(dn("www.example.org"), RecordType::TXT, None, members).unwrap();
    assert_eq!(
        client
            .set_rrset(&zone(), &both, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, "txt", "www"), ["plain", "v=spf1 mx -all"]);
}

/// Per-record TTLs (design section 3.6): a set whose records disagree reads with the smallest; a
/// value added without a TTL gets it and the others keep theirs. The API cannot change the TTL
/// of a record that stays: such a request is `InvalidInput` and nothing is written, while a
/// replacement of every record carries the requested TTL.
#[tokio::test]
async fn vk_cloud_record_ttls() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record(
        ZONE,
        "a",
        "www",
        serde_json::json!({"ipv4": "192.0.2.1"}),
        600,
    );
    control.insert_record(
        ZONE,
        "a",
        "www",
        serde_json::json!({"ipv4": "192.0.2.2"}),
        300,
    );
    let read = client
        .get_rrset(&zone(), &dn(www), RecordType::A)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.ttl(), ttl(300));

    let three = rr(
        www,
        RecordType::A,
        None,
        &["192.0.2.1", "192.0.2.2", "192.0.2.3"],
    );
    client
        .set_rrset(&zone(), &three, Expect::Any)
        .await
        .unwrap();
    let ttls = || {
        let mut t: Vec<(String, u64)> = control
            .records_of(ZONE, "a", "www")
            .into_iter()
            .map(|r| (r.field("ipv4").unwrap(), r.ttl))
            .collect();
        t.sort();
        t
    };
    let mixed = [
        ("192.0.2.1".to_owned(), 600),
        ("192.0.2.2".to_owned(), 300),
        ("192.0.2.3".to_owned(), 300),
    ];
    assert_eq!(ttls(), mixed);

    // A TTL for records that stay: refused, nothing written, nothing changed.
    mock.log().clear();
    for set in [
        three.clone().with_ttl(ttl(300)),
        rr(www, RecordType::A, Some(900), &["192.0.2.1", "192.0.2.9"]),
    ] {
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    }
    assert_eq!(record_writes(&mock), 0);
    assert_eq!(ttls(), mixed);

    // Every record replaced: the new ones carry the requested TTL.
    let fresh = rr(www, RecordType::A, Some(900), &["192.0.2.8", "192.0.2.9"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &fresh, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        ttls(),
        [("192.0.2.8".to_owned(), 900), ("192.0.2.9".to_owned(), 900)]
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &fresh, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
}

/// The listing reads every type, with the smallest TTL of each set; a name the model cannot hold
/// and two CNAME records at one name are in `skipped`, an unparseable value is non-canonical
/// data. The API lists by type, so a type outside the model cannot appear.
#[tokio::test]
async fn vk_cloud_listing_reports_skipped_sets() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let a = |rel: &str, ip: &str, ttl: u64| {
        control.insert_record(ZONE, "a", rel, serde_json::json!({"ipv4": ip}), ttl);
    };
    a("www", "192.0.2.1", 600);
    a("www", "192.0.2.2", 300);
    a("odd", "not an address", 300);
    a("bad name", "192.0.2.9", 300);
    control.insert_record(
        ZONE,
        "ns",
        "@",
        serde_json::json!({"content": "ns1.mcs.mail.ru"}),
        86400,
    );
    control.insert_record(
        ZONE,
        "ns",
        "@",
        serde_json::json!({"content": "ns2.mcs.mail.ru"}),
        86400,
    );
    for target in ["a.example.net", "b.example.net"] {
        control.insert_record(
            ZONE,
            "cname",
            "two",
            serde_json::json!({"content": target}),
            300,
        );
    }
    control.insert_record(
        ZONE,
        "mx",
        "@",
        serde_json::json!({"content": "mx.example.org"}),
        300,
    );
    control.insert_txt(ZONE, "WWW", "v", 120);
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
    assert_eq!(
        get("example.org", RecordType::NS),
        Some(rr(
            "example.org",
            RecordType::NS,
            Some(86400),
            &["ns1.mcs.mail.ru.", "ns2.mcs.mail.ru."]
        ))
    );
    let odd = get("odd.example.org", RecordType::A).unwrap();
    assert!(!odd.records()[0].is_canonical());
    assert_eq!(odd.records()[0].as_str(), "not an address");
    // An MX record without its priority: kept as non-canonical data.
    let mx = get("example.org", RecordType::MX).unwrap();
    assert!(!mx.records()[0].is_canonical());
    assert_eq!(
        get("www.example.org", RecordType::TXT),
        Some(rr(
            "www.example.org",
            RecordType::TXT,
            Some(120),
            &["\"v\""]
        ))
    );

    let mut skipped: Vec<(String, String, SkipReason)> = listing
        .skipped
        .iter()
        .map(|s| (s.name.to_string(), s.type_name.clone(), s.reason))
        .collect();
    skipped.sort_by_key(|s| format!("{s:?}"));
    assert_eq!(
        skipped,
        [
            (
                "example.org.".to_owned(),
                "A".to_owned(),
                SkipReason::UnsupportedName
            ),
            (
                "two.example.org.".to_owned(),
                "CNAME".to_owned(),
                SkipReason::NotPlainRecords
            ),
        ]
    );
    assert_eq!(listing.rrsets.len(), 5);

    // One listing per type, and nothing else.
    let gets: Vec<String> = mock
        .log()
        .matching(Some("GET"), COLLECTIONS)
        .into_iter()
        .map(|r| r.path)
        .filter(|p| p != ZONES)
        .collect();
    let id = control.zone_id(ZONE);
    let expected: Vec<String> = ["a", "aaaa", "cname", "mx", "ns", "srv", "txt"]
        .iter()
        .map(|k| format!("/public-dns/v2/dns/{id}/{k}/"))
        .collect();
    assert_eq!(gets, expected);
}

/// A listing or a read that does not have the documented shape is an error, never a shorter
/// result, and nothing is written after a short read.
#[tokio::test]
async fn vk_cloud_truncated_rrset_listing_is_protocol() {
    let (mock, client) = setup().await;
    mock.control().insert_record(
        ZONE,
        "a",
        "www",
        serde_json::json!({"ipv4": "192.0.2.1"}),
        60,
    );
    let a = "/public-dns/v2/dns/*/a/";
    for body in [
        r#"{"records":[]}"#,
        r#"[{"uuid":"00000000-0000-4000-8000-0000000000aa","ipv4":"192.0.2.1"}]"#,
        r#"[{"name":"www","ipv4":"192.0.2.1"}]"#,
        r#"[{"uuid":"00000000-0000-4000-8000-0000000000aa","name":"www","ipv4":"192.0.2.1"}"#,
        "null",
    ] {
        mock.faults().push(Fault::on("GET", a).respond(200, body));
        let e = client.list_rrsets(&zone()).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
        mock.faults().push(Fault::on("GET", a).respond(200, body));
        let e = client
            .get_rrset(&zone(), &dn("www.example.org"), RecordType::A)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
        let set = rr("www.example.org", RecordType::A, None, &["192.0.2.2"]);
        mock.faults().push(Fault::on("GET", a).respond(200, body));
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
        mock.faults().push(Fault::on("GET", a).respond(200, body));
        let e = client
            .delete_rrset(&zone(), &dn("www.example.org"), RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
    }
    // One failed type fails the whole listing.
    mock.faults().push(
        Fault::on("GET", "/public-dns/v2/dns/*/srv/")
            .status(500)
            .always(),
    );
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    mock.faults().clear();
    assert_eq!(record_writes(&mock), 0);
}

/// Records at other names, other types at the same name and a name that only looks like ours are
/// untouched by every operation.
#[tokio::test]
async fn vk_cloud_record_operations_touch_only_their_rrset() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_txt(ZONE, "www", "foreign", 300);
    control.insert_record(
        ZONE,
        "aaaa",
        "www",
        serde_json::json!({"ipv6": "2001:db8::1"}),
        300,
    );
    control.insert_record(
        ZONE,
        "a",
        "x.www",
        serde_json::json!({"ipv4": "192.0.2.1"}),
        300,
    );
    control.insert_record(
        ZONE,
        "a",
        "www.example.org",
        serde_json::json!({"ipv4": "192.0.2.1"}),
        300,
    );
    control.insert_record(
        ZONE,
        "cname",
        "www2",
        serde_json::json!({"content": "t.example.net"}),
        300,
    );
    let others = control.all_records();

    let www = "www.example.org";
    let set = rr(www, RecordType::A, None, &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let set = rr(www, RecordType::A, None, &["192.0.2.5", "192.0.2.6"]);
    client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::CNAME, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
    assert_eq!(control.all_records(), others);
}

/// A replacement creates the missing records before it deletes the surplus ones. A failure part
/// way leaves a superset of the old values, never a subset, and a repeat sends only the rest.
#[tokio::test]
async fn vk_cloud_replacement_creates_before_it_deletes() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record(
        ZONE,
        "a",
        "www",
        serde_json::json!({"ipv4": "192.0.2.1"}),
        300,
    );
    control.insert_record(
        ZONE,
        "a",
        "www",
        serde_json::json!({"ipv4": "192.0.2.2"}),
        300,
    );
    let wanted = rr(www, RecordType::A, None, &["192.0.2.3", "192.0.2.4"]);

    // The second create fails: the old values are all there, with the first new one.
    mock.faults()
        .push(Fault::on("POST", COLLECTIONS).skip(1).status(502));
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(
        stored(&mock, "a", "www"),
        ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    );
    assert_eq!(mock.log().count(Some("DELETE"), MEMBERS), 0);

    // The first delete is refused: every wanted value is published, the old ones too.
    mock.faults().push(Fault::on("DELETE", MEMBERS).status(403));
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    assert_eq!(
        stored(&mock, "a", "www"),
        ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]
    );

    // The repeat converges, then nothing is left to do.
    mock.log().clear();
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, "a", "www"), ["192.0.2.3", "192.0.2.4"]);
    assert_eq!(mock.log().count(Some("POST"), COLLECTIONS), 0);
    assert_eq!(mock.log().count(Some("DELETE"), MEMBERS), 2);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );

    // The order of the requests of one replacement.
    mock.log().clear();
    let next = rr(www, RecordType::A, None, &["192.0.2.5"]);
    client.set_rrset(&zone(), &next, Expect::Any).await.unwrap();
    let methods: Vec<String> = mock
        .log()
        .entries()
        .into_iter()
        .filter(|r| r.method != "GET")
        .map(|r| r.method.to_string())
        .collect();
    assert_eq!(methods, ["POST", "DELETE", "DELETE"]);
}

/// A CNAME is replaced by one in-place update of its target (`PUT …/cname/{record}` with
/// `content`), never by a delete and a create and never by a second record next to the first.
/// The record keeps its identifier and its TTL.
#[tokio::test]
async fn vk_cloud_cname_is_changed_in_place() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let uuid = control.insert_record(
        ZONE,
        "cname",
        "www",
        serde_json::json!({"content": "old.example.net"}),
        300,
    );
    for requested in [None, Some(300)] {
        let new = rr(
            "www.example.org",
            RecordType::CNAME,
            requested,
            &[if requested.is_none() {
                "new.example.net."
            } else {
                "newer.example.net."
            }],
        );
        mock.log().clear();
        assert_eq!(
            client.set_rrset(&zone(), &new, Expect::Any).await.unwrap(),
            SetOutcome::Replaced
        );
        let records = control.records_of(ZONE, "cname", "www");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].uuid, uuid);
        assert_eq!(records[0].ttl, 300);
        let writes: Vec<(String, String, serde_json::Value)> = mock
            .log()
            .entries()
            .into_iter()
            .filter(|r| r.method != "GET" && r.path != TOKENS)
            .map(|r| {
                (
                    r.method.to_string(),
                    r.path.clone(),
                    serde_json::from_slice(&r.body).unwrap(),
                )
            })
            .collect();
        let target = new.records()[0].as_str().trim_end_matches('.').to_owned();
        assert_eq!(
            writes,
            [(
                "PUT".to_owned(),
                format!("/public-dns/v2/dns/{}/cname/{uuid}", control.zone_id(ZONE)),
                serde_json::json!({ "content": target }),
            )]
        );
        assert_eq!(
            records[0].field("content").unwrap(),
            target,
            "{requested:?}"
        );
    }
}

/// Replacing a CNAME never leaves the name without it (for example the old target
/// replaced by a one-label target the API refuses). A target that breaks the documented
/// structure of `content-cname` is refused before any write; a change the API refuses is one
/// request, after which the old record is as it was; a TTL change, which the update cannot
/// carry, is refused before any write. Each repeat ends the same way.
#[tokio::test]
async fn vk_cloud_refused_cname_change_keeps_the_old_record() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record(
        ZONE,
        "cname",
        "www",
        serde_json::json!({"content": "old.example.net"}),
        300,
    );
    let old = control.all_records();
    let www = "www.example.org";
    for _ in 0..2 {
        for target in ["intranet.", "-x.example.net.", "x.example-."] {
            mock.log().clear();
            let set = rr(www, RecordType::CNAME, None, &[target]);
            let e = client
                .set_rrset(&zone(), &set, Expect::Any)
                .await
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidInput, "{target}: {e:?}");
            assert_eq!(record_writes(&mock), 0, "{target}");
            assert_eq!(control.all_records(), old, "{target}");
        }

        mock.log().clear();
        mock.faults().push(Fault::on("PUT", MEMBERS).status(400));
        let set = rr(www, RecordType::CNAME, None, &["new.example.net."]);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
        assert_eq!(mock.log().count(Some("PUT"), MEMBERS), 1);
        assert_eq!(record_writes(&mock), 1);
        assert_eq!(control.all_records(), old);

        mock.log().clear();
        let set = rr(www, RecordType::CNAME, Some(600), &["new.example.net."]);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
        assert_eq!(record_writes(&mock), 0);
        assert_eq!(control.all_records(), old);
    }

    // A record removed after the read: the update answers 404, nothing is written, and the
    // repeat creates the record.
    let hook = control.clone();
    let uuid = old[0].uuid.clone();
    mock.faults()
        .push(Fault::on("PUT", MEMBERS).run(move || hook.delete_record(&uuid)));
    let set = rr(www, RecordType::CNAME, None, &["new.example.net."]);
    let e = client
        .set_rrset(&zone(), &set, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(control.all_records().is_empty());
    assert_eq!(
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
        SetOutcome::Created
    );
    assert_eq!(stored(&mock, "cname", "www"), ["new.example.net"]);
}

/// A CNAME change never deletes the last CNAME record of the name before its replacement exists,
/// whatever the API refuses: with every create refused, a change, also of a name that holds
/// several CNAME records, leaves a CNAME record at the name. The client changes the record in
/// place (pinned by `vk_cloud_cname_is_changed_in_place`). Were the layer ever to plan a delete
/// and then a create for this client, the client's plan check refuses that plan with `Protocol`
/// before any write; this test accepts that answer and checks only that the name keeps its
/// record, so that it fails for the plan check missing and not for the plan check working.
#[tokio::test]
async fn vk_cloud_cname_is_never_deleted_before_its_replacement() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let emptied = Arc::new(AtomicBool::new(false));
    for (old, refused_update) in [
        (&["old.example.net"][..], false),
        (&["old.example.net"][..], true),
        (&["a.example.net", "b.example.net"][..], false),
        (&["a.example.net", "b.example.net"][..], true),
    ] {
        for record in control.records_of(ZONE, "cname", "www") {
            control.delete_record(&record.uuid);
        }
        for target in old {
            control.insert_record(
                ZONE,
                "cname",
                "www",
                serde_json::json!({"content": target}),
                300,
            );
        }
        mock.faults().clear();
        mock.log().clear();
        // Before every delete: would it remove the last CNAME record at the name?
        let (hook, flag) = (control.clone(), emptied.clone());
        mock.faults()
            .push(Fault::on("DELETE", MEMBERS).always().run(move || {
                if hook.records_of(ZONE, "cname", "www").len() <= 1 {
                    flag.store(true, Ordering::SeqCst);
                }
            }));
        mock.faults()
            .push(Fault::on("POST", COLLECTIONS).always().status(400));
        if refused_update {
            mock.faults().push(Fault::on("PUT", MEMBERS).status(400));
        }
        let before = stored(&mock, "cname", "www");
        let set = rr(www, RecordType::CNAME, None, &["new.example.net."]);
        let result = client.set_rrset(&zone(), &set, Expect::Any).await;
        let label = format!("{old:?}, update refused: {refused_update}");
        match result {
            Ok(outcome) => {
                assert!(!refused_update, "{label}");
                assert_eq!(outcome, SetOutcome::Replaced, "{label}");
                assert_eq!(
                    stored(&mock, "cname", "www"),
                    ["new.example.net"],
                    "{label}"
                );
            }
            // A plan refused before any write leaves every record.
            Err(e) if e.kind() == ErrorKind::Protocol => {
                assert_eq!(record_writes(&mock), 0, "{label}");
                assert_eq!(stored(&mock, "cname", "www"), before, "{label}");
            }
            Err(e) => assert_eq!(e.kind(), ErrorKind::Rejected, "{label}: {e:?}"),
        }
        assert!(
            !control.records_of(ZONE, "cname", "www").is_empty(),
            "{label}"
        );
        assert!(!emptied.load(Ordering::SeqCst), "{label}");
        assert_eq!(mock.log().count(Some("POST"), COLLECTIONS), 0, "{label}");
    }
    mock.faults().clear();
}

/// Two clients sharing a `Context` write one name at once, the first create delayed: the second
/// reads after the first wrote, so its `Expect::Absent` fails.
#[tokio::test]
async fn vk_cloud_concurrent_record_writes_are_serialized() {
    let mock = VkCloudMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, PASSWORD, &ctx);
    let b = client_with(&mock, PASSWORD, &ctx);
    mock.faults()
        .push(Fault::on("POST", COLLECTIONS).delay(Duration::from_millis(300)));
    let first = rr("www.example.org", RecordType::A, None, &["192.0.2.1"]);
    let second = rr("www.example.org", RecordType::A, None, &["192.0.2.2"]);
    let zone = zone();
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
    assert_eq!(mock.control().records_of(ZONE, "a", "www").len(), 1);
}

/// Creates are sent once whatever the answer (502, 429, 401); the delete of one record by its
/// identifier is repeated by the transport after a 502, a 429 and a 401.
#[tokio::test]
async fn vk_cloud_record_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let set = rr(www, RecordType::MX, None, &["10 mail.example.org."]);
    for (fault, kind) in [
        (
            Fault::on("POST", COLLECTIONS).status(502),
            ErrorKind::Transient,
        ),
        (
            Fault::on("POST", COLLECTIONS).rate_limited("1"),
            ErrorKind::RateLimited,
        ),
        (
            Fault::on("POST", COLLECTIONS).status(401),
            ErrorKind::Transient,
        ),
    ] {
        mock.log().clear();
        mock.faults().push(fault);
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(mock.log().count(Some("POST"), COLLECTIONS), 1);
        assert!(control.all_records().is_empty());
    }
    assert_eq!(
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
        SetOutcome::Created
    );
    for fault in [
        Fault::on("DELETE", MEMBERS).status(502),
        Fault::on("DELETE", MEMBERS).rate_limited("1"),
        Fault::on("DELETE", MEMBERS).status(401),
    ] {
        mock.log().clear();
        mock.faults().push(fault);
        assert_eq!(
            client
                .delete_rrset(&zone(), &dn(www), RecordType::MX, Expect::Any)
                .await
                .unwrap(),
            DeleteOutcome::Deleted
        );
        assert_eq!(mock.log().count(Some("DELETE"), MEMBERS), 2);
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
    }
    assert_eq!(mock.log().count(Some("PUT"), MEMBERS), 0);

    // The in-place update of a CNAME is sent once whatever the answer.
    control.insert_record(
        ZONE,
        "cname",
        "alias",
        serde_json::json!({"content": "old.example.net"}),
        300,
    );
    let before = control.records_of(ZONE, "cname", "alias");
    let cname = rr(
        "alias.example.org",
        RecordType::CNAME,
        None,
        &["new.example.net."],
    );
    for (fault, kind) in [
        (Fault::on("PUT", MEMBERS).status(502), ErrorKind::Transient),
        (
            Fault::on("PUT", MEMBERS).rate_limited("1"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("PUT", MEMBERS).status(401), ErrorKind::Transient),
    ] {
        mock.log().clear();
        mock.faults().push(fault);
        let e = client
            .set_rrset(&zone(), &cname, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(mock.log().count(Some("PUT"), MEMBERS), 1);
        assert_eq!(record_writes(&mock), 1);
        assert_eq!(control.records_of(ZONE, "cname", "alias"), before);
    }
}

/// The record-level requests as the OpenAPI describes them: one listing of the type, the create
/// with the relative name, the type's fields and the TTL, the delete by identifier on the type's
/// path.
#[tokio::test]
async fn vk_cloud_record_request_shapes() {
    let (mock, client) = setup().await;
    let id = mock.control().zone_id(ZONE);
    for (set, kind, body) in [
        (
            rr("example.org", RecordType::A, None, &["192.0.2.1"]),
            "a",
            serde_json::json!({"name": "@", "ipv4": "192.0.2.1", "ttl": 60}),
        ),
        (
            rr(
                "v6.example.org",
                RecordType::AAAA,
                Some(120),
                &["2001:db8::1"],
            ),
            "aaaa",
            serde_json::json!({"name": "v6", "ipv6": "2001:db8::1", "ttl": 120}),
        ),
        (
            rr(
                "www.example.org",
                RecordType::CNAME,
                None,
                &["t.example.net."],
            ),
            "cname",
            serde_json::json!({"name": "www", "content": "t.example.net", "ttl": 60}),
        ),
        (
            rr(
                "sub.example.org",
                RecordType::NS,
                None,
                &["ns1.example.net."],
            ),
            "ns",
            serde_json::json!({"name": "sub", "content": "ns1.example.net", "ttl": 60}),
        ),
        (
            rr(
                "example.org",
                RecordType::MX,
                None,
                &["10 mail.example.org."],
            ),
            "mx",
            serde_json::json!({
                "name": "@", "content": "mail.example.org", "priority": 10, "ttl": 60
            }),
        ),
        (
            rr(
                "_sip._udp.example.org",
                RecordType::SRV,
                None,
                &["1 2 3 sip.example.org."],
            ),
            "srv",
            serde_json::json!({
                "name": "_sip._udp", "priority": 1, "weight": 2, "port": 3,
                "host": "sip.example.org", "ttl": 60
            }),
        ),
        (
            rr("*.example.org", RecordType::TXT, None, &["\"v1\""]),
            "txt",
            serde_json::json!({"name": "*", "content": "v1", "ttl": 60}),
        ),
    ] {
        mock.log().clear();
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap();
        let entries = mock.log().entries();
        let gets: Vec<&str> = entries
            .iter()
            .filter(|r| r.method == "GET" && r.path != ZONES)
            .map(|r| r.path.as_str())
            .collect();
        let collection = format!("/public-dns/v2/dns/{id}/{kind}/");
        // One listing of the type; a second one when the first, under the cached zone
        // identifier, found nothing and the zone was looked up again.
        assert!(!gets.is_empty() && gets.len() <= 2, "{kind}: {gets:?}");
        assert!(gets.iter().all(|p| *p == collection), "{kind}: {gets:?}");
        let post = mock
            .log()
            .matching(Some("POST"), COLLECTIONS)
            .pop()
            .unwrap();
        assert_eq!(post.path, collection, "{kind}");
        assert_eq!(post.body_json().unwrap(), body, "{kind}");

        mock.log().clear();
        client
            .delete_rrset(&zone(), set.name(), set.rtype(), Expect::Any)
            .await
            .unwrap();
        let uuid = post_uuid(&mock, kind);
        assert!(uuid.is_none(), "{kind}: the record was not deleted");
        let delete = mock.log().matching(Some("DELETE"), MEMBERS).pop().unwrap();
        assert!(
            delete.path.starts_with(&collection),
            "{kind}: {}",
            delete.path
        );
    }
    assert_eq!(record_writes(&mock), 1);
}

/// The identifier of the one record of type `kind` the mock holds, if any.
fn post_uuid(mock: &VkCloudMock, kind: &str) -> Option<String> {
    mock.control()
        .all_records()
        .into_iter()
        .find(|r| r.kind == kind)
        .map(|r| r.uuid)
}

/// After the zone is recreated under a new identifier, the record-level operations look it up
/// again: a read under the cached identifier that finds nothing is confirmed by a fresh lookup,
/// and never reported as an absent rrset while the records are published.
#[tokio::test]
async fn vk_cloud_record_stale_zone_id() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let set = rr(www, RecordType::A, None, &["192.0.2.1"]);
    client
        .set_rrset(&zone(), &set, Expect::Absent)
        .await
        .unwrap();
    let expected = set.clone().with_ttl(ttl(60));

    control.recreate_zone(ZONE);
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(www), RecordType::A)
            .await
            .unwrap(),
        Some(expected.clone())
    );
    control.recreate_zone(ZONE);
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets, std::slice::from_ref(&expected));
    control.recreate_zone(ZONE);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Matches(&expected))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(control.all_records().is_empty());

    // An empty listing answered `200 []` under the cached identifier is confirmed the same way.
    let mut seed = Seed::standard();
    seed.empty_is_404 = false;
    seed.unknown_zone_lists_empty = true;
    let (mock, client) = setup_with(seed).await;
    client
        .set_rrset(&zone(), &set, Expect::Absent)
        .await
        .unwrap();
    mock.control().recreate_zone(ZONE);
    assert_eq!(
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::PreconditionFailed
    );
}

/// A delete answered 404 is a success only when a new read, under a freshly looked-up zone, no
/// longer finds the value; with the zone recreated (and the record in it) the answer is a
/// retryable `Conflict` and the repeat converges.
#[tokio::test]
async fn vk_cloud_record_delete_not_found_reads_again() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let set = rr(www, RecordType::A, None, &["192.0.2.1"]);
    client
        .set_rrset(&zone(), &set, Expect::Absent)
        .await
        .unwrap();

    let hook = control.clone();
    mock.faults()
        .push(Fault::on("DELETE", MEMBERS).run(move || {
            hook.recreate_zone(ZONE);
        }));
    let e = client
        .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );

    // Deleted by someone else between the read and the delete: done.
    client
        .set_rrset(&zone(), &set, Expect::Absent)
        .await
        .unwrap();
    let uuid = post_uuid(&mock, "a").unwrap();
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("DELETE", MEMBERS).run(move || hook.delete_record(&uuid)));
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(control.all_records().is_empty());
}

/// A create refused because another writer created the same record after the read is a
/// retryable `Conflict` (found by a new read), and the repeat reports it unchanged; any other
/// refusal is the error.
#[tokio::test]
async fn vk_cloud_refused_record_create_reads_again() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let set = rr("www.example.org", RecordType::A, None, &["192.0.2.1"]);
    let hook = control.clone();
    mock.faults()
        .push(Fault::on("POST", COLLECTIONS).run(move || {
            hook.insert_record(
                ZONE,
                "a",
                "www",
                serde_json::json!({"ipv4": "192.0.2.1"}),
                60,
            );
        }));
    let e = client
        .set_rrset(&zone(), &set, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap(),
        SetOutcome::Unchanged
    );

    mock.faults()
        .push(Fault::on("POST", COLLECTIONS).status(400));
    let other = rr("x.example.org", RecordType::A, None, &["192.0.2.2"]);
    let e = client
        .set_rrset(&zone(), &other, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(control.records_of(ZONE, "a", "x").len(), 0);
}

/// What the echo answers for each record-level request kind.
#[derive(Clone, Copy, Debug)]
enum RecordRequest {
    /// A create: no A record at the name.
    Create,
    /// A delete: TXT records at the name.
    Delete,
    /// An in-place update: one CNAME record at the name.
    Update,
    /// A record listing of the zone listing: the type listings are the echo.
    List,
}

/// A renderer that answers the zone listing like the API and, unless `records_echo`, every
/// record listing with TXT-shaped records at [`REL`] (a foreign value and `v1`); every other
/// request gets `errors`.
fn record_listings_then(errors: Render, records_echo: bool) -> Render {
    let listings = listings_then(errors.clone(), true);
    Arc::new(move |e: &Echoed| {
        if e.method == Method::GET && (e.path.ends_with("/dns/") || !records_echo) {
            return listings(e);
        }
        errors(e)
    })
}

/// A renderer that answers the zone listing like the API and the CNAME listing with one record
/// at [`REL`]; every other request gets `errors`.
fn cname_listing_then(errors: Render) -> Render {
    let listings = listings_then(errors.clone(), false);
    Arc::new(move |e: &Echoed| {
        if e.method == Method::GET && e.path.ends_with("/cname/") {
            let body = serde_json::json!([{
                "uuid": "00000000-0000-4000-8000-000000000012",
                "name": REL,
                "dns": "/v2/dns/00000000-0000-4000-8000-000000000001",
                "content": "old.example.net",
                "ttl": 60
            }]);
            return (StatusCode::OK, axum::Json(body)).into_response();
        }
        if e.method == Method::GET && e.path.ends_with("/dns/") {
            return listings(e);
        }
        errors(e)
    })
}

/// The record-level requests against an echo, for every dialect: the create, the delete, the
/// in-place update and the per-type listing. No canary and no issued token in any error or `Debug`, and the error shows
/// the redaction.
#[tokio::test]
async fn vk_cloud_secret_echo_record_level() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    let secrets = [CANARY_PASSWORD, DEFAULT_ISSUED_TOKEN];
    for dialect in dialects() {
        for (kind, statuses) in [
            // A 401 to a create is not repeated and carries no echo (the token is renewed by
            // the operation's repeat); the read and the token request cover the 401 body.
            (RecordRequest::Create, [400, 403, 409, 500].as_slice()),
            // A 5xx to a delete by identifier or a listing is repeated by the transport with
            // back-off: it adds time and no coverage.
            (RecordRequest::Delete, [400, 403, 409].as_slice()),
            // An update is sent once, like a create.
            (RecordRequest::Update, [400, 403, 409, 500].as_slice()),
            (RecordRequest::List, [400, 401, 403].as_slice()),
        ] {
            for &status in statuses {
                let label = format!("{} {:?} {status} {kind:?}", dialect.name, dialect.spelling);
                let render = match kind {
                    RecordRequest::Update => cname_listing_then(dialect.render.clone()),
                    _ => record_listings_then(
                        dialect.render.clone(),
                        matches!(kind, RecordRequest::List),
                    ),
                };
                echo.reset(
                    dialect
                        .echo(status)
                        .render_under("/public-dns/v2/dns", render),
                );
                let client = echo_client(&echo, &echo.token_url(), &ctx);
                let result = match kind {
                    RecordRequest::Create => {
                        let set = rr(NAME, RecordType::A, None, &["192.0.2.1"]);
                        client
                            .set_rrset(&zone(), &set, Expect::Any)
                            .await
                            .map(|o| format!("{o:?}"))
                    }
                    RecordRequest::Delete => client
                        .delete_rrset(&zone(), &name(), RecordType::TXT, Expect::Any)
                        .await
                        .map(|o| format!("{o:?}")),
                    RecordRequest::Update => {
                        let set = rr(NAME, RecordType::CNAME, None, &["new.example.net."]);
                        client
                            .set_rrset(&zone(), &set, Expect::Any)
                            .await
                            .map(|o| format!("{o:?}"))
                    }
                    RecordRequest::List => client
                        .list_rrsets(&zone())
                        .await
                        .map(|l| format!("{} rrsets", l.rrsets.len())),
                };
                let text = match result {
                    Ok(outcome) => panic!("{label}: the echo accepted the request: {outcome}"),
                    Err(e) => format!("{e} | {e:?} | {client:?}"),
                };
                assert!(
                    text.contains(REDACTED),
                    "{label}: the echo did not reach the error: {text}"
                );
                assert_clean(&label, &text, &secrets);
                let (method, path) = match kind {
                    RecordRequest::Create => ("POST", COLLECTIONS),
                    RecordRequest::Delete => ("DELETE", MEMBERS),
                    RecordRequest::Update => ("PUT", MEMBERS),
                    RecordRequest::List => ("GET", "/public-dns/v2/dns/*/a/"),
                };
                assert!(
                    echo.log().count(Some(method), path) >= 1,
                    "{label}: the request did not reach the echo"
                );
            }
        }
    }
}

// ---- SOA (design section 3.10) ------------------------------------------------------------------

/// Requests of one zone's own path (`GET` and `PUT /v2/dns/{DnsUuid}`) the mock received:
/// (reads, writes). The zone listing (`/v2/dns/`) is not one.
fn zone_requests(mock: &VkCloudMock) -> (usize, usize) {
    let own = |method: &str| {
        mock.log()
            .entries()
            .into_iter()
            .filter(|r| r.method.as_str() == method)
            .filter(|r| {
                r.path
                    .strip_prefix(ZONES)
                    .is_some_and(|id| !id.is_empty() && !id.contains('/'))
            })
            .count()
    };
    (own("GET"), own("PUT"))
}

/// What `get_soa` reports for the mock's new zone (`zonewright_mock::vk_cloud`): every field but
/// the TTL.
fn seeded_soa() -> SoaFields {
    SoaFields {
        mname: Some(TargetName::parse("ns1.example.test.").unwrap()),
        rname: Some(TargetName::parse("admin.example.test.").unwrap()),
        serial: Some(1),
        refresh: Some(86_400),
        retry: Some(7200),
        expire: Some(3_600_000),
        minimum: Some(86_400),
        ttl: None,
    }
}

fn rname_update(text: &str) -> SoaFields {
    SoaFields {
        rname: Some(TargetName::parse(text).unwrap()),
        ..SoaFields::default()
    }
}

/// `get_soa` reads the zone (`Dns_Get`): every field but the TTL, RNAME from the address. The
/// zone's identifier is resolved once and cached; a stale one is resolved again; a missing zone
/// is `ZoneNotFound`; a zone without any SOA member is `Protocol`.
#[tokio::test]
async fn vk_cloud_get_soa() {
    let (mock, client) = setup().await;
    assert_eq!(client.get_soa(&zone()).await.unwrap(), seeded_soa());
    assert_eq!(mock.log().count(Some("GET"), ZONES), 1, "the zone resolved");
    assert_eq!(zone_requests(&mock), (1, 0));
    mock.log().clear();
    mock.control().edit_soa(ZONE, |soa| {
        soa.rname = "first\\.last.example.org.".into();
        soa.minimum = 300;
    });
    let read = client.get_soa(&zone()).await.unwrap();
    assert_eq!(
        read.rname,
        Some(TargetName::parse("first\\.last.example.org.").unwrap())
    );
    assert_eq!(read.minimum, Some(300));
    assert_eq!(zone_requests(&mock), (1, 0));
    assert_eq!(
        mock.log().count(Some("GET"), ZONES),
        0,
        "the identifier cached"
    );

    // The zone created again under another identifier: the cached one answers 404.
    mock.control().recreate_zone(ZONE);
    mock.log().clear();
    assert_eq!(client.get_soa(&zone()).await.unwrap().minimum, Some(300));
    assert_eq!(zone_requests(&mock), (2, 0));

    let e = client.get_soa(&dn("missing.example")).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");

    mock.faults().push(
        Fault::on("GET", "/public-dns/v2/dns/*")
            .when(|r| r.path != ZONES)
            .respond(200, r#"{"zone":"example.org","status":"active"}"#),
    );
    let e = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

/// RNAME, the one offered field, is written as the address alone (`Dns_Update`) and read back;
/// a dot inside the local part travels as an escaped dot of the label; a repeat is `Unchanged`
/// with one read and no write. Nothing else of the SOA changes.
#[tokio::test]
async fn vk_cloud_update_soa_fields() {
    let (mock, client) = setup().await;
    let caps = ProviderId::VkCloud.meta().capabilities;
    assert_eq!(caps.soa_fields, [SoaField::Rname]);
    for (rname, address) in [
        ("hostmaster.example.org.", "hostmaster@example.org"),
        ("first\\.last.example.org.", "first.last@example.org"),
    ] {
        let update = rname_update(rname);
        mock.log().clear();
        assert_eq!(
            client.update_soa(&zone(), &update).await.unwrap(),
            SetOutcome::Replaced,
            "{rname}"
        );
        assert_eq!(zone_requests(&mock), (2, 1), "{rname}");
        let put = mock
            .log()
            .entries()
            .into_iter()
            .find(|r| r.method == Method::PUT)
            .unwrap();
        assert_eq!(
            put.body_json().unwrap(),
            serde_json::json!({ "soa_admin_email": address })
        );
        let read = client.get_soa(&zone()).await.unwrap();
        assert_eq!(
            read,
            SoaFields {
                rname: update.rname.clone(),
                ..seeded_soa()
            }
        );
        mock.log().clear();
        assert_eq!(
            client.update_soa(&zone(), &update).await.unwrap(),
            SetOutcome::Unchanged
        );
        assert_eq!(zone_requests(&mock), (1, 0));
    }
}

/// Refused before any request: every field but RNAME, an empty update, an RNAME without a
/// domain or with an octet outside the mapped set, an address shorter than 5 characters. A
/// refusal of the write is `Rejected`, a `404` `ZoneNotFound`; a failed write is sent once.
#[tokio::test]
async fn vk_cloud_update_soa_refusals() {
    let (mock, client) = setup().await;
    for field in SoaField::ALL.into_iter().filter(|f| *f != SoaField::Rname) {
        let mut update = SoaFields::default();
        match field {
            SoaField::Mname => update.mname = Some(TargetName::parse("ns.example.net.").unwrap()),
            SoaField::Serial => update.serial = Some(2),
            SoaField::Refresh => update.refresh = Some(3600),
            SoaField::Retry => update.retry = Some(600),
            SoaField::Expire => update.expire = Some(604_800),
            SoaField::Minimum => update.minimum = Some(300),
            SoaField::Ttl => update.ttl = Some(RrsetTtl::from_secs(3600).unwrap()),
            SoaField::Rname => panic!("RNAME is offered"),
        }
        let e = client.update_soa(&zone(), &update).await.unwrap_err();
        assert_eq!(
            e.unsupported_part(),
            Some(zonewright::OperationPart::SoaField(field)),
            "{e:?}"
        );
    }
    let e = client
        .update_soa(&zone(), &SoaFields::default())
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    for rname in [
        "hostmaster.",
        "we\\032ird.example.org.",
        "a\\@b.example.org.",
        "a.b.",
        // A domain label outside the host-name rule (`admin@ex@ample.org` would be sent).
        "admin.ex\\@ample.org.",
        "admin.ex_ample.org.",
    ] {
        let e = client
            .update_soa(&zone(), &rname_update(rname))
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{rname}: {e:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());

    let update = rname_update("hostmaster.example.org.");
    for (status, kind) in [(400, ErrorKind::Rejected), (409, ErrorKind::Rejected)] {
        mock.faults().push(
            Fault::on("PUT", "/public-dns/v2/dns/*").respond(status, r#"{"error":"refused"}"#),
        );
        let e = client.update_soa(&zone(), &update).await.unwrap_err();
        assert_eq!(e.kind(), kind, "{status}: {e:?}");
    }
    mock.faults()
        .push(Fault::on("PUT", "/public-dns/v2/dns/*").respond(404, r#"{"error":"not found"}"#));
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ZoneNotFound, "{e:?}");
    mock.log().clear();
    mock.faults()
        .push(Fault::on("PUT", "/public-dns/v2/dns/*").respond(500, r#"{"error":"internal"}"#));
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(zone_requests(&mock).1, 1, "a write is sent once");
    assert_eq!(
        mock.control().soa(ZONE).unwrap().rname,
        "admin.example.test."
    );
}

/// A provider that answers the write with success and keeps the old address is found by the
/// read after the write: `Rejected`, `maybe_applied`.
#[tokio::test]
async fn vk_cloud_update_soa_read_back() {
    let (mock, client) = setup().await;
    mock.control().keep_admin_email(true);
    let e = client
        .update_soa(&zone(), &rname_update("hostmaster.example.org."))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(zone_requests(&mock), (2, 1));
}

/// The SOA steps of the apex test through `client` at `zone`: the fields
/// read; RNAME changed to `hostmaster-zw-<tag>` of the zone, read back, and repeated as
/// `Unchanged` with one read of the zone and no write; the other fields and an apex NS write
/// refused without a request (`NOT APPLICABLE`). `requests` counts every request so far;
/// `zone_requests` the reads and writes of the zone's own path.
// The output of a live run is its record.
/// The steps of the apex test against the mock (`common::apex::twin`), and the restore of the
/// live test after a body that stopped half-way.
#[tokio::test]
async fn vk_cloud_apex_steps_hold_against_the_mock() {
    let (mock, client) = setup().await;
    let log = mock.log().clone();
    common::apex::twin(&client, &zone(), move || log.len()).await;
}

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------

/// The connection check, the zone listing and the record listing (`common::live::read_only`);
/// writes nothing. `live_vk_cloud_read_only` of `TESTING_PROVIDERS.md`, section 4.
///
/// Requests: a token request, the zone listing for the check and for `list_zones`, and one
/// listing per type the API has (seven) for `list_rrsets`; about 12 requests and no name-server
/// wait, under 15 s (an estimate: no run exists yet). Leaves nothing behind by design. NOT
/// APPLICABLE: nothing. NOT COVERED: a listing of more than one answer (the API documents no
/// paging; the transport's 4 MiB body limit bounds an answer).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_vk_cloud_read_only() {
    common::live::read_only(ProviderId::VkCloud).await;
}

/// A zone the account does not hold, an AAAA and an NS set, the smallest and the largest TTL
/// the client accepts (60 and 2147483647) (`common::live::probes`). `live_vk_cloud_probes` of
/// `TESTING_PROVIDERS.md`, section 4; it asks no name server.
///
/// Writes the AAAA set `v6`, the NS set `sub` (a delegation to a name outside the zone) and the
/// A sets `ttl-min` and `ttl-max`, below a generated label `<prefix>-<16 hex digits>`. About 30
/// requests and no name-server wait, under 30 s (an estimate: no run exists yet). Everything it
/// created is deleted by name and type afterwards, also when a step failed; it leaves nothing
/// behind by design. NOT APPLICABLE: nothing. NOT COVERED: nothing; whether the API stores
/// 2147483647 (its OpenAPI states 2147483648 as the maximum) is what the probe shows.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_vk_cloud_probes() {
    common::live::probes(ProviderId::VkCloud).await;
}

/// The path of the identity service's token request: a `POST` that writes nothing in a zone.
const TOKEN_REQUEST: &str = "/auth/tokens";

/// Adds and removes two plain values at a generated name `_zw-live-<16 hex digits>` in the zone
/// `ZONEWRIGHT_LIVE_VK_CLOUD_ZONE`: `Created`, `Appended`, `AlreadyPresent`, then `Removed`,
/// `NotPresent`, `RrsetDeleted`. After the adds every name server must serve exactly the two
/// values, after the removals none (`common::live::dns`, `Dns::Exact`). A write of unknown
/// outcome is settled by a read (`common::live::settle_value`). The values are plain, the only
/// TXT class the client writes (`txt_plain_only`); `live_vk_cloud_assumptions` covers the
/// refusal of the others.
///
/// Requests: a token request, the zone listing, then per value operation one TXT listing and at
/// most one `POST` or `DELETE`; about 15 requests. Two name-server waits, each up to five
/// minutes (the provider states no propagation timeout). Expected duration: one to three
/// minutes (an estimate: no run exists yet). The new records get the smallest TTL the client
/// accepts, 60 (`TESTING_PROVIDERS.md`, section 5, item 8: the set changes and is removed).
/// Exactly the values it added are removed afterwards with the value operations,
/// also when the body failed; it leaves nothing behind by design. After a rate refusal nothing
/// more is sent, the cleanup included, and the name is printed for removal by hand
/// (`TESTING_PROVIDERS.md`, section 4, rule 5). NOT APPLICABLE: nothing. NOT COVERED: nothing.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_vk_cloud_add_and_remove() {
    const TEST: &str = "add_and_remove";
    let (client, zone) = common::live::client(ProviderId::VkCloud);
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
            // The smallest TTL the client accepts: the set changes and is removed
            // (`TESTING_PROVIDERS.md`, section 5, item 8).
            let ttl = common::live::smallest_ttl(ProviderId::VkCloud);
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
                ProviderId::VkCloud,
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
                ProviderId::VkCloud,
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
            left.push(format!("{name} TXT: {e}"));
        }
    }
    common::live::report_cleanup(TEST, &left);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "cleanup failed: {left:?}");
}

/// A record-level round trip at a generated name `<prefix>-<16 hex digits>` in the zone
/// `ZONEWRIGHT_LIVE_VK_CLOUD_ZONE`, on an A set: created with two members and the smallest TTL
/// (60) with `Expect::Absent`, read back equal, found in the listing; replaced with
/// `Expect::Matches` (one member kept, one lost: a create, then a delete), read back with the
/// TTL kept; set again unchanged with no write request; a change of the TTL alone, which the API
/// cannot make (its update bodies carry no TTL, `src/providers/vk_cloud/records.rs`), refused
/// with `InvalidInput` and no write request, the set read back as it was; deleted with
/// `Expect::Matches` and read as absent at once. Every write goes through `common::live::settle`
/// and its kin. Every name server is asked for exactly the set after the create, after the
/// replacement and after the delete (`common::live::dns`).
///
/// Requests: a token request, the zone listing, then for each operation one A listing and its
/// creates and deletes; about 20 requests. Three name-server waits, each up to five minutes (the
/// provider states no propagation timeout); the replaced and the deleted set can be served from
/// cache for their TTL of 60 s. Expected duration: two to five minutes (an estimate: no run
/// exists yet). The A rrset at the generated name, which only this test writes, is deleted
/// afterwards, also when the body failed; it leaves nothing behind by design. After a rate
/// refusal nothing more is sent, the cleanup included, and the name is printed for removal by
/// hand (`TESTING_PROVIDERS.md`, section 4, rule 5). NOT APPLICABLE: a change of the TTL alone
/// (the API cannot change the TTL of an existing record; its refusal before any write is checked
/// instead). NOT COVERED: nothing.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
#[allow(clippy::print_stderr)]
async fn live_vk_cloud_record_round_trip() {
    const TEST: &str = "record_round_trip";
    let (client, zone) = common::live::client(ProviderId::VkCloud);
    let prefix = common::live::env("ZONEWRIGHT_LIVE_VK_CLOUD_PREFIX");
    let name = zone
        .prepend(&format!("{prefix}-{:016x}", common::live::random_u64()))
        .unwrap();
    let set = |ttl: Option<u32>, texts: &[&str]| {
        RrSet::new(
            name.clone(),
            RecordType::A,
            ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
            texts.iter().map(|t| rdata(RecordType::A, t)),
        )
        .unwrap()
    };
    // The smallest TTL the client accepts: a changed or deleted set can be served from cache for
    // the TTL it had.
    let first = set(Some(PLAN_TTL), &["192.0.2.1", "192.0.2.2"]);
    let second = set(None, &["192.0.2.2", "192.0.2.3"]);
    let retuned = set(Some(PLAN_RETUNED_TTL), &["192.0.2.2", "192.0.2.3"]);
    common::live::announce(TEST, &[&name]);

    let body = {
        let (client, zone, name) = (client.clone(), zone.clone(), name.clone());
        tokio::spawn(async move {
            let requests = Requests::Live;
            let served = |records: &[RecordData]| {
                common::live::dns(
                    ProviderId::VkCloud,
                    &zone,
                    &name,
                    RecordType::A,
                    common::live::Dns::Exact(records.to_vec()),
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
            // The record that joins takes the TTL of the set.
            let kept = second.clone().with_ttl(first.ttl());
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                Some(kept.clone())
            );
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            assert_eq!(
                client.set_rrset(&zone, &second, Expect::Any).await.unwrap(),
                SetOutcome::Unchanged
            );
            assert!(
                !requests.wrote(mark),
                "an unchanged repeat wrote: {}",
                requests.sent(mark)
            );
            served(second.records()).await;
            eprintln!(
                "live: {TEST}: NOT APPLICABLE: a change of the TTL alone: the API cannot change \
                 the TTL of an existing record; its refusal before any write is checked"
            );
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            let refused = client.set_rrset(&zone, &retuned, Expect::Any).await;
            eprintln!(
                "live: {TEST}: a change of the TTL alone: {:?}, sent {}",
                refused.as_ref().map_err(Error::kind),
                requests.sent(mark)
            );
            assert_eq!(
                refused.as_ref().map_err(Error::kind).err(),
                Some(ErrorKind::InvalidInput),
                "{refused:?}"
            );
            assert!(!requests.wrote(mark), "the refusal wrote");
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                Some(kept.clone())
            );
            assert_eq!(
                common::live::settle_delete(
                    TEST,
                    "delete",
                    &client,
                    &zone,
                    &name,
                    RecordType::A,
                    DeleteOutcome::Deleted,
                    || client.delete_rrset(&zone, &name, RecordType::A, Expect::Matches(&kept)),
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
    let outcome = common::live::body_ended(TEST, &[&name], body.await);

    // Cleanup: the A rrset at the generated name, which nothing but this test wrote.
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

/// The TTL of every set of the assumptions but one, and of the round trip's: the smallest the
/// client accepts (`TtlSupport::PerRecord { min: 60, .. }`).
const PLAN_TTL: u32 = 60;

/// The TTL the refused changes of the TTL alone ask for.
const PLAN_RETUNED_TTL: u32 = 120;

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

    /// True when a request since `mark` was a write: anything but a `GET` and the identity
    /// service's token request.
    fn wrote(&self, mark: usize) -> bool {
        self.since(mark)
            .iter()
            .any(|(method, path, _)| method != "GET" && !path.ends_with(TOKEN_REQUEST))
    }

    /// The number of `DELETE` requests since `mark`.
    fn deletes(&self, mark: usize) -> usize {
        self.since(mark)
            .iter()
            .filter(|(method, _, _)| method == "DELETE")
            .count()
    }
}

/// The TTL a new rrset gets when the caller states none: the `ttl` of the settings the live
/// tests run with (60, the client's default, when they have none).
fn live_setting_ttl() -> RrsetTtl {
    let settings: serde_json::Value =
        serde_json::from_str(&common::live::env("ZONEWRIGHT_LIVE_VK_CLOUD_SETTINGS")).unwrap();
    let secs = settings.get("ttl").map_or(60, |ttl| {
        u32::try_from(ttl.as_u64().expect("a numeric ttl")).unwrap()
    });
    RrsetTtl::from_secs(secs).unwrap()
}

/// What a run of the assumptions writes, built once for the run and for its cleanup.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    /// `<prefix>-<16 hex digits>` below the zone: every name of the items but the experiment's
    /// is this or below it.
    base: DomainName,
    /// A second generated label, for the experiment of item 11.
    experiment: DomainName,
    tag: String,
    /// The TTL a set written without one must get: the `ttl` of the settings.
    setting_ttl: RrsetTtl,
}

impl Plan {
    fn new(
        zone: &DomainName,
        prefix: &str,
        tag: &str,
        experiment_tag: &str,
        setting_ttl: RrsetTtl,
    ) -> Plan {
        let base = zone.prepend(&format!("{prefix}-{tag}")).unwrap();
        let experiment = zone.prepend(&format!("{prefix}-{experiment_tag}")).unwrap();
        assert!(&base != zone && experiment != base);
        Plan {
            zone: zone.clone(),
            base,
            experiment,
            tag: tag.to_owned(),
            setting_ttl,
        }
    }

    /// `labels` below the base; the base itself for no labels.
    fn owner(&self, labels: &str) -> DomainName {
        if labels.is_empty() {
            return self.base.clone();
        }
        labels.rsplit('.').fold(self.base.clone(), |name, label| {
            name.prepend(label).unwrap()
        })
    }

    /// A value of the record-level TXT set: `t1` and `t4` plain, `t2` with `;` and `=`, `t3`
    /// exactly 255 octets. Plain values are the only TXT class the client writes.
    fn text(&self, which: &str) -> Txt {
        let tag = &self.tag;
        match which {
            "t2" => txt(&format!("v=DKIM1;k=rsa;p=zw{tag}")),
            "t3" => {
                let start = format!("zw-live-{tag}-");
                txt(&format!("{start}{}", "z".repeat(255 - start.len())))
            }
            other => txt(&format!("zw-live-{tag}-{other}")),
        }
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
                Some(RrsetTtl::from_secs(PLAN_TTL).unwrap()),
                texts.iter().map(|t| rdata(rtype, t)),
            )
            .unwrap()
        };
        let s = |text: &str| text.to_owned();
        vec![
            set("host", RecordType::A, &[s("192.0.2.1"), s("192.0.2.2")]),
            // The label itself.
            set(
                "",
                RecordType::AAAA,
                &[s("2001:db8::10"), s("2001:db8::11")],
            ),
            set("*", RecordType::A, &[s("192.0.2.20")]),
            set("alias", RecordType::CNAME, &[s("target.example.net.")]),
            set("alias-in", RecordType::CNAME, std::slice::from_ref(&host)),
            set("alias-apex", RecordType::CNAME, std::slice::from_ref(&zone)),
            set(
                "mx",
                RecordType::MX,
                &[format!("10 {host}"), s("20 mx.example.net.")],
            ),
            set("mx-apex", RecordType::MX, &[format!("10 {zone}")]),
            // Delegations below the zone: read through the API only.
            set(
                "sub",
                RecordType::NS,
                &[host.clone(), s("ns.zw-live.example.net.")],
            ),
            set("sub-apex", RecordType::NS, std::slice::from_ref(&zone)),
            // An SRV owner below the label: the service and protocol labels are followed by
            // more labels (the assumption of `records.rs`).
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
            RrSet::new(
                self.owner("txt"),
                RecordType::TXT,
                Some(RrsetTtl::from_secs(PLAN_TTL).unwrap()),
                ["t1", "t2", "t3"].map(|t| self.text(t).to_data().unwrap()),
            )
            .unwrap(),
            // The one set written without a TTL: the `ttl` of the settings applies.
            RrSet::new(
                self.owner("ttl-setting"),
                RecordType::A,
                None,
                [rdata(RecordType::A, "192.0.2.40")],
            )
            .unwrap(),
        ]
    }

    /// The two sets of the experiment.
    fn experiment_sets(&self) -> [RrSet; 2] {
        [("asked-first", "192.0.2.30"), ("*", "192.0.2.31")].map(|(label, address)| {
            RrSet::new(
                self.experiment.prepend(label).unwrap(),
                RecordType::A,
                Some(RrsetTtl::from_secs(PLAN_TTL).unwrap()),
                [rdata(RecordType::A, address)],
            )
            .unwrap()
        })
    }

    /// Every (name, type) the run may write: the cleanup list. The inputs of the refusals of
    /// item 7 are not here: the client never writes them.
    fn created(&self) -> Vec<(DomainName, RecordType)> {
        let mut created: Vec<(DomainName, RecordType)> = self
            .sets()
            .iter()
            .map(|s| (s.name().clone(), s.rtype()))
            .collect();
        created.push((self.owner("race"), RecordType::TXT));
        created.extend(
            self.experiment_sets()
                .iter()
                .map(|s| (s.name().clone(), s.rtype())),
        );
        created
    }

    /// The labels the run writes under.
    fn labels(&self) -> [DomainName; 2] {
        [self.base.clone(), self.experiment.clone()]
    }
}

/// The two clients of a run, of different contexts (so with name locks of their own).
struct Clients {
    client: Arc<AnyProvider>,
    other: Arc<AnyProvider>,
}

/// The end of the text of the item a rate refusal records: the run stops without another
/// request, and the live test sends no cleanup.
const STOPPED: &str = "a rate refusal: the run stopped without another request";

/// A rate refusal ended the run.
struct Stopped;

/// Failed waits for the name servers after which the remaining questions are not asked.
const DNS_FAILURES: usize = 2;

/// A set the name servers are asked for: its name, its type and every record it must hold.
type Asked = (DomainName, RecordType, Vec<RecordData>);

/// What the items met that the client does not assume; the run goes on.
struct Notes {
    failed: Vec<String>,
    /// Waits for the name servers that failed: each lasts the whole propagation timeout, so
    /// after [`DNS_FAILURES`] the remaining questions are not asked.
    dns_failures: usize,
    zone: DomainName,
    /// False against the mock: the name servers are not asked.
    dns: bool,
}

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
        if let Err(e) = result
            && e.kind() == ErrorKind::RateLimited
        {
            common::live::note(e);
            self.note(false, format!("{what}: {STOPPED}"));
            return Err(Stopped);
        }
        Ok(())
    }

    /// Asks every name server for exactly each set of one phase, in one wait
    /// ([`served_all`]). An NS set below the zone is a delegation, answered with a referral:
    /// printed as NOT APPLICABLE and not asked.
    #[allow(clippy::print_stderr)]
    async fn ask_all(&mut self, sets: Vec<Asked>, what: &str) {
        let mut asked = Vec::new();
        for (name, rtype, records) in sets {
            if rtype == RecordType::NS && name != self.zone {
                eprintln!(
                    "live: assumptions: NOT APPLICABLE: {name} {rtype} {what} at the name \
                     servers: a delegation is answered with a referral; read through the API only"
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
        if !self.dns {
            for (name, rtype, _) in &asked {
                eprintln!(
                    "live: dns: NOT ASKED: {name} {rtype} {what} (run without the name servers)"
                );
            }
            return;
        }
        if let Err(e) = served_all(&self.zone, &asked).await {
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
/// propagation timeout, five minutes where it states none (`ZONEWRIGHT_LIVE_DNS_TIMEOUT_SECS`
/// overrides it), and prints what every server answered last and when. Returns the sets of a
/// wait that did not hold in time. `ZONEWRIGHT_LIVE_DNS=off` skips it, printed.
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
        .or(ProviderId::VkCloud.meta().default_propagation_timeout)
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
                    "live: dns: NOT served exactly at every name server within {timeout:?} (each \
                     server's answers of the last round follow): {}",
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

/// What the name servers are asked for a set: its name, its type and its records.
fn asked(set: &RrSet) -> Asked {
    (set.name().clone(), set.rtype(), set.records().to_vec())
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

/// A TXT value as its text, for the record of a run.
fn shown(value: &Txt) -> String {
    String::from_utf8_lossy(value.as_bytes()).into_owned()
}

/// The items of the assumptions (`TESTING_PROVIDERS.md`, section 6), run by
/// `live_vk_cloud_assumptions` against the live API and by
/// `vk_cloud_assumptions_steps_hold_against_the_mock` against the mock. Returns what did not
/// hold; after a rate refusal the last entry ends with [`STOPPED`]. `dns` asks the zone's name
/// servers; without it every question is printed as not asked. The documentation of the live
/// test says what each item does.
async fn assumptions_steps(
    plan: Plan,
    clients: Clients,
    requests: Requests,
    dns: bool,
) -> Vec<String> {
    let mut notes = Notes {
        failed: Vec::new(),
        dns_failures: 0,
        zone: plan.zone.clone(),
        dns,
    };
    // A rate refusal is recorded in the notes; the items end there.
    let _ = items(&plan, &clients, &requests, &mut notes).await;
    notes.failed
}

/// The body of [`assumptions_steps`].
// The output of a run is its record.
#[allow(clippy::print_stderr, clippy::too_many_lines)]
async fn items(
    plan: &Plan,
    clients: &Clients,
    requests: &Requests,
    notes: &mut Notes,
) -> Result<(), Stopped> {
    const TEST: &str = "assumptions";
    let Clients { client, other } = clients;
    let zone = &plan.zone;
    let start = requests.mark();
    let meta = ProviderId::VkCloud.meta();
    let capabilities = meta.capabilities;
    let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
        panic!("the client's record types are not a list");
    };
    let writable: Vec<RecordType> = types
        .iter()
        .copied()
        .filter(|t| capabilities.can_write(*t))
        .collect();
    let timeout = meta
        .default_propagation_timeout
        .unwrap_or(Duration::from_secs(300));
    let plan_ttl = Some(RrsetTtl::from_secs(PLAN_TTL).unwrap());
    // The TTL a set reads with: the one it was written with, else that of the settings.
    let read_ttl = |set: &RrSet| set.ttl().or(Some(plan.setting_ttl));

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
        "live: {TEST}: NOT APPLICABLE: the zone's SOA through get_rrset: the API has no SOA \
         record (the zone object carries the SOA fields), so the client offers none; it reads \
         {:?}, sent {}",
        soa.as_ref().map_err(Error::kind),
        requests.sent(mark)
    );
    notes.go_on("SOA", &soa)?;
    notes.note(
        matches!(&soa, Err(e) if e.kind() == ErrorKind::UnsupportedRecordType),
        format!("the zone's SOA is not refused as a type the client does not offer: {soa:?}"),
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
            // One round: what the API lists and each server's answer, printed.
            observe(
                notes.dns,
                zone,
                zone,
                RecordType::NS,
                ns.records().to_vec(),
                Duration::from_secs(2),
            )
            .await;
        }
        other => {
            notes.note(
                false,
                format!("the zone's NS rrset cannot be read: {other:?}"),
            );
        }
    }
    // An observation for `api.rs`: whether the API answers a listing of a type without records
    // with `404` or with `200 []` is not documented. The label is new, so each read is empty.
    for rtype in &writable {
        let mark = requests.mark();
        let read = client.get_rrset(zone, &plan.base, *rtype).await;
        eprintln!(
            "live: {TEST}: {rtype} at the label before any write: {:?}, sent {}",
            read.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        notes.go_on("a read before any write", &read)?;
        notes.note(
            matches!(read, Ok(None)),
            format!("{rtype} at the new label reads {read:?}"),
        );
    }

    // 2. Every set: created, read back equal and canonical with its TTL, unchanged on a repeat.
    let sets = plan.sets();
    for rtype in &writable {
        notes.note(
            sets.iter().any(|s| s.rtype() == *rtype),
            format!("no set of the writable type {rtype}"),
        );
    }
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a set with the provider's default TTL: the provider has \
         none (`ProviderDefaultTtl::Absent`); asking for it is refused in item 7"
    );
    let mut state: Vec<RrSet> = Vec::new();
    for set in &sets {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        let outcome = common::live::settle_set(
            TEST,
            "create",
            client,
            zone,
            set,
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
            eprintln!("live: dns: NOT ASKED: {name} {rtype} as written: the create failed");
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
        // A set written without a TTL takes the one of the settings.
        notes.note(
            matches!(&read, Ok(Some(r)) if r.ttl() == read_ttl(set)),
            format!(
                "{name} {rtype} written with TTL {:?} reads {read:?}, expected TTL {:?}",
                set.ttl(),
                read_ttl(set)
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

    // 3. The listing: every set under the same name and type with the same records and TTL,
    // and nothing else under the label.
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
                .filter(|l| l.name().is_within(&plan.base))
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
                    below
                        .iter()
                        .any(|l| l.same_records(set) && l.ttl() == read_ttl(set)),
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
                    "the listing holds {} rrsets under the label, the items wrote {}",
                    below.len(),
                    state.len()
                ),
            );
        }
        Err(e) => {
            notes.note(false, format!("the listing failed: {e:?}"));
        }
    }

    // 4. The name servers serve exactly each set, in one wait; the wildcard is asked by its own
    // name.
    notes
        .ask_all(state.iter().map(asked).collect(), "as written")
        .await;

    // 5. Replacements that keep the TTL (none is requested), each read back, then one wait.
    let host = plan.owner("host").to_string();
    let replace = |labels: &str, rtype: RecordType, texts: &[String]| {
        RrSet::new(
            plan.owner(labels),
            rtype,
            None,
            texts.iter().map(|t| rdata(rtype, t)),
        )
        .unwrap()
    };
    let s = |text: &str| text.to_owned();
    let replacements = [
        // One member kept, one lost: a create, then a delete.
        replace("host", RecordType::A, &[s("192.0.2.2"), s("192.0.2.3")]),
        replace(
            "",
            RecordType::AAAA,
            &[s("2001:db8::11"), s("2001:db8::12")],
        ),
        // A target: one `PUT` in place.
        replace("alias", RecordType::CNAME, &[s("target2.example.net.")]),
        // A priority alone.
        replace(
            "mx",
            RecordType::MX,
            &[format!("30 {host}"), s("20 mx.example.net.")],
        ),
        // A delegation that keeps one name server and loses one (read through the API only).
        replace(
            "sub",
            RecordType::NS,
            &[host.clone(), s("ns2.zw-live.example.net.")],
        ),
        // A port alone.
        replace(
            "_svc._tcp",
            RecordType::SRV,
            &[
                format!("10 20 5060 {host}"),
                s("20 0 5062 sip.example.net."),
            ],
        ),
        // One TXT value changed, the others kept.
        RrSet::new(
            plan.owner("txt"),
            RecordType::TXT,
            None,
            ["t4", "t2", "t3"].map(|t| plan.text(t).to_data().unwrap()),
        )
        .unwrap(),
    ];
    let mut changed: Vec<Asked> = Vec::new();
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
        let outcome = common::live::settle_set(
            TEST,
            "replacement",
            client,
            zone,
            after,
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
                && matches!(&read, Ok(Some(r)) if r.same_records(after)
                    && r.ttl() == read_ttl(&before)),
            format!(
                "the replacement of {name} {rtype} did not hold with the TTL kept: {outcome:?}, \
                 {read:?}"
            ),
        ) {
            state[at] = with_records(&before, after.records().iter().cloned());
            changed.push(asked(&state[at]));
        } else {
            eprintln!("live: dns: NOT ASKED: {name} {rtype} as replaced: the replacement failed");
        }
    }
    notes.ask_all(changed, "as replaced").await;

    // 6. A change of the TTL alone cannot be made; its refusal is in item 7.
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a change of the TTL alone: the API has no call that \
         changes the TTL of an existing record (its update bodies carry no TTL); the client's \
         refusal of one on a set of every writable type is item 7"
    );

    // 7. What the client refuses before any write, through `set_rrset` and, for TXT, through
    // `add_txt_value` as well: the reads before a refusal are allowed, a write is not.
    let refused = plan.owner("refused");
    let tag = &plan.tag;
    for (what, value) in [
        (
            "with a space inside",
            txt(&format!("zw-live {tag} two words")),
        ),
        (
            "with a double quote inside",
            txt(&format!("zw-live-{tag}-say-\"hi\"")),
        ),
        (
            "wrapped in double quotes",
            txt(&format!("\"zw-live-{tag}\"")),
        ),
        (
            "with a backslash",
            txt(&format!("zw-live-{tag}-back\\slash")),
        ),
        (
            "with text outside ASCII",
            txt(&format!("zw-live-{tag}-юникод")),
        ),
        ("with a tab", txt(&format!("zw-live-{tag}\ttab"))),
        (
            "of more than 255 octets",
            txt(&format!("zw-live-{tag}-{}", "y".repeat(256))),
        ),
        ("with no character", Txt::new(Vec::new()).unwrap()),
    ] {
        let shown_value = shown(&value);
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let added = client.add_txt_value(zone, &refused, &value, None).await;
        notes.go_on("a refused value", &added)?;
        let set = RrSet::new(
            refused.clone(),
            RecordType::TXT,
            plan_ttl,
            [value.to_data().unwrap()],
        )
        .unwrap();
        common::live::stop_if_rate_refused(TEST);
        let written = client.set_rrset(zone, &set, Expect::Any).await;
        eprintln!(
            "live: {TEST}: a TXT value {what} ({shown_value:?}): add_txt_value {:?}, \
             set_rrset {:?}, sent {}",
            added.as_ref().map_err(Error::kind),
            written.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        notes.go_on("a refused set", &written)?;
        notes.note(
            matches!(&added, Err(e) if e.kind() == ErrorKind::InvalidInput)
                && matches!(&written, Err(e) if e.kind() == ErrorKind::InvalidInput)
                && !requests.wrote(mark),
            format!("a TXT value {what} was not refused before a write: {added:?}, {written:?}"),
        );
    }
    let at = |labels: &str, rtype: RecordType, ttl: Option<RrsetTtl>, text: &str| {
        RrSet::new(plan.owner(labels), rtype, ttl, [rdata(rtype, text)]).unwrap()
    };
    let mut refusals: Vec<(String, RrSet)> = vec![
        (
            "a name outside the zone".to_owned(),
            RrSet::new(
                dn("zw-live.example.net"),
                RecordType::A,
                plan_ttl,
                [rdata(RecordType::A, "192.0.2.50")],
            )
            .unwrap(),
        ),
        (
            "a TTL of 59, below the smallest".to_owned(),
            at(
                "refused",
                RecordType::A,
                Some(RrsetTtl::from_secs(59).unwrap()),
                "192.0.2.50",
            ),
        ),
        (
            "the provider's default TTL, which it does not have".to_owned(),
            at(
                "refused",
                RecordType::A,
                Some(RrsetTtl::ProviderDefault),
                "192.0.2.50",
            ),
        ),
        (
            "a null MX".to_owned(),
            at("refused", RecordType::MX, plan_ttl, "0 ."),
        ),
        (
            "an SRV \"no service\"".to_owned(),
            at("_refused._tcp", RecordType::SRV, plan_ttl, "0 0 0 ."),
        ),
        (
            "an SRV with the root as target and a port".to_owned(),
            at("_refused._tcp", RecordType::SRV, plan_ttl, "1 0 5060 ."),
        ),
        (
            "an SRV set at a name without service and protocol labels".to_owned(),
            at(
                "srv-plain",
                RecordType::SRV,
                plan_ttl,
                "10 0 443 sip.example.net.",
            ),
        ),
        (
            "a CNAME target of one label".to_owned(),
            at("refused", RecordType::CNAME, plan_ttl, "intranet."),
        ),
        (
            "a CNAME target that needs a backslash escape".to_owned(),
            at("refused", RecordType::CNAME, plan_ttl, "a\\.b.example.net."),
        ),
        (
            "CAA, a type the API does not have".to_owned(),
            at(
                "refused",
                RecordType::CAA,
                plan_ttl,
                "0 issue \"ca.example.net\"",
            ),
        ),
        (
            "TLSA, a type the API does not have".to_owned(),
            at("refused", RecordType::TLSA, plan_ttl, "3 1 1 0a1b"),
        ),
    ];
    // A change of the TTL alone, on a set of every writable type.
    for rtype in &writable {
        match state
            .iter()
            .find(|s| s.rtype() == *rtype && s.ttl().is_some())
        {
            Some(set) => refusals.push((
                format!(
                    "a change of the TTL alone of {} {rtype} to {PLAN_RETUNED_TTL}",
                    set.name()
                ),
                set.clone()
                    .with_ttl(Some(RrsetTtl::from_secs(PLAN_RETUNED_TTL).unwrap())),
            )),
            None => {
                notes.note(
                    false,
                    format!("no {rtype} set to ask a change of the TTL for"),
                );
            }
        }
    }
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a TTL above the largest: the largest the client accepts \
         is 2147483647, the largest the record model can carry"
    );
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a type the client reads but does not write: it writes \
         every type it reads"
    );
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
    // The sets whose change of the TTL was refused are as they were.
    for (_, set) in &refusals {
        if let Some(at) = position(&state, set.name(), set.rtype()) {
            let read = client.get_rrset(zone, set.name(), set.rtype()).await;
            notes.go_on("read after a refusal", &read)?;
            notes.note(
                matches!(&read, Ok(Some(r)) if r.same_records(&state[at])
                    && r.ttl() == read_ttl(&state[at])),
                format!(
                    "{} {} is not as it was after a refused change of its TTL: {read:?}",
                    set.name(),
                    set.rtype()
                ),
            );
        }
    }

    // 8. TXT value operations on the set the record level wrote: a value joins and leaves, the
    // others stay.
    let txt_name = plan.owner("txt");
    let mut asked_values: Vec<Asked> = Vec::new();
    if let Some(at) = position(&state, &txt_name, RecordType::TXT) {
        let before = state[at].clone();
        let joined = txt(&format!("zw-live-{tag}-joined"));
        let mark = requests.mark();
        let added = common::live::settle_value(
            TEST,
            "add",
            client,
            zone,
            &txt_name,
            &joined,
            true,
            AddOutcome::Appended,
            || client.add_txt_value(zone, &txt_name, &joined, None),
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
                .chain([joined.to_data().unwrap()]),
        );
        let read = client.get_rrset(zone, &txt_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: with the value {txt_name} TXT reads {read:?}");
        notes.go_on("read the joined set", &read)?;
        notes.note(
            matches!(added, Ok(AddOutcome::Appended))
                && matches!(&read, Ok(Some(r)) if r.same_records(&with)
                    && r.ttl() == read_ttl(&before)),
            format!("a value added to the record-level TXT set: {added:?}, then {read:?}"),
        );
        let mark = requests.mark();
        let removed = common::live::settle_value(
            TEST,
            "removal",
            client,
            zone,
            &txt_name,
            &joined,
            false,
            RemoveOutcome::Removed,
            || client.remove_txt_value(zone, &txt_name, &joined),
        )
        .await;
        eprintln!(
            "live: {TEST}: the value removed from {txt_name} TXT: {removed:?}, sent {}",
            requests.sent(mark)
        );
        notes.go_on("remove the joined value", &removed)?;
        let read = client.get_rrset(zone, &txt_name, RecordType::TXT).await;
        notes.go_on("read the set", &read)?;
        notes.note(
            matches!(removed, Ok(RemoveOutcome::Removed))
                && matches!(&read, Ok(Some(r)) if r.same_records(&before)),
            format!("the value removed from the record-level TXT set: {removed:?}, then {read:?}"),
        );
        asked_values.push(asked(&before));
    }
    // One value added at one new name by two clients that share no lock: what does the API
    // answer to a create of a record that exists already?
    let race_name = plan.owner("race");
    let race_value = txt(&format!("zw-live-{tag}-race"));
    let mark = requests.mark();
    let (a, b) = tokio::join!(
        common::live::settle_value(
            TEST,
            "add",
            client,
            zone,
            &race_name,
            &race_value,
            true,
            AddOutcome::Created,
            || client.add_txt_value(zone, &race_name, &race_value, plan_ttl),
        ),
        common::live::settle_value(
            TEST,
            "add",
            other,
            zone,
            &race_name,
            &race_value,
            true,
            AddOutcome::Created,
            || other.add_txt_value(zone, &race_name, &race_value, plan_ttl),
        ),
    );
    eprintln!(
        "live: {TEST}: one value added at {race_name} TXT by two clients at once: {a:?} and \
         {b:?}, sent {}",
        requests.sent(mark)
    );
    notes.go_on("add one value at once", &a)?;
    notes.go_on("add one value at once", &b)?;
    // Both creates accepted, or one refused as a duplicate, read again and reported as
    // `Conflict` (`txt.rs`).
    let fine = |o: &Result<AddOutcome, Error>| match o {
        Ok(_) => true,
        Err(e) => e.kind() == ErrorKind::Conflict,
    };
    let raced = a.is_ok() || b.is_ok();
    notes.note(
        fine(&a) && fine(&b) && raced,
        format!("one value added by two clients at once: {a:?} and {b:?}"),
    );
    let read = client.get_rrset(zone, &race_name, RecordType::TXT).await;
    eprintln!("live: {TEST}: after the two adds {race_name} TXT reads {read:?}");
    notes.go_on("read the raced value", &read)?;
    let race_data = vec![race_value.to_data().unwrap()];
    notes.note(
        matches!(&read, Ok(Some(r)) if r.records() == race_data.as_slice()),
        format!("{race_name} TXT does not hold the value: {read:?}"),
    );
    if raced {
        asked_values.push((race_name.clone(), RecordType::TXT, race_data));
    } else {
        eprintln!("live: dns: NOT ASKED: {race_name} TXT as added: both adds failed");
    }
    notes
        .ask_all(asked_values, "after the value operations")
        .await;

    // 11. The experiment, first half: `asked-first` is asked for before it exists, then it and
    // a wildcard next to it are created; they are observed during the wait of item 9.
    let experiment = plan.experiment_sets();
    let [asked_first, wildcard] = &experiment;
    eprintln!(
        "live: {TEST}: experiment: {} A asked for before it exists",
        asked_first.name()
    );
    observe(
        notes.dns,
        zone,
        asked_first.name(),
        RecordType::A,
        Vec::new(),
        Duration::from_secs(2),
    )
    .await;
    let mut experimented = Vec::new();
    for set in &experiment {
        let outcome = common::live::settle_set(
            TEST,
            "create",
            client,
            zone,
            set,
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

    // 9. Deletes: the raced value with the value operations, the record-level TXT set by two
    // clients at once, every other set by one client with `Expect::Matches`; a read at once
    // after each finds nothing; then one wait for the absence of every set whose delete held.
    let mut deleted: Vec<Asked> = Vec::new();
    if raced {
        let mark = requests.mark();
        let removed = common::live::settle_value(
            TEST,
            "removal",
            client,
            zone,
            &race_name,
            &race_value,
            false,
            RemoveOutcome::RrsetDeleted,
            || client.remove_txt_value(zone, &race_name, &race_value),
        )
        .await;
        eprintln!(
            "live: {TEST}: the value removed from {race_name} TXT: {removed:?}, sent {}; the \
             API held {} record(s) with it",
            requests.sent(mark),
            requests.deletes(mark)
        );
        notes.go_on("remove the raced value", &removed)?;
        let read = client.get_rrset(zone, &race_name, RecordType::TXT).await;
        notes.go_on("read after the removal", &read)?;
        if notes.note(
            matches!(removed, Ok(RemoveOutcome::RrsetDeleted)) && matches!(read, Ok(None)),
            format!("the raced value was not removed: {removed:?}, then {read:?}"),
        ) {
            deleted.push((race_name.clone(), RecordType::TXT, Vec::new()));
        } else {
            eprintln!("live: dns: NOT ASKED: {race_name} TXT as deleted: the removal failed");
        }
    }
    for set in &state {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        let held = if name == &txt_name && rtype == RecordType::TXT {
            // Two clients that do not share a lock: both read the records and delete them by
            // identifier; the slower may be answered `404`, which its read confirms.
            let (a, b) = tokio::join!(
                common::live::settle_delete(
                    TEST,
                    "delete",
                    client,
                    zone,
                    name,
                    rtype,
                    DeleteOutcome::Deleted,
                    || client.delete_rrset(zone, name, rtype, Expect::Any),
                ),
                common::live::settle_delete(
                    TEST,
                    "delete",
                    other,
                    zone,
                    name,
                    rtype,
                    DeleteOutcome::Deleted,
                    || other.delete_rrset(zone, name, rtype, Expect::Any),
                ),
            );
            eprintln!(
                "live: {TEST}: two deletes of {name} {rtype} at once: {a:?} and {b:?}, sent {}",
                requests.sent(mark)
            );
            notes.go_on("delete at once", &a)?;
            notes.go_on("delete at once", &b)?;
            let done = |o: &Result<DeleteOutcome, Error>| {
                matches!(o, Ok(DeleteOutcome::Deleted | DeleteOutcome::NotPresent))
            };
            notes.note(
                done(&a)
                    && done(&b)
                    && (matches!(a, Ok(DeleteOutcome::Deleted))
                        || matches!(b, Ok(DeleteOutcome::Deleted))),
                format!("two deletes of {name} {rtype} at once: {a:?} and {b:?}"),
            )
        } else {
            // Whatever TTL the items left: an expectation without one.
            let expected = set.clone().with_ttl(None);
            let outcome = common::live::settle_delete(
                TEST,
                "delete",
                client,
                zone,
                name,
                rtype,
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
    let dns = notes.dns;
    let observed = async {
        if experimented.len() != experiment.len() {
            return;
        }
        for (set, how) in [
            (asked_first, "asked for before it existed"),
            (wildcard, "never asked for, next to the name that was"),
        ] {
            eprintln!(
                "live: {TEST}: experiment: {} A ({how}), observed during the wait for the deletes",
                set.name()
            );
        }
        tokio::join!(
            observe(
                dns,
                zone,
                asked_first.name(),
                RecordType::A,
                asked_first.records().to_vec(),
                timeout,
            ),
            observe(
                dns,
                zone,
                wildcard.name(),
                RecordType::A,
                wildcard.records().to_vec(),
                timeout,
            ),
        );
    };
    tokio::join!(observed, notes.ask_all(deleted, "as deleted"));

    // 11. The experiment, second half: its sets are deleted; their removal is not waited for.
    for set in &experimented {
        let outcome = common::live::settle_delete(
            TEST,
            "delete",
            client,
            zone,
            set.name(),
            set.rtype(),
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

/// Exercises what the client assumes and the provider's documentation does not show
/// (`TESTING_PROVIDERS.md`, section 6), in the zone `ZONEWRIGHT_LIVE_VK_CLOUD_ZONE` under one
/// generated label `<ZONEWRIGHT_LIVE_VK_CLOUD_PREFIX>-<16 hex digits>` (the experiment under a
/// second one); it writes nothing at the zone itself. Every item prints what it met (`live:
/// assumptions: ...`); a check that does not hold is recorded as `FAILED` and the run goes on,
/// and the test fails at its end with the list. The items are [`assumptions_steps`], which
/// `vk_cloud_assumptions_steps_hold_against_the_mock` runs against the mock without the name
/// servers. A write of unknown outcome is settled by a read (`common::live::settle`).
///
/// Every set but one is written with the smallest TTL the client accepts, 60; the A set at
/// `ttl-setting` is written without one and must read back with the `ttl` of the settings (60,
/// the client's default, when they have none).
///
/// 1. The zone itself, read only: the SOA (the API has no SOA record, so the client offers none:
///    NOT APPLICABLE, and `get_rrset` must refuse it as `UnsupportedRecordType`) and the NS rrset
///    through `get_rrset`; the NS rrset at the name servers as an observation of one round. Then
///    a read of every writable type at the new label, which must find nothing; the statuses
///    printed show whether the API answers a listing of a type without records with `404` or
///    `200 []` (not documented; `api.rs` handles both).
/// 2. One set or more of every writable type (A, AAAA, CNAME, MX, NS, SRV, TXT), each created
///    with `Expect::Absent`, read back equal, canonical and with its TTL with `get_rrset`, and
///    `Unchanged` without a write when set again. Names: the label itself (AAAA), names below it,
///    a wildcard (A), `_svc._tcp` and `_apex._tcp` below it (SRV). Two members for A, AAAA, MX,
///    NS and SRV, three for TXT. CNAME, MX, NS and SRV targets outside the zone, inside it
///    (`host`, written first) and the zone itself; the API takes them without the trailing dot.
///    TXT: the one class the client writes, plain values (`txt_plain_only`): plain, with `;` and
///    `=`, and exactly 255 octets. NOT APPLICABLE: CAA (the API has no CAA); a set with the
///    provider's default TTL (the provider has none).
/// 3. `list_rrsets` (one listing per type) holds every one of those sets with the same records
///    and TTL, and nothing else under the label; what it skipped and its requests are printed.
/// 4. Every name server serves exactly each set, in one wait for the phase, the wildcard asked
///    by its own name. NOT APPLICABLE: the NS sets below the zone (delegations, answered with a
///    referral: read through the API only).
/// 5. Replacements that request no TTL, each read back with the TTL kept: an A and an AAAA set
///    that each keep one member and lose one (a create, then a delete), a CNAME target (one `PUT`
///    in place), an MX priority alone, an NS set that keeps one name server and loses one (read
///    through the API only), an SRV port alone, one TXT value; then one wait for every changed
///    set.
/// 6. NOT APPLICABLE: a change of the TTL alone (the API has no call that changes the TTL of an
///    existing record; its update bodies carry no TTL); its refusal is in item 7.
/// 7. Refused before any write (the request record shows no write since the input was sent;
///    reads are allowed): TXT values with a space, a double quote inside, double quotes around
///    them, a backslash, text outside ASCII, a tab, more than 255 octets and no character, each
///    through `add_txt_value` and `set_rrset`; a name outside the zone; a TTL of 59; the
///    provider's default TTL; a null MX; an SRV "no service" and an SRV with the root as target;
///    an SRV set at a name without service and protocol labels; a CNAME target of one label and
///    one that needs a backslash escape; CAA and TLSA (types the API does not have); a change of
///    the TTL alone on a set of every writable type, after which each set reads as it was. NOT
///    APPLICABLE: a TTL above the largest (2147483647, the largest the model can carry); a type
///    the client reads but does not write (there is none).
/// 8. TXT value operations: a value joins the record-level TXT set and leaves it, and the others
///    stay; two clients of different contexts add one value at one new name at once (both
///    accepted, or one refused as a duplicate and reported as `Conflict`), and a read finds it
///    once; then one wait for the TXT set and the raced value.
/// 9. Deletes: the raced value with `remove_txt_value` (the number of `DELETE` requests says how
///    many records the API held with it), the record-level TXT set by two clients of different
///    contexts at once (one may be answered `404`, which its read confirms), every other set by
///    one client with `Expect::Matches`; a read at once afterwards finds nothing; then one wait
///    for the absence of every set whose delete held.
/// 10. The unobserved assumptions of `src/providers/vk_cloud/`: an SRV owner whose service and
///     protocol labels are followed by more labels (`records.rs`) is the set at `_svc._tcp`
///     below the label, written, read, listed and served in items 2 to 5. NOT COVERED: a create
///     answered `404` under a stale zone identifier (`txt.rs`, `api.rs`), and what the API
///     answers under a zone identifier that no longer exists, since a run would have to delete
///     and recreate the operator's zone.
/// 11. The experiment, an observation under the second label: `asked-first` A is asked for
///     before it exists; it and a wildcard next to it are created and observed during the wait
///     of item 9, for up to the propagation timeout, with each server's time printed (`live:
///     observe: ...`); both are deleted and their removal is not waited for.
///
/// NOT COVERED, because the client never sends it or an ordinary account cannot show it, and
/// left to the probes of plain requests (`TESTING_PROVIDERS.md`, section 7): the raw text of
/// names and values in the API's answers (P2); the API's answers to the inputs the client
/// refuses (item 7; P1, P3); a listing larger than one answer (no paging is documented; P5);
/// the rate limit (P6); an expired or revoked token; a zone name held by several zones of the
/// project (refused by the client as `Error::Config`).
///
/// About 260 requests (an estimate: no run exists yet; against the mock the items send 251).
/// Four waits for the name servers (as written, as replaced, after the value operations, as
/// deleted with the experiment observed during the last), each up to five minutes, the provider
/// stating no propagation timeout; a set that was changed or deleted can be served from cache
/// for its TTL of 60 s. Expected duration: 5 to 15 minutes (an estimate). Everything it created
/// is deleted afterwards by name and type, also when an item failed; it touches nothing else and
/// leaves nothing behind by design. A rate refusal ends the run at once without the cleanup; the
/// names it announced are then removed by hand once the refusal has ended.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
#[allow(clippy::print_stderr)]
async fn live_vk_cloud_assumptions() {
    const TEST: &str = "assumptions";
    let id = ProviderId::VkCloud;
    let (client, zone) = common::live::client(id);
    // A second client with a context, and so with name locks, of its own.
    let (other, _) = common::live::client(id);
    let prefix = common::live::env("ZONEWRIGHT_LIVE_VK_CLOUD_PREFIX");
    let plan = Plan::new(
        &zone,
        &prefix,
        &format!("{:016x}", common::live::random_u64()),
        &format!("{:016x}", common::live::random_u64()),
        live_setting_ttl(),
    );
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
    ))
    .await;
    let body = common::live::body_ended(
        TEST,
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
        body,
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
    let failed = match body {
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

/// The twin of `live_vk_cloud_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2): the
/// same items against the mock, without the name servers, in a zone with the two NS records at
/// its apex that the provider sets in a new zone ("By default, two NS entries will be set in the
/// zone", <https://cloud.vk.ru/docs/en/networks/dns/publicdns>; the names are invented). Every
/// item holds, and after the cleanup no record is left under the labels.
#[tokio::test]
async fn vk_cloud_assumptions_steps_hold_against_the_mock() {
    let mock = VkCloudMock::start(Seed::standard()).await;
    for ns in ["ns1.example.test", "ns2.example.test"] {
        mock.control().insert_record(
            ZONE,
            "ns",
            "@",
            serde_json::json!({ "content": ns }),
            86_400,
        );
    }
    // Each client with a context, and so with name locks, of its own.
    let build = || {
        Arc::new(
            AnyProvider::from_json(
                ProviderId::VkCloud,
                &settings_json(&mock),
                &SecretString::from(serde_json::json!({ "password": PASSWORD }).to_string()),
                &context(),
            )
            .unwrap(),
        )
    };
    let client = build();
    let plan = Plan::new(
        &zone(),
        "zwlive",
        "0123456789abcdef",
        "fedcba9876543210",
        RrsetTtl::from_secs(60).unwrap(),
    );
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
    let left: Vec<_> = mock
        .control()
        .all_records()
        .into_iter()
        .filter(|r| {
            let owner = if r.name == "@" {
                ZONE.to_owned()
            } else {
                format!("{}.{ZONE}", r.name)
            };
            labels.iter().any(|label| dn(&owner).is_within(label))
        })
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

/// The apex test in the throwaway zone the maintainer names in `ZONEWRIGHT_LIVE_VK_CLOUD_APEX_ZONE`
/// (`common::live::apex`): refused when it equals, contains or lies within the zone of the series,
/// or when the public DNS delegates it; the steps of `common::apex::apex_steps`; everything they
/// changed put back afterwards, also when the body failed. RNAME, the one offered field
/// (`soa_admin_email`); every other field and the apex NS rrset are refused before any request (NOT
/// APPLICABLE). No throwaway zone at VK Cloud is known yet (creation documented, payment and
/// delegation not stated), and no run exists: about 10 requests, a few seconds (an estimate). NOT
/// COVERED: the SOA as the name servers serve it.
///
/// After a rate refusal nothing more is sent, the cleanup included (`TESTING_PROVIDERS.md`, section
/// 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_vk_cloud_apex() {
    common::live::apex(ProviderId::VkCloud).await;
}

// ---- Served over DNS ---------------------------------------------------------------------------

/// What the mock holds is answered by the DNS mock through a link.
#[cfg(feature = "inspector")]
mod served_over_dns {
    use zonewright::{Expect, Provider, RecordType, RrSet};
    use zonewright_mock::changes::ChangeSource as _;
    use zonewright_mock::dns::{DnsMock, Role};
    use zonewright_mock::link::{LinkOptions, link};

    use super::common::dn;
    use super::common::link::{NAME, ZONE, ask, is_absent, rd, txt, txt_round_trip, values};
    use super::{REL, setup};

    /// A TXT value goes to DNS and away again; an MX and a CNAME written through `set_rrset`,
    /// which the API stores relative and without the trailing dot, are answered with their names
    /// fully qualified.
    #[tokio::test]
    async fn vk_cloud_txt_value_is_served_over_dns() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = txt_round_trip(&mock, &client, &dns).await;

        let mx = rd(RecordType::MX, "10 mail.example.net.");
        let cname = rd(RecordType::CNAME, "target.example.net.");
        for (name, rtype, data) in [
            (ZONE, RecordType::MX, &mx),
            ("alias.example.org", RecordType::CNAME, &cname),
        ] {
            let rrset = RrSet::new(dn(name), rtype, None, [data.clone()]).unwrap();
            client
                .set_rrset(&dn(ZONE), &rrset, Expect::Any)
                .await
                .unwrap();
        }
        let stored = mock.control().records_of(ZONE, "mx", "@");
        assert_eq!(
            stored[0].field("content").as_deref(),
            Some("mail.example.net")
        );
        link.settled().await;
        assert_eq!(values(ask(dns.addr(), ZONE, RecordType::MX).await), [mx]);
        assert_eq!(
            values(ask(dns.addr(), "alias.example.org", RecordType::CNAME).await),
            [cname]
        );
        assert_eq!(link.skipped(), 0);
    }

    /// A reset returns the mock to its seed: the record written through the client is gone from
    /// the mock and from DNS, the request log and the issued tokens are empty, and the client
    /// works again.
    #[tokio::test]
    async fn vk_cloud_reset_returns_to_the_seed() {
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
        assert!(mock.control().all_records().is_empty());
        assert!(mock.log().is_empty());
        assert_eq!(mock.control().tokens_issued(), 0);
        link.settled().await;
        let answer = ask(dns.addr(), NAME, RecordType::TXT).await;
        assert!(is_absent(&answer), "{answer:?}");

        super::add(&client, "after-reset").await.unwrap();
        assert_eq!(mock.control().txt_values(ZONE, REL), ["after-reset"]);
        assert_eq!(mock.control().tokens_issued(), 1);
    }
}
